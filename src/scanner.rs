use crate::ast_extract::{analyze_code_file, FileAnalysis};
use crate::fingerprint::{classify_file, fingerprint_repo, is_test_or_fixture_path, DiscoveredFile};
use crate::graph::{build_and_analyze_graph, WorkspacePackage};
use crate::model::{
    DomainPack, Finding, Language, ScanReport, Severity, SinkCatalog,
};
use crate::reporting::{
    finding_fingerprint, is_finding_inline_suppressed, load_baseline_fingerprints,
};
use crate::sql_config::{analyze_sql_and_configs, SqlConfigInput};
use ignore::WalkBuilder;
use rayon::prelude::*;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

const MAX_FILE_BYTES: u64 = 1_048_576; // 1 MiB cap to skip generated bundles/dumps

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub root: PathBuf,
    pub diff_only: bool,
    pub include_tests: bool,
    pub rules_override: Option<PathBuf>,
    pub max_findings: Option<usize>,
    pub baseline_path: Option<PathBuf>,
}

impl ScanOptions {
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            diff_only: false,
            include_tests: false,
            rules_override: None,
            max_findings: None,
            baseline_path: None,
        }
    }
}

pub fn scan_repo(opts: &ScanOptions) -> Result<ScanReport, String> {
    let t0 = Instant::now();
    let root = fs::canonicalize(&opts.root)
        .map_err(|e| format!("cannot resolve path `{}`: {e}", opts.root.display()))?;

    let catalog = if let Some(ref p) = opts.rules_override {
        let raw = fs::read_to_string(p)
            .map_err(|e| format!("cannot read rules file `{}`: {e}", p.display()))?;
        SinkCatalog::load_from_str(&raw)?
    } else {
        SinkCatalog::load_default()?
    };

    let target_files = if opts.diff_only {
        let changed = collect_git_changed_rel_paths(&root);
        if changed.is_empty() {
            Vec::new()
        } else {
            let all_discovered = discover_files(&root, opts.include_tests);
            filter_diff_files_and_callers(&changed, all_discovered)
        }
    } else {
        discover_files(&root, opts.include_tests)
    };

    // Read file contents in parallel
    let loaded: Vec<(DiscoveredFile, String)> = target_files
        .into_par_iter()
        .filter_map(|df| {
            let meta = fs::metadata(&df.abs_path).ok()?;
            if meta.len() > MAX_FILE_BYTES {
                return None;
            }
            let content = fs::read_to_string(&df.abs_path).ok()?;
            Some((df, content))
        })
        .collect();

    let scanned_files = loaded.len();
    let total_lines: usize = loaded.iter().map(|(_, c)| c.lines().count()).sum();

    // Parallel tree-sitter AST analysis on code files
    let code_analyses: Vec<FileAnalysis> = loaded
        .par_iter()
        .filter(|(df, _)| df.lang.is_ast_code())
        .filter_map(|(df, content)| analyze_code_file(&df.rel_path, df.lang, content, &catalog))
        .collect();

    // Gather sampled imports for <50ms stack fingerprinting
    let sampled_imports: Vec<String> = code_analyses
        .iter()
        .flat_map(|fa| fa.imports.iter().cloned())
        .take(500)
        .collect();

    let discovered_refs: Vec<DiscoveredFile> = loaded
        .iter()
        .map(|(df, _)| DiscoveredFile {
            abs_path: df.abs_path.clone(),
            rel_path: df.rel_path.clone(),
            lang: df.lang,
        })
        .collect();
    let stack_profile = fingerprint_repo(&discovered_refs, &sampled_imports);
    let has_supabase_context = stack_profile
        .frameworks
        .iter()
        .any(|f| f.eq_ignore_ascii_case("Supabase"));

    // Analyze SQL / .env / Dockerfile / docker-compose with cross-file RLS checking
    let sql_inputs: Vec<SqlConfigInput<'_>> = loaded
        .iter()
        .filter(|(df, _)| {
            matches!(
                df.lang,
                Language::Sql | Language::Env | Language::Docker | Language::Compose
            )
        })
        .map(|(df, content)| SqlConfigInput {
            rel_path: &df.rel_path,
            lang: df.lang,
            content,
        })
        .collect();

    let (sql_findings, sql_sinks) =
        analyze_sql_and_configs(&sql_inputs, &catalog, has_supabase_context);

    // Extract JS/TS workspace package map (`@org/pkg` -> package dir + `exports`) for monorepo import resolution
    let workspace_pkgs = extract_workspace_packages(&loaded);

    // Map sources by relative path for call-graph snippet rendering
    let sources_by_path: HashMap<String, String> = loaded
        .into_iter()
        .map(|(df, content)| (df.rel_path, content))
        .collect();

    let graph_out =
        build_and_analyze_graph(&code_analyses, &sources_by_path, sql_sinks, &workspace_pkgs);

    // Merge, deduplicate, and sort all findings deterministically
    let mut all_findings: Vec<Finding> = Vec::new();
    for fa in &code_analyses {
        all_findings.extend(fa.local_findings.iter().cloned());
    }
    all_findings.extend(sql_findings);
    all_findings.extend(graph_out.graph_findings);

    let mut dedup_seen: HashSet<(String, String, usize)> = HashSet::new();
    all_findings.retain(|f| dedup_seen.insert((f.rule_id.clone(), f.file.clone(), f.line)));

    // Apply auditable inline `forge-ignore: RULE_ID` suppressions
    let mut suppressed_count = 0usize;
    all_findings.retain(|f| {
        if let Some(src) = sources_by_path.get(&f.file) {
            if is_finding_inline_suppressed(src, f.line, &f.rule_id) {
                suppressed_count += 1;
                return false;
            }
        }
        true
    });

    // Apply optional baseline filtering so `--strict` blocks only newly introduced regressions
    let mut baselined_count = 0usize;
    if let Some(ref bpath) = opts.baseline_path {
        let baseline_fps = load_baseline_fingerprints(bpath)?;
        all_findings.retain(|f| {
            let fp = finding_fingerprint(f);
            if baseline_fps.contains(&fp) {
                baselined_count += 1;
                false
            } else {
                true
            }
        });
    }

    all_findings.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| rule_priority(&a.rule_id).cmp(&rule_priority(&b.rule_id)))
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
    });

    if let Some(limit) = opts.max_findings {
        all_findings.truncate(limit);
    }

    let mut summary_by_severity: BTreeMap<String, usize> = BTreeMap::new();
    for sev in [Severity::Critical, Severity::High, Severity::Medium, Severity::Low] {
        summary_by_severity.insert(sev.label().to_ascii_lowercase(), 0);
    }
    for f in &all_findings {
        *summary_by_severity
            .entry(f.severity.label().to_ascii_lowercase())
            .or_insert(0) += 1;
    }

    let mut sinks = graph_out.sinks;
    sinks.sort_by(|a, b| a.file.cmp(&b.file).then_with(|| a.line.cmp(&b.line)));

    let scan_elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    Ok(ScanReport {
        scanner: "forge-scan".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        root: root.display().to_string(),
        diff_mode: opts.diff_only,
        scanned_files,
        total_lines,
        scan_elapsed_ms,
        stack_profile,
        coverage: graph_out.coverage,
        ai_tools: graph_out.ai_tools,
        sinks,
        findings: all_findings,
        summary_by_severity,
        suppressed_count,
        baselined_count,
    })
}

fn rule_priority(rule_id: &str) -> usize {
    match rule_id {
        "RAW_SQL_INTERPOLATION" => 1,
        "COMMAND_INJECTION" => 2,
        "UNSAFE_DESERIALIZATION" => 3,
        "DYNAMIC_CODE_EXEC" => 4,
        "SUPABASE_MISSING_RLS" => 5,
        "COMMITTED_LIVE_CREDENTIAL" | "CLIENT_EXPOSED_SECRET_ENV" => 6,
        "AI_PROMPT_TO_TOOL_TAINT" | "LLM_OUTPUT_TO_SINK" | "SSRF_UNVALIDATED_URL" => 7,
        "AUTH_IDOR_WAYPOINT" => 8,
        "TOCTOU_RACE" | "ASYNC_CHECK_AWAIT_WRITE_RACE" | "ON_CONFLICT_BLIND_DUPLICATE" => 9,
        "SINK_BYPASS_PAYMENT" | "SINK_BYPASS_ACTUATOR" => 10,
        "AI_TOOL_BLAST_RADIUS"
        | "LLM_UNVALIDATED_STRUCTURED_OUTPUT"
        | "LLM_UNBOUNDED_PROMPT_PAYLOAD" => 11,
        "WEBHOOK_MISSING_IDEMPOTENCY" | "VERIFY_ERROR_UNMAPPED_500" => 12,
        "KEY_ISOLATION_VIOLATION" | "KEY_ISOLATION_HARDWARE_DEV" => 13,
        "FLOAT_MONEY_DOSAGE" => 14,
        "PAID_API_UNBOUNDED_DRAIN"
        | "HTTP_SERVER_MISSING_TIMEOUTS"
        | "DB_POOL_MISSING_TIMEOUTS" => 15,
        "SILENT_ERROR_SWALLOW" => 16,
        "CORS_WILDCARD_CREDENTIALS" | "PUBLIC_STORAGE_BUCKET" => 17,
        "AI_TOOL_UNCLAMPED_ARG" => 18,
        "MISSING_HTTP_TIMEOUT" => 25,
        _ => 20,
    }
}

fn extract_export_target(val: &serde_json::Value) -> Option<String> {
    if let Some(s) = val.as_str() {
        return Some(s.to_string());
    }
    if let Some(obj) = val.as_object() {
        for key in ["import", "default", "node", "require", "types"] {
            if let Some(sub) = obj.get(key) {
                if let Some(found) = extract_export_target(sub) {
                    return Some(found);
                }
            }
        }
        for sub in obj.values() {
            if let Some(found) = extract_export_target(sub) {
                return Some(found);
            }
        }
    }
    None
}

fn extract_workspace_packages(
    loaded: &[(DiscoveredFile, String)],
) -> HashMap<String, WorkspacePackage> {
    let mut pkgs: HashMap<String, WorkspacePackage> = HashMap::new();
    for (df, content) in loaded {
        if df.lang != Language::Manifest {
            continue;
        }
        if df.rel_path != "package.json" && !df.rel_path.ends_with("/package.json") {
            continue;
        }
        let Ok(json) = serde_json::from_str::<serde_json::Value>(content) else {
            continue;
        };
        let Some(name) = json.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        if name.trim().is_empty() {
            continue;
        }
        let dir = df
            .rel_path
            .rsplit_once('/')
            .map(|(d, _)| d.to_string())
            .unwrap_or_default();
        let mut exports = HashMap::new();
        if let Some(exp_val) = json.get("exports") {
            if let Some(s) = exp_val.as_str() {
                exports.insert(".".to_string(), s.to_string());
            } else if let Some(map) = exp_val.as_object() {
                for (k, v) in map {
                    if let Some(target) = extract_export_target(v) {
                        exports.insert(k.clone(), target);
                    }
                }
            }
        }
        let main_entry = json
            .get("module")
            .or_else(|| json.get("main"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        // Prefer sub-package directories over root workspace manifests if names collide
        if !dir.is_empty() || !pkgs.contains_key(name) {
            pkgs.insert(
                name.to_string(),
                WorkspacePackage {
                    dir,
                    exports,
                    main_entry,
                },
            );
        }
    }
    pkgs
}

fn discover_files(root: &Path, include_tests: bool) -> Vec<DiscoveredFile> {
    let mut out = Vec::new();
    let mut builder = WalkBuilder::new(root);
    builder
        .hidden(false) // so `.env*` files are discovered
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .filter_entry(|entry| {
            let name = entry.file_name().to_str().unwrap_or("");
            if entry.file_type().is_some_and(|ft| ft.is_dir()) {
                return !matches!(
                    name,
                    ".git"
                        | "node_modules"
                        | "target"
                        | "dist"
                        | "build"
                        | ".next"
                        | ".nuxt"
                        | ".venv"
                        | "venv"
                        | "__pycache__"
                        | ".tox"
                        | ".mypy_cache"
                        | ".pytest_cache"
                        | "vendor"
                        | "third_party"
                        | "coverage"
                );
            }
            true
        });

    for entry in builder.build().flatten() {
        if !entry.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }
        let abs_path = entry.into_path();
        let Some(lang) = classify_file(&abs_path) else {
            continue;
        };
        let rel_path = abs_path
            .strip_prefix(root)
            .unwrap_or(&abs_path)
            .to_string_lossy()
            .replace('\\', "/");

        if !include_tests && lang != Language::Manifest && is_test_or_fixture_path(&rel_path) {
            continue;
        }
        out.push(DiscoveredFile {
            abs_path,
            rel_path,
            lang,
        });
    }
    out
}

/// Fast `--diff` mode: locate git-modified + untracked files plus direct callers mentioning modified symbols.
fn filter_diff_files_and_callers(
    changed: &HashSet<String>,
    all_files: Vec<DiscoveredFile>,
) -> Vec<DiscoveredFile> {
    if changed.is_empty() {
        return Vec::new();
    }

    // Collect symbol names defined in changed files to include immediate callers
    let mut changed_stems: HashSet<String> = HashSet::new();
    let mut manifests_and_changed: Vec<DiscoveredFile> = Vec::new();
    let mut others: Vec<DiscoveredFile> = Vec::new();

    for df in all_files {
        if changed.contains(&df.rel_path) {
            if let Some(stem) = df.abs_path.file_stem().and_then(|s| s.to_str()) {
                if stem.len() >= 4 && stem != "index" && stem != "route" && stem != "mod" {
                    changed_stems.insert(stem.to_string());
                }
            }
            manifests_and_changed.push(df);
        } else if df.lang == Language::Manifest {
            manifests_and_changed.push(df);
        } else {
            others.push(df);
        }
    }

    // Include direct callers referencing changed module stems (bounded so `--diff` stays <50ms)
    if !changed_stems.is_empty() && others.len() <= 400 {
        let callers: Vec<DiscoveredFile> = others
            .into_par_iter()
            .filter(|df| {
                if !df.lang.is_ast_code() {
                    return false;
                }
                if let Ok(content) = fs::read_to_string(&df.abs_path) {
                    changed_stems.iter().any(|stem| content.contains(stem.as_str()))
                } else {
                    false
                }
            })
            .collect();
        manifests_and_changed.extend(callers);
    }

    manifests_and_changed
}

fn collect_git_changed_rel_paths(root: &Path) -> HashSet<String> {
    let mut set = HashSet::new();

    // Single `git status --porcelain -uall` captures unstaged, staged, renamed, and untracked files in one fork
    if let Ok(out) = Command::new("git")
        .args(["status", "--porcelain", "-uall"])
        .current_dir(root)
        .output()
    {
        if out.status.success() {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                if line.len() >= 4 {
                    let path_part = line[3..].trim();
                    let actual = path_part
                        .rsplit(" -> ")
                        .next()
                        .unwrap_or(path_part)
                        .trim_matches('"');
                    if !actual.is_empty() {
                        set.insert(actual.replace('\\', "/"));
                    }
                }
            }
        }
    }

    set
}

pub fn format_text_report(report: &ScanReport) -> String {
    let mut out = String::new();
    let packs: Vec<&str> = report
        .stack_profile
        .active_packs
        .iter()
        .map(|p| DomainPack::label(*p))
        .collect();
    out.push_str(&format!(
        "forge-scan v{} — {}\n",
        report.version, report.root
    ));
    out.push_str(&format!(
        "Mode: {} | Files: {} | LoC: {} | Time: {:.1} ms (fingerprint: {:.1} ms)\n",
        if report.diff_mode { "diff" } else { "full" },
        report.scanned_files,
        report.total_lines,
        report.scan_elapsed_ms,
        report.stack_profile.fingerprint_ms
    ));
    out.push_str(&format!(
        "Languages: [{}] | Frameworks: [{}]\n",
        report.stack_profile.languages.join(", "),
        report.stack_profile.frameworks.join(", ")
    ));
    out.push_str(&format!("Active Packs: [{}]\n", packs.join(", ")));
    out.push_str(&format!(
        "Verified Sink Coverage: {:.1}% ({}/{} verified, {} reachable from entrypoints) | AI/MCP Tools: {} ({} reaching sinks)\n",
        report.coverage.verified_sink_coverage_pct,
        report.coverage.verified_sinks,
        report.coverage.total_critical_sinks,
        report.coverage.sinks_reachable_from_entrypoints,
        report.coverage.ai_tools_discovered,
        report.coverage.ai_tools_reaching_sinks,
    ));
    let mut filter_notes = Vec::new();
    if report.suppressed_count > 0 {
        filter_notes.push(format!("suppressed={}", report.suppressed_count));
    }
    if report.baselined_count > 0 {
        filter_notes.push(format!("baselined={}", report.baselined_count));
    }
    let filter_suffix = if filter_notes.is_empty() {
        String::new()
    } else {
        format!(" | {}", filter_notes.join(", "))
    };
    out.push_str(&format!(
        "Findings: {} total (critical={}, high={}, medium={}, low={}){filter_suffix}\n",
        report.findings.len(),
        report.summary_by_severity.get("critical").copied().unwrap_or(0),
        report.summary_by_severity.get("high").copied().unwrap_or(0),
        report.summary_by_severity.get("medium").copied().unwrap_or(0),
        report.summary_by_severity.get("low").copied().unwrap_or(0),
    ));

    if report.findings.is_empty() {
        out.push_str("\nNo high-signal security or invariant findings detected.\n");
        return out;
    }

    out.push_str("\n--- Findings ---\n");
    for (idx, f) in report.findings.iter().enumerate() {
        out.push_str(&format!(
            "\n[{}] [{}] {} ({})\n",
            idx + 1,
            f.severity.label(),
            f.rule_id,
            f.domain.label()
        ));
        out.push_str(&format!("  Title:  {}\n", f.title));
        out.push_str(&format!("  Where:  {}:{}\n", f.file, f.line));
        if !f.call_chain.is_empty() {
            out.push_str(&format!("  Chain:  {}\n", f.call_chain.join(" -> ")));
        }
        out.push_str(&format!("  Attack: {}\n", f.attack_vector));
        out.push_str(&format!("  Why:    {}\n", f.rationale));
        out.push_str(&format!("  Fix:    {}\n", f.remediation));
        if !f.snippet.is_empty() {
            out.push_str("  Code:\n");
            for sline in f.snippet.lines() {
                out.push_str(&format!("    {sline}\n"));
            }
        }
    }
    out
}
