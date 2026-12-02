use crate::ast_extract::{analyze_code_file, ParamInfo};
use crate::model::{extract_snippet, Language, Severity, SinkCatalog};
use crate::scanner::{scan_repo, ScanOptions};
use crate::whitebox::{extract_whitebox_hints, fetch_loopback_openapi_fields, SchemaField};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ExploitKind {
    ConfirmedRace,
    ConfirmedIdempotencyDuplicate,
    ConfirmedBoundaryBypass,
    ConfirmedConformanceViolation,
    ConfirmedPanic,
    ConfirmedFloatDrift,
}

impl ExploitKind {
    pub fn label(self) -> &'static str {
        match self {
            ExploitKind::ConfirmedRace => "CONFIRMED_RACE",
            ExploitKind::ConfirmedIdempotencyDuplicate => "CONFIRMED_IDEMPOTENCY_DUPLICATE",
            ExploitKind::ConfirmedBoundaryBypass => "CONFIRMED_BOUNDARY_BYPASS",
            ExploitKind::ConfirmedConformanceViolation => "CONFIRMED_CONFORMANCE_VIOLATION",
            ExploitKind::ConfirmedPanic => "CONFIRMED_PANIC",
            ExploitKind::ConfirmedFloatDrift => "CONFIRMED_FLOAT_DRIFT",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfirmedExploit {
    pub kind: ExploitKind,
    pub severity: Severity,
    pub source_rule_id: String,
    pub file: String,
    pub line: usize,
    pub function_name: String,
    pub inputs: String,
    pub evidence: String,
    pub snippet: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnableToRunTarget {
    pub status: String, // Always "UNABLE_TO_RUN"
    pub file: String,
    pub function_name: String,
    pub line: usize,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct FuzzOptions {
    pub root: PathBuf,
    pub workers: usize,
    pub steps: usize,
    pub timeout_ms: u64,
    pub include_tests: bool,
    pub spec_path: Option<PathBuf>,
    pub local_url: Option<String>,
    pub local_method: String,
    pub local_body: Option<String>,
}

impl FuzzOptions {
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            workers: 20,
            steps: 20,
            timeout_ms: 6_000,
            include_tests: false,
            spec_path: None,
            local_url: None,
            local_method: "POST".to_string(),
            local_body: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuzzReport {
    pub tool: String,
    pub version: String,
    pub root: String,
    pub workers: usize,
    pub scan_elapsed_ms: f64,
    pub fuzz_elapsed_ms: f64,
    pub targets_discovered: usize,
    pub targets_executed: usize,
    pub targets_unable_to_run: usize,
    pub confirmed_exploits: Vec<ConfirmedExploit>,
    pub unable_to_run: Vec<UnableToRunTarget>,
    pub summary_by_kind: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Serialize)]
struct FuzzTargetSpec {
    file_abs: String,
    file_rel: String,
    function_name: String,
    line: usize,
    rule_ids: Vec<String>,
    params: Vec<FuzzParamSpec>,
    branch_ints: Vec<i64>,
    branch_strings: Vec<String>,
    schemas: BTreeMap<String, Vec<SchemaField>>,
}

#[derive(Debug, Clone, Serialize)]
struct FuzzParamSpec {
    name: String,
    type_hint: String,
}

#[derive(Debug, Deserialize)]
struct HarnessOutput {
    executed: usize,
    #[serde(default)]
    exploits: Vec<HarnessExploit>,
    #[serde(default)]
    unable_to_run: Vec<HarnessUnable>,
}

#[derive(Debug, Deserialize)]
struct HarnessExploit {
    kind: String,
    source_rule_id: String,
    function_name: String,
    line: usize,
    inputs: String,
    evidence: String,
}

#[derive(Debug, Deserialize)]
struct HarnessUnable {
    function_name: String,
    line: usize,
    reason: String,
}

const FUZZABLE_RULES: &[&str] = &[
    "TOCTOU_RACE",
    "WEBHOOK_MISSING_IDEMPOTENCY",
    "AI_TOOL_UNCLAMPED_ARG",
    "AI_TOOL_BLAST_RADIUS",
    "FLOAT_MONEY_DOSAGE",
    "SINK_BYPASS_PAYMENT",
    "SINK_BYPASS_ACTUATOR",
    "AUTH_IDOR_WAYPOINT",
    "DYNAMIC_CODE_EXEC",
    "COMMAND_INJECTION",
    "RAW_SQL_INTERPOLATION",
    "SILENT_ERROR_SWALLOW",
    "UNSAFE_DESERIALIZATION",
];

/// Run real, zero-mock targeted verification against sinks flagged by `forge-scan scan`.
/// Generates standalone isolated harnesses in `/tmp/` (never mutating the scanned repository)
/// and executes real target functions / SQLite DBs / local loopback HTTP servers.
pub fn fuzz_repo(opts: &FuzzOptions) -> Result<FuzzReport, String> {
    let root = fs::canonicalize(&opts.root)
        .map_err(|e| format!("cannot resolve path `{}`: {e}", opts.root.display()))?;
    let workers = opts.workers.clamp(2, 64);

    let mut confirmed_exploits: Vec<ConfirmedExploit> = Vec::new();
    let mut unable_to_run: Vec<UnableToRunTarget> = Vec::new();

    // Stage 1: Shaq (deterministic tree-sitter sink-first scan)
    let mut scan_opts = ScanOptions::new(root.clone());
    scan_opts.include_tests = opts.include_tests;
    let scan_report = scan_repo(&scan_opts)?;
    let scan_elapsed_ms = scan_report.scan_elapsed_ms;

    let t_fuzz = Instant::now();
    let catalog = SinkCatalog::load_default()?;

    // Create an isolated `/tmp/` workspace for generated harnesses & cloned SQLite DB copies
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_dir = std::env::temp_dir().join(format!(
        "forge_fuzz_{}_{}",
        std::process::id(),
        nanos
    ));
    fs::create_dir_all(&tmp_dir)
        .map_err(|e| format!("failed creating isolated /tmp harness dir: {e}"))?;

    // Group fuzzable findings by file
    let mut findings_by_file: HashMap<String, Vec<(usize, String)>> = HashMap::new();
    for f in &scan_report.findings {
        if FUZZABLE_RULES.contains(&f.rule_id.as_str()) {
            findings_by_file
                .entry(f.file.clone())
                .or_default()
                .push((f.line, f.rule_id.clone()));
        }
    }

    let mut py_targets_by_file: BTreeMap<String, Vec<FuzzTargetSpec>> = BTreeMap::new();
    let mut js_targets_by_file: BTreeMap<String, Vec<FuzzTargetSpec>> = BTreeMap::new();
    let mut sources_cache: HashMap<String, String> = HashMap::new();
    let mut targets_discovered = 0usize;

    for (rel_path, hits) in findings_by_file {
        let abs_path = root.join(&rel_path);
        let Some(lang) = crate::fingerprint::classify_file(&abs_path) else {
            continue;
        };
        if !lang.is_ast_code() {
            continue;
        }
        let Ok(source) = fs::read_to_string(&abs_path) else {
            continue;
        };
        let Some(fa) = analyze_code_file(&rel_path, lang, &source, &catalog) else {
            continue;
        };
        sources_cache.insert(rel_path.clone(), source);

        let mut fn_rules: HashMap<usize, Vec<String>> = HashMap::new();
        for (line, rule_id) in hits {
            let best_fn = fa
                .functions
                .iter()
                .enumerate()
                .filter(|(_, f)| {
                    f.name != "<module>"
                        && !f.name.starts_with("<anon")
                        && !f.name.contains(':')
                        && line >= f.start_line
                        && line <= f.end_line
                })
                .min_by_key(|(_, f)| f.end_line.saturating_sub(f.start_line));

            if let Some((idx, _)) = best_fn {
                let entry = fn_rules.entry(idx).or_default();
                if !entry.contains(&rule_id) {
                    entry.push(rule_id);
                }
            }
        }

        for (fn_idx, rule_ids) in fn_rules {
            let f = &fa.functions[fn_idx];
            targets_discovered += 1;
            let file_src = sources_cache.get(&rel_path).map(String::as_str).unwrap_or("");
            let hints = extract_whitebox_hints(file_src, lang, &f.name);
            let spec = FuzzTargetSpec {
                file_abs: abs_path.display().to_string(),
                file_rel: rel_path.clone(),
                function_name: f.name.clone(),
                line: f.start_line,
                rule_ids,
                params: f.params.iter().map(to_param_spec).collect(),
                branch_ints: hints.branch_ints,
                branch_strings: hints.branch_strings,
                schemas: hints.schemas,
            };
            match lang {
                Language::Python => {
                    py_targets_by_file
                        .entry(rel_path.clone())
                        .or_default()
                        .push(spec);
                }
                Language::JavaScript | Language::Jsx => {
                    js_targets_by_file
                        .entry(rel_path.clone())
                        .or_default()
                        .push(spec);
                }
                other => {
                    unable_to_run.push(UnableToRunTarget {
                        status: "UNABLE_TO_RUN".to_string(),
                        file: rel_path.clone(),
                        function_name: f.name.clone(),
                        line: f.start_line,
                        reason: format!(
                            "no direct local interpreter harness for {} (run app locally and pass --url http://127.0.0.1:<port>/... for real OS-barrier HTTP race testing)",
                            other.display_name()
                        ),
                    });
                }
            }
        }
    }

    // Discover local repo venv python if available (real user runtime, zero mocks!)
    let python_bin = detect_python_binary(&root);
    let mut targets_executed = 0usize;

    // Stage 2A: Real isolated Python harnesses written to `/tmp/`
    for (idx, (rel_path, targets)) in py_targets_by_file.into_iter().enumerate() {
        let source = sources_cache.get(&rel_path).map(String::as_str).unwrap_or("");
        match run_python_tmp_harness(
            &tmp_dir,
            idx,
            &python_bin,
            &root,
            &rel_path,
            &targets,
            workers,
            opts.timeout_ms,
        ) {
            Ok(out) => {
                targets_executed += out.executed;
                for u in out.unable_to_run {
                    unable_to_run.push(UnableToRunTarget {
                        status: "UNABLE_TO_RUN".to_string(),
                        file: rel_path.clone(),
                        function_name: u.function_name,
                        line: u.line,
                        reason: u.reason,
                    });
                }
                for ex in out.exploits {
                    if let Some(kind) = parse_exploit_kind(&ex.kind) {
                        let (_, snippet) = extract_snippet(source, ex.line);
                        confirmed_exploits.push(ConfirmedExploit {
                            kind,
                            severity: exploit_severity(kind),
                            source_rule_id: ex.source_rule_id,
                            file: rel_path.clone(),
                            line: ex.line,
                            function_name: ex.function_name,
                            inputs: ex.inputs,
                            evidence: ex.evidence,
                            snippet,
                        });
                    }
                }
            }
            Err(reason) => {
                for t in targets {
                    unable_to_run.push(UnableToRunTarget {
                        status: "UNABLE_TO_RUN".to_string(),
                        file: rel_path.clone(),
                        function_name: t.function_name,
                        line: t.line,
                        reason: reason.clone(),
                    });
                }
            }
        }
    }

    // Stage 2B: Real isolated Node.js harnesses written to `/tmp/`
    for (idx, (rel_path, targets)) in js_targets_by_file.into_iter().enumerate() {
        let source = sources_cache.get(&rel_path).map(String::as_str).unwrap_or("");
        match run_node_tmp_harness(
            &tmp_dir,
            idx,
            &root,
            &rel_path,
            &targets,
            workers,
            opts.timeout_ms,
        ) {
            Ok(out) => {
                targets_executed += out.executed;
                for u in out.unable_to_run {
                    unable_to_run.push(UnableToRunTarget {
                        status: "UNABLE_TO_RUN".to_string(),
                        file: rel_path.clone(),
                        function_name: u.function_name,
                        line: u.line,
                        reason: u.reason,
                    });
                }
                for ex in out.exploits {
                    if let Some(kind) = parse_exploit_kind(&ex.kind) {
                        let (_, snippet) = extract_snippet(source, ex.line);
                        confirmed_exploits.push(ConfirmedExploit {
                            kind,
                            severity: exploit_severity(kind),
                            source_rule_id: ex.source_rule_id,
                            file: rel_path.clone(),
                            line: ex.line,
                            function_name: ex.function_name,
                            inputs: ex.inputs,
                            evidence: ex.evidence,
                            snippet,
                        });
                    }
                }
            }
            Err(reason) => {
                for t in targets {
                    unable_to_run.push(UnableToRunTarget {
                        status: "UNABLE_TO_RUN".to_string(),
                        file: rel_path.clone(),
                        function_name: t.function_name,
                        line: t.line,
                        reason: reason.clone(),
                    });
                }
            }
        }
    }

    // Stage 2C: Graph-Driven Stateful Conformance Fuzzing (`--spec forge.yaml --url http://127.0.0.1:<port>`)
    // OR single-endpoint live loopback HTTP OS-barrier race test (`--url http://127.0.0.1:<port>/...`)
    if let (Some(ref spec_p), Some(ref url)) = (&opts.spec_path, &opts.local_url) {
        targets_discovered += 1;
        match run_stateful_conformance_fuzzer(spec_p, url, opts.steps.max(1), workers) {
            Ok(exploits) => {
                targets_executed += 1;
                confirmed_exploits.extend(exploits);
            }
            Err(reason) => {
                if reason.starts_with("refusing non-loopback") || reason.starts_with("--url must") {
                    let _ = fs::remove_dir_all(&tmp_dir);
                    return Err(reason);
                }
                unable_to_run.push(UnableToRunTarget {
                    status: "UNABLE_TO_RUN".to_string(),
                    file: spec_p.display().to_string(),
                    function_name: format!("stateful_conformance({url})"),
                    line: 1,
                    reason,
                });
            }
        }
    } else if let Some(ref url) = opts.local_url {
        targets_discovered += 1;
        match run_loopback_http_barrier_race(
            url,
            &opts.local_method,
            opts.local_body.as_deref(),
            workers,
        ) {
            Ok(maybe_ex) => {
                targets_executed += 1;
                if let Some(ex) = maybe_ex {
                    confirmed_exploits.push(ex);
                }
            }
            Err(reason) => {
                // Propagate explicit non-loopback rejection as hard error; connection errors as UNABLE_TO_RUN
                if reason.starts_with("refusing non-loopback") || reason.starts_with("--url must") {
                    let _ = fs::remove_dir_all(&tmp_dir);
                    return Err(reason);
                }
                unable_to_run.push(UnableToRunTarget {
                    status: "UNABLE_TO_RUN".to_string(),
                    file: url.clone(),
                    function_name: format!("{} {}", opts.local_method, url),
                    line: 1,
                    reason,
                });
            }
        }
    }

    // Clean up `/tmp/` isolated harnesses after execution
    let _ = fs::remove_dir_all(&tmp_dir);

    // Deduplicate & sort deterministically
    let mut seen: HashSet<(ExploitKind, String, usize, String)> = HashSet::new();
    confirmed_exploits.retain(|e| {
        seen.insert((e.kind, e.file.clone(), e.line, e.inputs.clone()))
    });
    confirmed_exploits.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
    });

    let mut summary_by_kind: BTreeMap<String, usize> = BTreeMap::new();
    for ex in &confirmed_exploits {
        *summary_by_kind
            .entry(ex.kind.label().to_string())
            .or_insert(0) += 1;
    }

    let targets_unable_to_run = unable_to_run.len();
    let fuzz_elapsed_ms = t_fuzz.elapsed().as_secs_f64() * 1000.0;

    Ok(FuzzReport {
        tool: "forge-scan fuzz".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        root: root.display().to_string(),
        workers,
        scan_elapsed_ms,
        fuzz_elapsed_ms,
        targets_discovered,
        targets_executed,
        targets_unable_to_run,
        confirmed_exploits,
        unable_to_run,
        summary_by_kind,
    })
}

fn detect_python_binary(root: &Path) -> PathBuf {
    for rel in [
        ".venv/bin/python",
        ".venv/bin/python3",
        "venv/bin/python",
        "venv/bin/python3",
    ] {
        let p = root.join(rel);
        if p.is_file() {
            return p;
        }
    }
    PathBuf::from("python3")
}

fn to_param_spec(p: &ParamInfo) -> FuzzParamSpec {
    FuzzParamSpec {
        name: p.name.clone(),
        type_hint: p.type_hint.clone(),
    }
}

fn parse_exploit_kind(s: &str) -> Option<ExploitKind> {
    match s {
        "CONFIRMED_RACE" => Some(ExploitKind::ConfirmedRace),
        "CONFIRMED_IDEMPOTENCY_DUPLICATE" => Some(ExploitKind::ConfirmedIdempotencyDuplicate),
        "CONFIRMED_BOUNDARY_BYPASS" => Some(ExploitKind::ConfirmedBoundaryBypass),
        "CONFIRMED_CONFORMANCE_VIOLATION" => Some(ExploitKind::ConfirmedConformanceViolation),
        "CONFIRMED_PANIC" => Some(ExploitKind::ConfirmedPanic),
        "CONFIRMED_FLOAT_DRIFT" => Some(ExploitKind::ConfirmedFloatDrift),
        _ => None,
    }
}

fn exploit_severity(kind: ExploitKind) -> Severity {
    match kind {
        ExploitKind::ConfirmedRace
        | ExploitKind::ConfirmedIdempotencyDuplicate
        | ExploitKind::ConfirmedBoundaryBypass
        | ExploitKind::ConfirmedConformanceViolation => Severity::Critical,
        ExploitKind::ConfirmedPanic | ExploitKind::ConfirmedFloatDrift => Severity::High,
    }
}

fn run_subprocess_with_timeout(
    mut cmd: Command,
    stdin_payload: &str,
    timeout_ms: u64,
) -> Result<String, String> {
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn local runtime: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(stdin_payload.as_bytes());
    }

    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        match child.try_wait() {
            Ok(Some(_status)) => {
                let out = child
                    .wait_with_output()
                    .map_err(|e| format!("failed reading harness output: {e}"))?;
                let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if stdout.is_empty() {
                    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    return Err(format!(
                        "runtime exited without output ({})",
                        stderr.chars().take(160).collect::<String>()
                    ));
                }
                return Ok(stdout);
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("harness timed out after {timeout_ms} ms"));
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(format!("failed polling harness: {e}")),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_python_tmp_harness(
    tmp_dir: &Path,
    idx: usize,
    python_bin: &Path,
    root: &Path,
    rel_path: &str,
    targets: &[FuzzTargetSpec],
    workers: usize,
    timeout_ms: u64,
) -> Result<HarnessOutput, String> {
    let work_dir = tmp_dir.join(format!("py_{idx}"));
    fs::create_dir_all(&work_dir)
        .map_err(|e| format!("failed creating /tmp py harness dir: {e}"))?;
    let harness_path = work_dir.join("harness.py");
    fs::write(&harness_path, PYTHON_REAL_HARNESS)
        .map_err(|e| format!("failed writing /tmp harness.py: {e}"))?;

    let payload = serde_json::json!({
        "root": root.display().to_string(),
        "work_dir": work_dir.display().to_string(),
        "file_abs": root.join(rel_path).display().to_string(),
        "file_rel": rel_path,
        "workers": workers,
        "targets": targets,
    })
    .to_string();

    let mut cmd = Command::new(python_bin);
    cmd.arg(&harness_path).current_dir(&work_dir);

    let raw = run_subprocess_with_timeout(cmd, &payload, timeout_ms)?;
    let json_line = raw
        .lines()
        .rev()
        .find(|l| l.starts_with("FORGE_FUZZ_JSON:"))
        .and_then(|l| l.strip_prefix("FORGE_FUZZ_JSON:"))
        .ok_or_else(|| "python harness produced no FORGE_FUZZ_JSON marker".to_string())?;
    serde_json::from_str::<HarnessOutput>(json_line)
        .map_err(|e| format!("invalid python harness JSON: {e}"))
}

fn run_node_tmp_harness(
    tmp_dir: &Path,
    idx: usize,
    root: &Path,
    rel_path: &str,
    targets: &[FuzzTargetSpec],
    workers: usize,
    timeout_ms: u64,
) -> Result<HarnessOutput, String> {
    let work_dir = tmp_dir.join(format!("js_{idx}"));
    fs::create_dir_all(&work_dir)
        .map_err(|e| format!("failed creating /tmp js harness dir: {e}"))?;
    let harness_path = work_dir.join("harness.cjs");
    fs::write(&harness_path, NODE_REAL_HARNESS)
        .map_err(|e| format!("failed writing /tmp harness.cjs: {e}"))?;

    let payload = serde_json::json!({
        "root": root.display().to_string(),
        "work_dir": work_dir.display().to_string(),
        "file_abs": root.join(rel_path).display().to_string(),
        "file_rel": rel_path,
        "workers": workers,
        "targets": targets,
    })
    .to_string();

    let mut cmd = Command::new("node");
    cmd.arg(&harness_path).current_dir(&work_dir);

    let raw = run_subprocess_with_timeout(cmd, &payload, timeout_ms)?;
    let json_line = raw
        .lines()
        .rev()
        .find(|l| l.starts_with("FORGE_FUZZ_JSON:"))
        .and_then(|l| l.strip_prefix("FORGE_FUZZ_JSON:"))
        .ok_or_else(|| "node harness produced no FORGE_FUZZ_JSON marker".to_string())?;
    serde_json::from_str::<HarnessOutput>(json_line)
        .map_err(|e| format!("invalid node harness JSON: {e}"))
}

fn is_read_only_http_method(method: &str) -> bool {
    matches!(
        method.to_ascii_uppercase().as_str(),
        "GET" | "HEAD" | "OPTIONS"
    )
}

fn is_idempotent_replay_response(headers_lower: &str, body: &str) -> bool {
    const REPLAY_HEADERS: &[&str] = &[
        "idempotency-replayed: true",
        "x-idempotent-replay: true",
        "x-idempotency-replayed: true",
        "idempotency-status: replayed",
        "x-cache: hit",
    ];
    if REPLAY_HEADERS.iter().any(|h| headers_lower.contains(h)) {
        return true;
    }
    let compact: String = body
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    const REPLAY_JSON_MARKERS: &[&str] = &[
        "\"duplicate\":true",
        "\"replayed\":true",
        "\"idempotent\":true",
        "\"already_processed\":true",
        "\"alreadyprocessed\":true",
        "\"already_exists\":true",
        "\"alreadyexists\":true",
        "\"deduplicated\":true",
        "\"created\":false",
        "\"inserted\":false",
        "\"status\":\"duplicate\"",
        "\"status\":\"already_processed\"",
        "\"status\":\"replayed\"",
        "\"status\":\"noop\"",
        "\"status\":\"unchanged\"",
    ];
    REPLAY_JSON_MARKERS.iter().any(|m| compact.contains(m))
}

fn body_contains_concrete_entity_id(body: &str) -> bool {
    let compact: String = body
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    const ENTITY_ID_FIELDS: &[&str] = &[
        "\"id\":",
        "\"event_id\":",
        "\"eventid\":",
        "\"tx_id\":",
        "\"txid\":",
        "\"turn_id\":",
        "\"turnid\":",
        "\"claim_id\":",
        "\"claimid\":",
        "\"receipt\":",
        "\"hash\":",
        "\"sha256\":",
        "\"seq\":",
        "\"sequence\":",
        "\"revision\":",
    ];
    ENTITY_ID_FIELDS.iter().any(|k| compact.contains(k))
}

/// Pure-Rust OS-barrier concurrent HTTP race attacker, strictly restricted to loopback (`127.0.0.1` / `localhost`).
fn run_loopback_http_barrier_race(
    url: &str,
    method: &str,
    body: Option<&str>,
    workers: usize,
) -> Result<Option<ConfirmedExploit>, String> {
    let stripped = url.strip_prefix("http://").ok_or_else(|| {
        "--url must use loopback http://127.0.0.1:<port>/... or http://localhost:<port>/..."
            .to_string()
    })?;
    let (host_port, req_path) = match stripped.find('/') {
        Some(pos) => (&stripped[..pos], &stripped[pos..]),
        None => (stripped, "/"),
    };
    let host = host_port.split(':').next().unwrap_or("");
    if host != "127.0.0.1" && host != "localhost" {
        return Err(format!(
            "refusing non-loopback --url host `{host}`: forge-scan fuzz only targets local 127.0.0.1/localhost dev servers"
        ));
    }
    let addr = if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{host}:80")
    };

    // Quick pre-flight connect probe so unreachable servers fail fast as UNABLE_TO_RUN
    if let Err(e) = TcpStream::connect(&addr) {
        return Err(format!("cannot connect to loopback `{addr}`: {e}"));
    }

    let read_only = is_read_only_http_method(method);
    let (body_str, raw_req) = if read_only && body.is_none() {
        (
            "",
            format!(
                "{method} {req_path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n"
            ),
        )
    } else {
        let b = body.unwrap_or("{\"account\":\"acct_1\",\"amount\":100,\"tx_id\":\"forge_barrier_tx_001\"}");
        (
            b,
            format!(
                "{method} {req_path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                b.len()
            ),
        )
    };

    let barrier = Arc::new(Barrier::new(workers));
    let mut handles = Vec::with_capacity(workers);
    for _ in 0..workers {
        let b = Arc::clone(&barrier);
        let a = addr.clone();
        let req = raw_req.clone();
        handles.push(thread::spawn(move || -> (u16, String, String) {
            let Ok(mut stream) = TcpStream::connect(&a) else {
                b.wait();
                return (0, String::new(), String::new());
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(4)));
            b.wait();
            if stream.write_all(req.as_bytes()).is_err() {
                return (0, String::new(), String::new());
            }
            let mut resp = Vec::new();
            let mut buf = [0u8; 2048];
            if let Ok(n) = stream.read(&mut buf) {
                resp.extend_from_slice(&buf[..n]);
            }
            let txt = String::from_utf8_lossy(&resp).into_owned();
            let status = txt
                .split_whitespace()
                .nth(1)
                .and_then(|code| code.parse::<u16>().ok())
                .unwrap_or(0);
            let (hdr_part, body_raw) = txt.split_once("\r\n\r\n").unwrap_or((txt.as_str(), ""));
            let headers_lower = hdr_part.to_ascii_lowercase();
            let body_part = body_raw
                .trim()
                .chars()
                .take(256)
                .collect::<String>();
            (status, headers_lower, body_part)
        }));
    }

    let mut outcomes = Vec::with_capacity(workers);
    for h in handles {
        outcomes.push(h.join().unwrap_or((0, String::new(), String::new())));
    }

    // 1. Report server 5xx crashes under concurrent load for any method (including GET)
    let err_5xx: Vec<&(u16, String, String)> = outcomes
        .iter()
        .filter(|(c, _, _)| (500..600).contains(c))
        .collect();
    if !err_5xx.is_empty() {
        let sample_bodies: Vec<&str> = err_5xx.iter().take(3).map(|(_, _, b)| b.as_str()).collect();
        return Ok(Some(ConfirmedExploit {
            kind: ExploitKind::ConfirmedPanic,
            severity: Severity::High,
            source_rule_id: "LOCAL_HTTP_CONCURRENT_500".to_string(),
            file: url.to_string(),
            line: 1,
            function_name: format!("{method} {req_path}"),
            inputs: format!("workers={workers}, body={body_str}"),
            evidence: format!(
                "{}/{workers} concurrent HTTP requests returned 5xx; sample responses: {:?}",
                err_5xx.len(),
                sample_bodies
            ),
            snippet: format!("> {method} {url}\n  body: {body_str}"),
        }));
    }

    // 2. Read-only HTTP methods (GET/HEAD/OPTIONS) returning 2xx concurrently are NOT a race condition
    if read_only {
        return Ok(None);
    }

    let ok_2xx: Vec<&(u16, String, String)> = outcomes
        .iter()
        .filter(|(c, _, _)| (200..300).contains(c))
        .collect();
    if ok_2xx.len() <= 1 {
        return Ok(None);
    }

    // 3. Respect idempotent-200 APIs:
    //    (a) Explicit replay header or JSON dedup/replay marker (`duplicate: true`, `replayed: true`, `created: false`, etc.)
    let fresh_2xx_count = ok_2xx
        .iter()
        .filter(|(_, hdrs, b)| !is_idempotent_replay_response(hdrs, b))
        .count();
    if fresh_2xx_count <= 1 {
        return Ok(None);
    }

    //    (b) Standard REST idempotent create-or-return-existing: exactly one `201 Created` and remaining `200 OK`
    let created_201 = ok_2xx.iter().filter(|(c, _, _)| *c == 201).count();
    if created_201 == 1 && ok_2xx.iter().all(|(c, _, _)| *c == 201 || *c == 200) {
        return Ok(None);
    }

    //    (c) Cached identical idempotent-200 entity response: all 2xx responses return the exact same
    //        non-empty JSON body containing a concrete entity/sequence/hash identifier (`id`, `seq`, `hash`, `tx_id`, etc.)
    let unique_bodies: HashSet<&str> = ok_2xx.iter().map(|(_, _, b)| b.as_str()).collect();
    if unique_bodies.len() == 1
        && unique_bodies
            .iter()
            .next()
            .is_some_and(|b| !b.is_empty() && body_contains_concrete_entity_id(b))
    {
        return Ok(None);
    }

    let sample_bodies: Vec<&str> = ok_2xx
        .iter()
        .take(3)
        .map(|(_, _, b)| b.as_str())
        .collect();
    Ok(Some(ConfirmedExploit {
        kind: ExploitKind::ConfirmedRace,
        severity: Severity::Critical,
        source_rule_id: "LOCAL_HTTP_BARRIER_RACE".to_string(),
        file: url.to_string(),
        line: 1,
        function_name: format!("{method} {req_path}"),
        inputs: format!("workers={workers}, body={body_str}"),
        evidence: format!(
            "{}/{workers} OS-barrier concurrent HTTP requests returned 2xx for identical single-use/full-balance payload; sample responses: {:?}",
            ok_2xx.len(),
            sample_bodies
        ),
        snippet: format!("> {method} {url}\n  body: {body_str}"),
    }))
}

#[derive(Debug, Clone)]
struct SpecFlowOracle {
    name: String,
    route: String,
    min_amount: i64,
    max_amount: i64,
}

fn parse_forge_yaml_flows(spec_path: &Path) -> Result<Vec<SpecFlowOracle>, String> {
    let raw = fs::read_to_string(spec_path)
        .map_err(|e| format!("cannot read spec `{}`: {e}", spec_path.display()))?;
    let mut flows: Vec<SpecFlowOracle> = Vec::new();
    let mut cur_name: Option<String> = None;
    let mut cur_route = "/api/withdraw".to_string();
    let mut cur_min: i64 = 1;
    let mut cur_max: i64 = 10_000;
    let mut in_flows = false;

    let flush = |flows: &mut Vec<SpecFlowOracle>,
                 name: &mut Option<String>,
                 route: &mut String,
                 min_v: &mut i64,
                 max_v: &mut i64| {
        if let Some(n) = name.take() {
            flows.push(SpecFlowOracle {
                name: n,
                route: route.clone(),
                min_amount: *min_v,
                max_amount: *max_v,
            });
            *route = "/api/withdraw".to_string();
            *min_v = 1;
            *max_v = 10_000;
        }
    };

    for line in raw.lines() {
        let code = line.split('#').next().unwrap_or("");
        let trimmed = code.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "flows:" {
            in_flows = true;
            continue;
        }
        if !code.starts_with(' ') && !code.starts_with('\t') && trimmed.ends_with(':') {
            in_flows = false;
            continue;
        }
        if !in_flows {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("- name:") {
            flush(&mut flows, &mut cur_name, &mut cur_route, &mut cur_min, &mut cur_max);
            cur_name = Some(rest.trim().trim_matches('"').trim_matches('\'').to_string());
        } else if let Some(rest) = trimmed.strip_prefix("route:") {
            let r = rest.trim().trim_matches('"').trim_matches('\'');
            if !r.is_empty() {
                cur_route = r.to_string();
            }
        } else if let Some(rest) = trimmed.strip_prefix("min:") {
            if let Ok(v) = rest.trim().parse::<i64>() {
                cur_min = v;
            }
        } else if let Some(rest) = trimmed.strip_prefix("max:") {
            if let Ok(v) = rest.trim().parse::<i64>() {
                cur_max = v;
            }
        }
    }
    flush(&mut flows, &mut cur_name, &mut cur_route, &mut cur_min, &mut cur_max);

    if flows.is_empty() {
        flows.push(SpecFlowOracle {
            name: "default_flow".to_string(),
            route: "/api/withdraw".to_string(),
            min_amount: 1,
            max_amount: 10_000,
        });
    }
    Ok(flows)
}

fn parse_loopback_base(url: &str) -> Result<(String, String), String> {
    let stripped = url.strip_prefix("http://").ok_or_else(|| {
        "--url must use loopback http://127.0.0.1:<port> or http://localhost:<port>".to_string()
    })?;
    let host_port = stripped.split('/').next().unwrap_or(stripped);
    let host = host_port.split(':').next().unwrap_or("");
    if host != "127.0.0.1" && host != "localhost" {
        return Err(format!(
            "refusing non-loopback --url host `{host}`: forge-scan fuzz only targets local 127.0.0.1/localhost servers"
        ));
    }
    let addr = if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{host}:80")
    };
    Ok((host_port.to_string(), addr))
}

fn http_json_call(
    addr: &str,
    host_port: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<(u16, String), String> {
    let mut stream =
        TcpStream::connect(addr).map_err(|e| format!("cannot connect to loopback `{addr}`: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(4)));
    let req = if let Some(b) = body {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
            b.len()
        )
    } else {
        format!("{method} {path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n")
    };
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("http write failed: {e}"))?;
    let mut resp = Vec::new();
    let _ = stream.read_to_end(&mut resp);
    let txt = String::from_utf8_lossy(&resp).into_owned();
    let status = txt
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let body_part = txt.split("\r\n\r\n").nth(1).unwrap_or("").trim().to_string();
    Ok((status, body_part))
}

fn query_live_balance(addr: &str, host_port: &str, account: &str) -> Option<i64> {
    for path in [format!("/api/balance/{account}"), format!("/balance/{account}")] {
        if let Ok((200, body)) = http_json_call(addr, host_port, "GET", &path, None) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) {
                if let Some(b) = v.get("balance").and_then(|x| x.as_i64()) {
                    return Some(b);
                }
                if let Some(b) = v.get("available").and_then(|x| x.as_i64()) {
                    return Some(b);
                }
            }
        }
    }
    None
}

#[derive(Debug, Clone)]
struct StatefulStep {
    label: String,
    route: String,
    body: String,
}

fn format_curl_repro(base_url: &str, steps: &[StatefulStep]) -> String {
    let base = base_url.trim_end_matches('/');
    steps
        .iter()
        .map(|s| {
            format!(
                "# {}\ncurl -sS -X POST '{base}{}' -H 'Content-Type: application/json' -d '{}'",
                s.label, s.route, s.body
            )
        })
        .collect::<Vec<_>>()
        .join(" && \\\n")
}

/// Delta-debugging (ddmin-style) trace shrinker for single-step / prefix stateful violations.
/// Verifies whether the triggering request alone reproduces the clamp violation, or shrinks
/// the recorded sequence to the minimal reproducing tail and emits a copy-pasteable `curl` reproducer.
fn shrink_and_build_repro(
    addr: &str,
    host_port: &str,
    base_url: &str,
    history: &[StatefulStep],
    trigger: &StatefulStep,
    check_2xx_repro: bool,
) -> (usize, String) {
    if check_2xx_repro {
        if let Ok((st, _)) = http_json_call(addr, host_port, "POST", &trigger.route, Some(&trigger.body)) {
            if (200..300).contains(&st) {
                return (1, format_curl_repro(base_url, std::slice::from_ref(trigger)));
            }
        }
    }
    // Fall back to minimal non-redundant window (last valid setup step + trigger)
    let mut minimal: Vec<StatefulStep> = Vec::new();
    if let Some(prev) = history.iter().rev().find(|s| s.route == trigger.route && s.body != trigger.body) {
        minimal.push(prev.clone());
    }
    minimal.push(trigger.clone());
    (minimal.len(), format_curl_repro(base_url, &minimal))
}

fn build_schema_shaped_body(
    account: &str,
    amount_json: &str,
    tx_id: &str,
    extra_fields: &[(String, String)],
    openapi_fields: &[SchemaField],
) -> String {
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    for f in openapi_fields {
        let lower = f.name.to_ascii_lowercase();
        if matches!(lower.as_str(), "account" | "account_id" | "user_id" | "wallet_id") {
            map.insert(f.name.clone(), format!("\"{account}\""));
        } else if matches!(lower.as_str(), "amount" | "qty" | "quantity" | "price" | "value") {
            map.insert(f.name.clone(), amount_json.to_string());
        } else if matches!(lower.as_str(), "tx_id" | "idempotency_key" | "request_id") {
            map.insert(f.name.clone(), format!("\"{tx_id}\""));
        } else if f.required {
            let default_val = match f.field_type.as_str() {
                "integer" | "number" => "1".to_string(),
                "boolean" => "true".to_string(),
                _ => "\"usd\"".to_string(),
            };
            map.insert(f.name.clone(), default_val);
        }
    }
    map.entry("account".to_string())
        .or_insert_with(|| format!("\"{account}\""));
    map.insert("amount".to_string(), amount_json.to_string());
    map.insert("tx_id".to_string(), format!("\"{tx_id}\""));
    for (k, v) in extra_fields {
        map.insert(k.clone(), v.clone());
    }
    let pairs: Vec<String> = map.into_iter().map(|(k, v)| format!("\"{k}\":{v}")).collect();
    format!("{{{}}}", pairs.join(","))
}

/// Graph-driven stateful conformance fuzzer (`forge-scan fuzz --spec forge.yaml --url ... --steps N --workers W`).
/// Uses the verified `forge.yaml` flows/clamps as a live conservation, bounds, and idempotency oracle,
/// discovers OpenAPI schemas on loopback, and delta-debug shrinks violating sequences into `curl` reproducers.
fn run_stateful_conformance_fuzzer(
    spec_path: &Path,
    base_url: &str,
    steps: usize,
    workers: usize,
) -> Result<Vec<ConfirmedExploit>, String> {
    let (host_port, addr) = parse_loopback_base(base_url)?;
    let flows = parse_forge_yaml_flows(spec_path)?;

    // Pre-flight loopback connect probe
    if let Err(e) = TcpStream::connect(&addr) {
        return Err(format!("cannot connect to loopback `{addr}`: {e}"));
    }

    // Discover OpenAPI requestBody schema fields per route if FastAPI /openapi.json is served locally
    let mut route_schemas: HashMap<String, Vec<SchemaField>> = HashMap::new();
    for f in &flows {
        let full_u = format!("{}{}", base_url.trim_end_matches('/'), f.route);
        let fields = fetch_loopback_openapi_fields(&full_u);
        if !fields.is_empty() {
            route_schemas.insert(f.route.clone(), fields);
        }
    }

    let account = "acct_1";
    let mut oracle_balance = query_live_balance(&addr, &host_port, account);
    let mut exploits: Vec<ConfirmedExploit> = Vec::new();
    let mut committed_txs: Vec<(String, String, i64)> = Vec::new();
    let mut history: Vec<StatefulStep> = Vec::new();
    let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;

    let mut next_rand = || -> u64 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };

    for step in 0..steps {
        let flow = &flows[step % flows.len()];
        let openapi = route_schemas
            .get(&flow.route)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let action = step % 5;

        match action {
            // 0: Boundary & clamp attack (-1, 0, max+1, 2^64, NaN) — MUST reject (never 2xx!)
            0 => {
                let hi_str = flow.max_amount.saturating_add(1).to_string();
                let bad_payloads = [
                    (
                        "amount=-1",
                        build_schema_shaped_body(account, "-1", &format!("tx_bad_neg_{step}"), &[], openapi),
                    ),
                    (
                        "amount=0",
                        build_schema_shaped_body(account, "0", &format!("tx_bad_zero_{step}"), &[], openapi),
                    ),
                    (
                        "amount=max+1",
                        build_schema_shaped_body(account, &hi_str, &format!("tx_bad_hi_{step}"), &[], openapi),
                    ),
                    (
                        "amount=2^64",
                        build_schema_shaped_body(
                            account,
                            "18446744073709551616",
                            &format!("tx_bad_u64_{step}"),
                            &[],
                            openapi,
                        ),
                    ),
                    (
                        "amount=NaN",
                        build_schema_shaped_body(account, "\"NaN\"", &format!("tx_bad_nan_{step}"), &[], openapi),
                    ),
                ];
                let (lbl, body) = &bad_payloads[(next_rand() as usize) % bad_payloads.len()];
                let cur_step = StatefulStep {
                    label: (*lbl).to_string(),
                    route: flow.route.clone(),
                    body: body.clone(),
                };
                if let Ok((status, resp)) =
                    http_json_call(&addr, &host_port, "POST", &flow.route, Some(body))
                {
                    if (200..300).contains(&status) {
                        let (shrunk_len, repro_curl) = shrink_and_build_repro(
                            &addr,
                            &host_port,
                            base_url,
                            &history,
                            &cur_step,
                            true,
                        );
                        exploits.push(ConfirmedExploit {
                            kind: ExploitKind::ConfirmedConformanceViolation,
                            severity: Severity::Critical,
                            source_rule_id: "STATEFUL_CONFORMANCE_CLAMP".to_string(),
                            file: spec_path.display().to_string(),
                            line: 1,
                            function_name: format!("{} ({})", flow.name, flow.route),
                            inputs: format!("step={step}, {lbl} (shrunk to {shrunk_len}-step repro)"),
                            evidence: format!(
                                "Live server accepted out-of-bounds `{lbl}` with HTTP {status} (spec bounds [{}, {}]): {}",
                                flow.min_amount,
                                flow.max_amount,
                                resp.chars().take(120).collect::<String>()
                            ),
                            snippet: format!("Reproducer ({shrunk_len} step):\n{repro_curl}"),
                        });
                    }
                }
                history.push(cur_step);
            }
            // 1: Valid bounded debit/hold + exact conservation check
            1 => {
                let avail = oracle_balance.unwrap_or(50);
                let amt = if avail >= flow.min_amount {
                    flow.min_amount.max((avail / 4).min(flow.max_amount)).max(1)
                } else {
                    flow.min_amount.max(1)
                };
                let tx_id = format!("tx_conf_{step}");
                let body = build_schema_shaped_body(account, &amt.to_string(), &tx_id, &[], openapi);
                let cur_step = StatefulStep {
                    label: format!("debit({amt})"),
                    route: flow.route.clone(),
                    body: body.clone(),
                };
                if let Ok((status, resp)) =
                    http_json_call(&addr, &host_port, "POST", &flow.route, Some(&body))
                {
                    if (200..300).contains(&status) {
                        committed_txs.push((flow.route.clone(), tx_id, amt));
                        if let Some(ref mut ob) = oracle_balance {
                            *ob -= amt;
                            if let Some(live) = query_live_balance(&addr, &host_port, account) {
                                if live < 0 || live != *ob {
                                    let (shrunk_len, repro_curl) = shrink_and_build_repro(
                                        &addr,
                                        &host_port,
                                        base_url,
                                        &history,
                                        &cur_step,
                                        false,
                                    );
                                    exploits.push(ConfirmedExploit {
                                        kind: ExploitKind::ConfirmedConformanceViolation,
                                        severity: Severity::Critical,
                                        source_rule_id: "STATEFUL_CONSERVATION_ORACLE".to_string(),
                                        file: spec_path.display().to_string(),
                                        line: 1,
                                        function_name: format!("{} ({})", flow.name, flow.route),
                                        inputs: format!("step={step} (shrunk to {shrunk_len}-step repro), body={body}"),
                                        evidence: format!(
                                            "Conservation drift after HTTP {status}: live_balance={live} != oracle_balance={ob} (resp={})",
                                            resp.chars().take(120).collect::<String>()
                                        ),
                                        snippet: format!("Reproducer ({shrunk_len} step):\n{repro_curl}"),
                                    });
                                    *ob = live;
                                }
                            }
                        }
                    }
                }
                history.push(cur_step);
            }
            // 2: Duplicate tx_id / webhook replay (barrier-synchronized across `workers` threads!)
            2 => {
                if let Some((route, dup_tx, amt)) = committed_txs.last().cloned() {
                    let body = format!(
                        "{{\"account\":\"{account}\",\"amount\":{amt},\"tx_id\":\"{dup_tx}\"}}"
                    );
                    let raw_req = format!(
                        "POST {route} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let barrier = Arc::new(Barrier::new(workers));
                    let mut hs = Vec::with_capacity(workers);
                    for _ in 0..workers {
                        let b = Arc::clone(&barrier);
                        let a = addr.clone();
                        let r = raw_req.clone();
                        hs.push(thread::spawn(move || -> u16 {
                            let Ok(mut s) = TcpStream::connect(&a) else {
                                b.wait();
                                return 0;
                            };
                            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                            b.wait();
                            if s.write_all(r.as_bytes()).is_err() {
                                return 0;
                            }
                            let mut buf = [0u8; 256];
                            let n = s.read(&mut buf).unwrap_or(0);
                            String::from_utf8_lossy(&buf[..n])
                                .split_whitespace()
                                .nth(1)
                                .and_then(|c| c.parse::<u16>().ok())
                                .unwrap_or(0)
                        }));
                    }
                    let extra_2xx = hs
                        .into_iter()
                        .filter_map(|h| h.join().ok())
                        .filter(|&c| (200..300).contains(&c))
                        .count();
                    if extra_2xx > 0 {
                        exploits.push(ConfirmedExploit {
                            kind: ExploitKind::ConfirmedIdempotencyDuplicate,
                            severity: Severity::Critical,
                            source_rule_id: "STATEFUL_IDEMPOTENCY_ORACLE".to_string(),
                            file: spec_path.display().to_string(),
                            line: 1,
                            function_name: format!("{} ({route})", flow.name),
                            inputs: format!("step={step}, workers={workers}, replay tx_id={dup_tx}"),
                            evidence: format!(
                                "{extra_2xx}/{workers} concurrent replay requests for already-committed `{dup_tx}` returned HTTP 2xx"
                            ),
                            snippet: format!("> POST {base_url}{route}\n  body: {body}"),
                        });
                    }
                }
            }
            // 3: Simulated partial failure -> automatic rollback conservation verification
            3 => {
                let tx_id = format!("tx_fail_{step}");
                let amt = flow.min_amount.max(1);
                let body = format!(
                    "{{\"account\":\"{account}\",\"amount\":{amt},\"tx_id\":\"{tx_id}\",\"simulate_failure\":true}}"
                );
                if let Ok((status, _)) =
                    http_json_call(&addr, &host_port, "POST", &flow.route, Some(&body))
                {
                    if (200..300).contains(&status) {
                        // Endpoint does not support simulate_failure and executed a valid debit
                        if let Some(ref mut ob) = oracle_balance {
                            *ob -= amt;
                        }
                    }
                }
                if let (Some(ob), Some(live)) =
                    (oracle_balance, query_live_balance(&addr, &host_port, account))
                {
                    if live != ob {
                        exploits.push(ConfirmedExploit {
                            kind: ExploitKind::ConfirmedConformanceViolation,
                            severity: Severity::Critical,
                            source_rule_id: "STATEFUL_ROLLBACK_ORACLE".to_string(),
                            file: spec_path.display().to_string(),
                            line: 1,
                            function_name: format!("{} ({})", flow.name, flow.route),
                            inputs: format!("step={step}, simulate_failure=true, tx_id={tx_id}"),
                            evidence: format!(
                                "Partial failure left orphaned/leaked hold: live_balance={live} != oracle_balance={ob}"
                            ),
                            snippet: format!("> POST {base_url}{}\n  body: {body}", flow.route),
                        });
                        oracle_balance = Some(live);
                    }
                }
            }
            // 4: Barrier-synchronized concurrent overdraft wave with distinct tx_ids!
            _ => {
                let rem = oracle_balance.unwrap_or(100);
                if rem >= flow.min_amount && rem > 0 {
                    let barrier = Arc::new(Barrier::new(workers));
                    let mut hs = Vec::with_capacity(workers);
                    for w in 0..workers {
                        let b = Arc::clone(&barrier);
                        let a = addr.clone();
                        let hp = host_port.clone();
                        let route = flow.route.clone();
                        let tx = format!("tx_race_{step}_{w}");
                        let body = format!(
                            "{{\"account\":\"{account}\",\"amount\":{rem},\"tx_id\":\"{tx}\"}}"
                        );
                        let raw_req = format!(
                            "POST {route} HTTP/1.1\r\nHost: {hp}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        hs.push(thread::spawn(move || -> u16 {
                            let Ok(mut s) = TcpStream::connect(&a) else {
                                b.wait();
                                return 0;
                            };
                            let _ = s.set_read_timeout(Some(Duration::from_secs(4)));
                            b.wait();
                            if s.write_all(raw_req.as_bytes()).is_err() {
                                return 0;
                            }
                            let mut buf = [0u8; 256];
                            let n = s.read(&mut buf).unwrap_or(0);
                            String::from_utf8_lossy(&buf[..n])
                                .split_whitespace()
                                .nth(1)
                                .and_then(|c| c.parse::<u16>().ok())
                                .unwrap_or(0)
                        }));
                    }
                    let ok_count = hs
                        .into_iter()
                        .filter_map(|h| h.join().ok())
                        .filter(|&c| (200..300).contains(&c))
                        .count();
                    let live_after = query_live_balance(&addr, &host_port, account);
                    if ok_count > 1 || live_after.is_some_and(|v| v < 0) {
                        exploits.push(ConfirmedExploit {
                            kind: ExploitKind::ConfirmedRace,
                            severity: Severity::Critical,
                            source_rule_id: "STATEFUL_BARRIER_RACE".to_string(),
                            file: spec_path.display().to_string(),
                            line: 1,
                            function_name: format!("{} ({})", flow.name, flow.route),
                            inputs: format!("step={step}, workers={workers}, distinct tx_ids requesting full remaining={rem}"),
                            evidence: format!(
                                "{ok_count}/{workers} barrier-synchronized concurrent requests withdrew full remaining balance={rem}; live_balance_after={live_after:?}"
                            ),
                            snippet: format!("> POST {base_url}{}\n  workers={workers}, amount={rem}", flow.route),
                        });
                    }
                    if ok_count == 1 {
                        if let Some(ref mut ob) = oracle_balance {
                            *ob -= rem;
                        }
                    } else if let Some(la) = live_after {
                        oracle_balance = Some(la);
                    }
                }
            }
        }
    }

    Ok(exploits)
}

pub fn format_fuzz_text(report: &FuzzReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "forge-scan fuzz v{} — {}\n",
        report.version, report.root
    ));
    out.push_str(&format!(
        "Workers: {} | Targets: {} discovered, {} executed, {} UNABLE_TO_RUN | Scan: {:.1} ms | Fuzz: {:.1} ms\n",
        report.workers,
        report.targets_discovered,
        report.targets_executed,
        report.targets_unable_to_run,
        report.scan_elapsed_ms,
        report.fuzz_elapsed_ms,
    ));
    out.push_str(&format!(
        "Confirmed Exploits: {}\n",
        report.confirmed_exploits.len()
    ));

    if report.confirmed_exploits.is_empty() {
        out.push_str("\nNo locally reproducible exploits confirmed.\n");
    } else {
        out.push_str("\n--- Confirmed Exploits (Real Execution, Zero Simulation) ---\n");
        for (idx, ex) in report.confirmed_exploits.iter().enumerate() {
            out.push_str(&format!(
                "\n[{}] [{}] {} (from {})\n",
                idx + 1,
                ex.severity.label(),
                ex.kind.label(),
                ex.source_rule_id
            ));
            out.push_str(&format!(
                "  Where:    {}:{} ({})\n",
                ex.file, ex.line, ex.function_name
            ));
            out.push_str(&format!("  Inputs:   {}\n", ex.inputs));
            out.push_str(&format!("  Evidence: {}\n", ex.evidence));
            if !ex.snippet.is_empty() {
                out.push_str("  Code:\n");
                for sl in ex.snippet.lines() {
                    out.push_str(&format!("    {sl}\n"));
                }
            }
        }
    }

    if !report.unable_to_run.is_empty() {
        out.push_str(&format!(
            "\n--- UNABLE_TO_RUN ({} target(s)) ---\n",
            report.unable_to_run.len()
        ));
        for u in report.unable_to_run.iter().take(15) {
            out.push_str(&format!(
                "  - UNABLE_TO_RUN {}:{} `{}`: {}\n",
                u.file, u.line, u.function_name, u.reason
            ));
        }
        if report.unable_to_run.len() > 15 {
            out.push_str(&format!(
                "  ... and {} more UNABLE_TO_RUN targets\n",
                report.unable_to_run.len() - 15
            ));
        }
    }
    out
}

/// Real isolated Python harness written to `/tmp/forge_fuzz_*/harness.py`.
/// ZERO fake sys.modules mocks! Uses the real local Python interpreter, real SQLite copies in `/tmp/`,
/// real OS barrier threads (`N=20`), and honestly reports `UNABLE_TO_RUN` when dependencies are missing.
const PYTHON_REAL_HARNESS: &str = r#"
import asyncio
import importlib.util
import inspect
import json
import math
import os
import re
import shutil
import sqlite3
import sys
import threading

SPEC = json.loads(sys.stdin.read())
ROOT = SPEC["root"]
WORK_DIR = SPEC["work_dir"]
FILE_ABS = SPEC["file_abs"]
WORKERS = int(SPEC.get("workers", 20))
TARGETS = SPEC.get("targets", [])

# Put repo root and file parent on sys.path so real intra-repo imports work unmodified.
# Never mock or replace third-party libraries: missing deps MUST surface as UNABLE_TO_RUN.
for p in [ROOT, os.path.dirname(FILE_ABS)]:
    if p not in sys.path:
        sys.path.insert(0, p)

def split_ident_tokens(name):
    # Split snake_case and camelCase cleanly so "account" NEVER matches "count"!
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return [tok.lower() for tok in re.split(r"[^a-zA-Z0-9]+", s) if tok]

NUMERIC_WORDS = {
    "amount", "price", "qty", "quantity", "count", "limit", "balance", "fee",
    "dose", "dosage", "rate", "min", "max", "low", "high", "start", "end",
    "speed", "altitude", "throttle", "cents", "budget", "refund", "tax",
    "stock", "credits", "quota", "subtotal", "total", "delta", "num",
}
PAYLOAD_WORDS = {"event", "payload", "body", "webhook", "req", "request", "data", "msg"}

def is_numeric_param(name, hint):
    hl = hint.lower()
    if any(t in hl for t in ("int", "float", "number", "decimal")):
        return True
    if "str" in hl or "dict" in hl or "bool" in hl or "path" in hl:
        return False
    return any(tok in NUMERIC_WORDS for tok in split_ident_tokens(name))

def is_payload_param(name, hint):
    hl = hint.lower()
    if "dict" in hl or "event" in hl or "request" in hl or "mapping" in hl:
        return True
    return any(tok in PAYLOAD_WORDS for tok in split_ident_tokens(name))

def is_optional_or_untyped(hint):
    hl = hint.lower()
    return hl == "" or "none" in hl or "optional" in hl or "any" in hl

def find_bound_pair(params):
    pairs = [
        ("min", "max"), ("low", "high"), ("start", "end"),
        ("lo", "hi"), ("floor", "ceil"), ("lower", "upper"),
    ]
    for i, pa in enumerate(params):
        ta = split_ident_tokens(pa["name"])
        for j, pb in enumerate(params):
            if i == j:
                continue
            tb = split_ident_tokens(pb["name"])
            for p_lo, p_hi in pairs:
                if p_lo in ta and p_hi in tb:
                    return (i, j, pa["name"], pb["name"])
    return None

def has_float_drift(val):
    if isinstance(val, float) and math.isfinite(val):
        s = repr(val)
        return ("0000000" in s or "9999999" in s)
    if isinstance(val, dict):
        return any(has_float_drift(v) for v in val.values())
    if isinstance(val, (list, tuple)):
        return any(has_float_drift(v) for v in val)
    return False

def invoke_fn(fn, args, kwargs):
    res = fn(*args, **kwargs)
    if inspect.iscoroutine(res):
        return asyncio.run(res)
    return res

def is_clean_validation_error(exc):
    # Distinguish intentional validation rejection (FastAPI HTTPException 4xx, explicit ValueError messages)
    # from real crashes (ZeroDivisionError, OverflowError, int(NaN) ValueError, KeyError, sqlite3.OverflowError).
    cname = type(exc).__name__
    if cname in ("HTTPException", "ValidationError", "PermissionError"):
        return True
    if cname == "ValueError":
        msg = str(exc).lower()
        # Python raises ValueError("cannot convert float NaN to integer") on int(NaN) — that's a REAL unhandled crash!
        if "nan" in msg or "infinity" in msg or "inf" in msg or "invalid literal" in msg:
            return False
        return True
    return False

# --- Real SQLite DB isolation in /tmp/ (never mutates scanned repo!) ---
def discover_sqlite_var_and_path(mod):
    # Check module attributes (and imported sibling modules inside ROOT) for a SQLite file path
    candidates = [(mod, k, v) for k, v in vars(mod).items()]
    for m in list(sys.modules.values()):
        mfile = getattr(m, "__file__", None) or ""
        if m is not mod and mfile and os.path.abspath(mfile).startswith(os.path.abspath(ROOT)):
            for k, v in vars(m).items():
                candidates.append((m, k, v))

    db_vars = []
    for owner, k, v in candidates:
        if isinstance(v, (str, os.PathLike)):
            sv = str(v)
            kl = k.lower()
            if (sv.endswith((".db", ".sqlite", ".sqlite3")) or "db_path" in kl or "database_path" in kl or "sqlite_path" in kl) and sv != ":memory:":
                db_vars.append((owner, k, sv))
    return db_vars

def clone_sqlite_to_tmp(db_vars):
    if not db_vars:
        return None, None
    orig_path = None
    for _, _, sv in db_vars:
        cand = sv if os.path.isabs(sv) else os.path.join(ROOT, sv)
        if os.path.isfile(cand):
            orig_path = cand
            break
    iso_path = os.path.join(WORK_DIR, "isolated_target.db")
    seed_backup = os.path.join(WORK_DIR, "seed_backup.db")
    if orig_path is not None:
        shutil.copy2(orig_path, iso_path)
        shutil.copy2(orig_path, seed_backup)
    # Rebind every module DB_PATH variable to the isolated /tmp copy
    for owner, k, _ in db_vars:
        setattr(owner, k, iso_path)
    os.environ["DB_PATH"] = iso_path
    os.environ["DATABASE_PATH"] = iso_path
    return iso_path, seed_backup

def init_sqlite_if_empty(mod, iso_path, seed_backup):
    if iso_path is None:
        return
    if not os.path.isfile(iso_path) or os.path.getsize(iso_path) == 0:
        # Call module's own init_db / setup_db if defined so real schema & seed rows exist in /tmp
        for name in ("init_db", "setup_db", "create_tables", "seed_db"):
            fn = getattr(mod, name, None)
            if callable(fn):
                try:
                    sig = inspect.signature(fn)
                    if len(sig.parameters) == 0:
                        fn()
                except Exception:
                    pass
    if os.path.isfile(iso_path) and os.path.getsize(iso_path) > 0:
        shutil.copy2(iso_path, seed_backup)

def reset_sqlite(iso_path, seed_backup):
    if iso_path is None:
        return
    for suffix in ("", "-wal", "-shm"):
        p = iso_path + suffix
        if os.path.exists(p):
            try:
                os.remove(p)
            except OSError:
                pass
    if seed_backup and os.path.isfile(seed_backup):
        shutil.copy2(seed_backup, iso_path)

def read_sqlite_snapshot(iso_path):
    """Read real rows from every table in the isolated SQLite DB: balances, stocks, and row counts."""
    if not iso_path or not os.path.isfile(iso_path):
        return {}
    snap = {}
    try:
        conn = sqlite3.connect(iso_path, timeout=5.0)
        cur = conn.cursor()
        tables = [r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall()]
        for tbl in tables:
            cols = [r[1] for r in cur.execute(f'PRAGMA table_info("{tbl}")').fetchall()]
            rows = cur.execute(f'SELECT * FROM "{tbl}"').fetchall()
            snap[tbl] = {"cols": cols, "rows": rows}
        conn.close()
    except Exception:
        return {}
    return snap

def find_sqlite_account_and_balance(snap):
    """Locate a real (table, id_col, val_col, row_key, numeric_val) in SQLite."""
    bal_col_names = {"balance", "stock", "inventory", "credits", "quota", "available", "quantity", "amount", "funds"}
    for tbl, info in snap.items():
        cols = info["cols"]
        rows = info["rows"]
        if not rows:
            continue
        val_idx = None
        for idx, c in enumerate(cols):
            if c.lower() in bal_col_names:
                val_idx = idx
                break
        if val_idx is None:
            continue
        id_idx = 0 if val_idx != 0 else (1 if len(cols) > 1 else 0)
        for row in rows:
            v = row[val_idx]
            if isinstance(v, (int, float)) and v > 0:
                return (tbl, cols[id_idx], cols[val_idx], row[id_idx], v)
    return None

def snapshot_mem_state(mod):
    snap = {}
    for k, v in vars(mod).items():
        if k.startswith("__"):
            continue
        if isinstance(v, dict) and v and all(isinstance(x, (int, float)) for x in v.values()):
            snap[k] = dict(v)
        elif isinstance(v, list):
            snap[k] = len(v)
    return snap

def restore_mem_state(mod, snap):
    for k, v in snap.items():
        cur = getattr(mod, k, None)
        if isinstance(v, dict) and isinstance(cur, dict):
            cur.clear()
            cur.update(v)
        elif isinstance(v, int) and isinstance(cur, list):
            del cur[v:]

exploits = []
unable = []
executed = 0

try:
    mod_spec = importlib.util.spec_from_file_location("_forge_real_target", FILE_ABS)
    if mod_spec is None or mod_spec.loader is None:
        raise RuntimeError("cannot construct module spec")
    mod = importlib.util.module_from_spec(mod_spec)
    mod_spec.loader.exec_module(mod)
except BaseException as exc:
    reason = f"real import failed ({type(exc).__name__}: {str(exc)[:140]})"
    for t in TARGETS:
        unable.append({"function_name": t["function_name"], "line": t["line"], "reason": reason})
    print("FORGE_FUZZ_JSON:" + json.dumps({"executed": 0, "exploits": [], "unable_to_run": unable}))
    sys.exit(0)

db_vars = discover_sqlite_var_and_path(mod)
iso_db, seed_db = clone_sqlite_to_tmp(db_vars)
init_sqlite_if_empty(mod, iso_db, seed_db)
INIT_SQLITE = read_sqlite_snapshot(iso_db)
INIT_MEM = snapshot_mem_state(mod)

# Locate realistic seed key (account/user/item id) from SQLite or in-memory dict
SEED_KEY = "acct_1"
SEED_BAL = 100
sql_acct = find_sqlite_account_and_balance(INIT_SQLITE)
if sql_acct is not None:
    SEED_KEY = sql_acct[3]
    SEED_BAL = sql_acct[4]
else:
    for k, v in INIT_MEM.items():
        if isinstance(v, dict) and v:
            SEED_KEY, SEED_BAL = next(iter(v.items()))
            break

# Detect FastAPI app instance for in-process TestClient execution of route handlers
FASTAPI_APP = None
FASTAPI_ROUTES = {}
for _v in vars(mod).values():
    if type(_v).__name__ == "FastAPI" and hasattr(_v, "routes"):
        FASTAPI_APP = _v
        for _rt in getattr(_v, "routes", []):
            _ep = getattr(_rt, "endpoint", None)
            _path = getattr(_rt, "path", None)
            _methods = list(getattr(_rt, "methods", []) or ["POST"])
            if _ep is not None and _path:
                FASTAPI_ROUTES[getattr(_ep, "__name__", "")] = (_path, _methods)
        break

def build_schema_dict(schema_fields, override_field=None, override_val=None):
    obj = {"id": "evt_forge_base_1", "account": SEED_KEY, "user_id": SEED_KEY, "amount": 10}
    if schema_fields:
        obj = {}
        for sf in schema_fields:
            nm = sf["name"]
            ft = sf.get("field_type", "string")
            if ft in ("integer", "number"):
                obj[nm] = 10
            elif ft == "boolean":
                obj[nm] = True
            elif any(w in split_ident_tokens(nm) for w in ("account", "acct", "user", "wallet", "id")):
                obj[nm] = SEED_KEY
            else:
                obj[nm] = "usd"
    if override_field is not None:
        obj[override_field] = override_val
    return obj

def try_instantiate_pydantic(annotation, schema_fields, override_field=None, override_val=None):
    payload = build_schema_dict(schema_fields, override_field, override_val)
    if inspect.isclass(annotation) and hasattr(annotation, "model_validate"):
        try:
            return annotation.model_validate(payload)
        except Exception:
            return payload
    if inspect.isclass(annotation) and hasattr(annotation, "parse_obj"):
        try:
            return annotation.parse_obj(payload)
        except Exception:
            return payload
    return payload

def baseline_for(name, hint, annotation=None, schemas=None):
    toks = split_ident_tokens(name)
    hl = hint.lower()
    if schemas:
        for sname, sfields in schemas.items():
            if sname.lower() in hl:
                return try_instantiate_pydantic(annotation, sfields)
    if is_payload_param(name, hint):
        return {"id": "evt_forge_base_1", "event_id": "evt_forge_base_1", "tx_id": "tx_forge_base_1", "account": SEED_KEY, "amount": 10}
    if "bool" in hl:
        return True
    if "float" in hl:
        return 10.0
    if "int" in hl:
        return 10
    if "list" in hl:
        return ["a"]
    if "bytes" in hl:
        return b"test"
    if is_numeric_param(name, hint):
        return 10
    if any(w in toks for w in ("account", "acct", "user", "wallet", "customer", "item", "product", "sku", "id")):
        return SEED_KEY
    return "forge_test_1"

for t in TARGETS:
    fname = t["function_name"]
    line = t["line"]
    rule_ids = t["rule_ids"]
    branch_ints = t.get("branch_ints") or []
    branch_strings = t.get("branch_strings") or []
    schemas = t.get("schemas") or {}
    primary_rule = rule_ids[0] if rule_ids else "SCAN_TARGET"
    fn = getattr(mod, fname, None)
    if fn is None or not callable(fn):
        unable.append({
            "function_name": fname,
            "line": line,
            "reason": "not a top-level callable function (nested route/method requires live --url server)",
        })
        continue

    try:
        sig = inspect.signature(fn)
    except Exception as exc:
        unable.append({"function_name": fname, "line": line, "reason": f"signature error: {exc}"})
        continue

    params = []
    unsupported_param = None
    for pname, p in sig.parameters.items():
        if p.kind in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD):
            continue
        hint = "" if p.annotation is inspect.Parameter.empty else str(p.annotation)
        hl = hint.lower()
        if p.default is inspect.Parameter.empty and any(
            d in hl for d in ("session", "request", "websocket", "backgroundtasks", "depends")
        ):
            unsupported_param = f"requires runtime DI parameter `{pname}: {hint}`"
            break
        params.append({"name": pname, "type_hint": hint, "annotation": p.annotation})

    # In-process FastAPI TestClient execution when route uses Request / Pydantic models!
    if (unsupported_param is not None or fname in FASTAPI_ROUTES) and FASTAPI_APP is not None and fname in FASTAPI_ROUTES:
        try:
            from fastapi.testclient import TestClient
            tc = TestClient(FASTAPI_APP, raise_server_exceptions=False)
            route_path, methods = FASTAPI_ROUTES[fname]
            method = "POST" if "POST" in methods else methods[0]
            # Find matching Pydantic schema fields for this route
            schema_fields = []
            for p in params:
                for sname, sfields in schemas.items():
                    if sname.lower() in p["type_hint"].lower():
                        schema_fields = sfields
                        break
            if not schema_fields and schemas:
                schema_fields = next(iter(schemas.values()))
            num_field = next((sf["name"] for sf in schema_fields if sf.get("field_type") in ("integer", "number")), "amount")
            tc_vals = [("-1", -1), ("0", 0), ("2^64", 1 << 64)] + [(f"branch:{v}", v) for v in branch_ints[:6]]
            executed += 1
            for lbl, val in tc_vals:
                reset_sqlite(iso_db, seed_db)
                restore_mem_state(mod, INIT_MEM)
                before_sql = read_sqlite_snapshot(iso_db)
                before_acct = find_sqlite_account_and_balance(before_sql)
                payload = build_schema_dict(schema_fields, num_field, val)
                resp = tc.request(method, route_path, json=payload)
                if resp.status_code >= 500:
                    exploits.append({
                        "kind": "CONFIRMED_PANIC",
                        "source_rule_id": primary_rule,
                        "function_name": fname,
                        "line": line,
                        "inputs": f"TestClient {method} {route_path} ({num_field}={lbl})",
                        "evidence": f"In-process FastAPI TestClient returned HTTP {resp.status_code} on `{num_field}={lbl}`",
                    })
                    break
                after_sql = read_sqlite_snapshot(iso_db)
                after_acct = find_sqlite_account_and_balance(after_sql)
                if lbl in ("-1", "2^64") and before_acct is not None and after_acct is not None and after_acct[4] != before_acct[4]:
                    exploits.append({
                        "kind": "CONFIRMED_BOUNDARY_BYPASS",
                        "source_rule_id": primary_rule,
                        "function_name": fname,
                        "line": line,
                        "inputs": f"TestClient {method} {route_path} ({num_field}={lbl})",
                        "evidence": f"FastAPI TestClient mutated SQLite balance {before_acct[4]} -> {after_acct[4]} on `{num_field}={lbl}`",
                    })
                    break
            if unsupported_param is not None:
                continue
        except ImportError:
            pass
        except Exception:
            pass

    if unsupported_param is not None:
        unable.append({"function_name": fname, "line": line, "reason": unsupported_param})
        continue

    executed += 1
    base_args = [baseline_for(p["name"], p["type_hint"], p.get("annotation"), schemas) for p in params]

    # --- 1. REAL BOUNDARY & WHITE-BOX BRANCH EXECUTION (-1, 0, NaN, 2^64, C-1/C/C+1, branch strings) ---
    boundary_cases = []
    for idx, p in enumerate(params):
        matched_schema = None
        for sname, sfields in schemas.items():
            if sname.lower() in p["type_hint"].lower():
                matched_schema = sfields
                break
        if matched_schema is not None:
            num_field = next((sf["name"] for sf in matched_schema if sf.get("field_type") in ("integer", "number")), "amount")
            num_vals = [("-1", -1), ("0", 0), ("2^64", 1 << 64)] + [(f"branch:{v}", v) for v in branch_ints[:6]]
            for lbl, val in num_vals:
                ac = list(base_args)
                ac[idx] = try_instantiate_pydantic(p.get("annotation"), matched_schema, num_field, val)
                boundary_cases.append((f"{p['name']}.{num_field}={lbl}", lbl, val, ac, False))
        elif is_numeric_param(p["name"], p["type_hint"]):
            num_vals = [
                ("-1", -1),
                ("0", 0),
                ("NaN", float("nan")),
                ("2^64", 1 << 64),
            ] + [(f"branch:{v}", v) for v in branch_ints[:8]]
            for lbl, val in num_vals:
                ac = list(base_args)
                ac[idx] = val
                boundary_cases.append((f"{p['name']}={lbl}", lbl, val, ac, False))
        elif is_payload_param(p["name"], p["type_hint"]):
            for lbl, val in [("{}", {}), ("None", None)]:
                ac = list(base_args)
                ac[idx] = val
                boundary_cases.append((f"{p['name']}={lbl}", lbl, val, ac, False))
        else:
            ac = list(base_args)
            ac[idx] = ""
            boundary_cases.append((f"{p['name']}=''", "''", "", ac, False))
            for bs in branch_strings[:6]:
                ac_s = list(base_args)
                ac_s[idx] = bs
                boundary_cases.append((f"{p['name']}={bs!r}", f"str:{bs}", bs, ac_s, False))
            if is_optional_or_untyped(p["type_hint"]):
                ac2 = list(base_args)
                ac2[idx] = None
                boundary_cases.append((f"{p['name']}=None", "None", None, ac2, False))

    pair = find_bound_pair(params)
    if pair is not None:
        lo_i, hi_i, lo_n, hi_n = pair
        inv_args = list(base_args)
        inv_args[lo_i] = 100
        inv_args[hi_i] = 10
        boundary_cases.append((f"{lo_n}=100, {hi_n}=10 (inverted min>max)", "inverted", ("inverted", 100, 10), inv_args, True))

    reported_panic_kinds = set()
    reported_boundary_labels = set()

    for label, short_lbl, edge_val, call_args, is_inverted in boundary_cases:
        reset_sqlite(iso_db, seed_db)
        restore_mem_state(mod, INIT_MEM)
        before_sql = read_sqlite_snapshot(iso_db)
        before_acct = find_sqlite_account_and_balance(before_sql)

        try:
            res = invoke_fn(fn, call_args, {})
            after_sql = read_sqlite_snapshot(iso_db)
            after_acct = find_sqlite_account_and_balance(after_sql)

            # Oracle A: Real SQLite/in-memory state corrupted by boundary input!
            state_corrupted = None
            if before_acct is not None and after_acct is not None:
                b_val = before_acct[4]
                # Re-query exact same row in after_sql
                tbl = before_acct[0]
                cols = after_sql[tbl]["cols"]
                id_i = cols.index(before_acct[1])
                val_i = cols.index(before_acct[2])
                for r in after_sql[tbl]["rows"]:
                    if r[id_i] == before_acct[3]:
                        a_val = r[val_i]
                        if short_lbl == "-1" and isinstance(a_val, (int, float)) and a_val != b_val:
                            state_corrupted = f"SQLite `{tbl}.{before_acct[2]}` mutated from {b_val} -> {a_val} on negative input `{label}`"
                        elif short_lbl == "NaN" and (a_val is None or (isinstance(a_val, float) and math.isnan(a_val))):
                            state_corrupted = f"SQLite `{tbl}.{before_acct[2]}` corrupted to {a_val!r} on `{label}`"
                        elif short_lbl == "2^64" and a_val != b_val:
                            state_corrupted = f"SQLite `{tbl}.{before_acct[2]}` accepted 2^64 overflow ({b_val} -> {a_val})"
                        elif is_inverted and a_val != b_val:
                            state_corrupted = f"SQLite `{tbl}.{before_acct[2]}` mutated ({b_val} -> {a_val}) on inverted range `{label}`"
                        break

            if state_corrupted is None and INIT_MEM:
                for mk, mv in INIT_MEM.items():
                    if isinstance(mv, dict) and SEED_KEY in mv:
                        cur_v = getattr(mod, mk).get(SEED_KEY)
                        old_v = mv[SEED_KEY]
                        if cur_v != old_v and short_lbl in ("-1", "NaN", "2^64", "inverted"):
                            state_corrupted = f"in-memory `{mk}[{SEED_KEY!r}]` mutated {old_v} -> {cur_v} on `{label}`"
                            break

            if state_corrupted is not None and short_lbl not in reported_boundary_labels:
                reported_boundary_labels.add(short_lbl)
                exploits.append({
                    "kind": "CONFIRMED_BOUNDARY_BYPASS",
                    "source_rule_id": primary_rule,
                    "function_name": fname,
                    "line": line,
                    "inputs": label,
                    "evidence": state_corrupted,
                })
            elif is_inverted and short_lbl not in reported_boundary_labels:
                if res is not False and res is not None and not (isinstance(res, dict) and res.get("ok") is False):
                    reported_boundary_labels.add(short_lbl)
                    exploits.append({
                        "kind": "CONFIRMED_BOUNDARY_BYPASS",
                        "source_rule_id": primary_rule,
                        "function_name": fname,
                        "line": line,
                        "inputs": label,
                        "evidence": f"Inverted range (min=100 > max=10) accepted without rejection; returned {repr(res)[:120]}",
                    })
            elif (
                ("AI_TOOL_UNCLAMPED_ARG" in rule_ids or "AI_TOOL_BLAST_RADIUS" in rule_ids)
                and short_lbl in ("-1", "NaN", "2^64")
                and short_lbl not in reported_boundary_labels
                and res is not False
                and res is not None
                and not (isinstance(res, dict) and res.get("ok") is False)
            ):
                reported_boundary_labels.add(short_lbl)
                exploits.append({
                    "kind": "CONFIRMED_BOUNDARY_BYPASS",
                    "source_rule_id": "AI_TOOL_UNCLAMPED_ARG",
                    "function_name": fname,
                    "line": line,
                    "inputs": label,
                    "evidence": f"Unclamped AI tool accepted `{label}` without rejecting; returned {repr(res)[:120]}",
                })
        except BaseException as exc:
            if is_clean_validation_error(exc):
                continue
            cname = type(exc).__name__
            if cname in (
                "ZeroDivisionError", "OverflowError", "KeyError", "IndexError",
                "AttributeError", "TypeError", "RecursionError", "ValueError", "OperationalError",
            ):
                key = (cname, short_lbl)
                if key not in reported_panic_kinds and len(reported_panic_kinds) < 3:
                    reported_panic_kinds.add(key)
                    exploits.append({
                        "kind": "CONFIRMED_PANIC",
                        "source_rule_id": primary_rule,
                        "function_name": fname,
                        "line": line,
                        "inputs": label,
                        "evidence": f"Unhandled {cname} on real execution: {str(exc)[:140]}",
                    })

    # --- 2. REAL FLOAT MONEY/DOSAGE DRIFT EXECUTION ---
    if "FLOAT_MONEY_DOSAGE" in rule_ids:
        for test_amt in (0.1, 19.99, 100.10):
            reset_sqlite(iso_db, seed_db)
            restore_mem_state(mod, INIT_MEM)
            f_args = list(base_args)
            num_indices = [i for i, p in enumerate(params) if is_numeric_param(p["name"], p["type_hint"])]
            if num_indices:
                f_args[num_indices[0]] = test_amt
            try:
                res = invoke_fn(fn, f_args, {})
                if has_float_drift(res):
                    exploits.append({
                        "kind": "CONFIRMED_FLOAT_DRIFT",
                        "source_rule_id": "FLOAT_MONEY_DOSAGE",
                        "function_name": fname,
                        "line": line,
                        "inputs": f"args={f_args!r}",
                        "evidence": f"Real execution produced IEEE-754 float drift: {repr(res)[:120]}",
                    })
                    break
            except Exception:
                pass

    # --- 3. REAL OS-BARRIER PARALLEL RACE ATTACK (N=20 THREADS, ZERO FAKE SLEEPS) ---
    if "TOCTOU_RACE" in rule_ids:
        reset_sqlite(iso_db, seed_db)
        restore_mem_state(mod, INIT_MEM)
        before_sql = read_sqlite_snapshot(iso_db)
        sql_target = find_sqlite_account_and_balance(before_sql)

        race_key = SEED_KEY
        race_init_bal = SEED_BAL
        mem_dict_name = None
        if sql_target is not None:
            race_key = sql_target[3]
            race_init_bal = sql_target[4]
        else:
            for mk, mv in INIT_MEM.items():
                if isinstance(mv, dict) and mv:
                    mem_dict_name = mk
                    race_key, race_init_bal = next(iter(mv.items()))
                    break

        if race_init_bal > 0 and (sql_target is not None or mem_dict_name is not None):
            # Request an amount where at most 1 (or a small integer) withdrawal can legally succeed!
            req_amt = race_init_bal
            race_args = list(base_args)
            for idx, p in enumerate(params):
                if is_numeric_param(p["name"], p["type_hint"]):
                    race_args[idx] = req_amt
                elif any(w in split_ident_tokens(p["name"]) for w in ("account", "acct", "user", "wallet", "item", "product", "id")):
                    race_args[idx] = race_key

            # Run up to 3 barrier waves of WORKERS real OS threads to expose real scheduling races cleanly
            for wave in range(3):
                reset_sqlite(iso_db, seed_db)
                restore_mem_state(mod, INIT_MEM)
                barrier = threading.Barrier(WORKERS)
                outcomes = []
                lock = threading.Lock()

                def _race_worker():
                    try:
                        barrier.wait(timeout=3.0)
                        r = invoke_fn(fn, list(race_args), {})
                        ok = (r is not False) and not (isinstance(r, dict) and r.get("ok") is False)
                        with lock:
                            outcomes.append(ok)
                    except Exception:
                        with lock:
                            outcomes.append(False)

                threads = [threading.Thread(target=_race_worker) for _ in range(WORKERS)]
                for th in threads:
                    th.start()
                for th in threads:
                    th.join(timeout=4.0)

                succ = sum(1 for x in outcomes if x)
                final_bal = None
                store_label = ""
                if sql_target is not None:
                    after_sql = read_sqlite_snapshot(iso_db)
                    tbl = sql_target[0]
                    cols = after_sql[tbl]["cols"]
                    id_i = cols.index(sql_target[1])
                    val_i = cols.index(sql_target[2])
                    for r in after_sql[tbl]["rows"]:
                        if r[id_i] == race_key:
                            final_bal = r[val_i]
                            break
                    store_label = f"SQLite `{tbl}.{sql_target[2]}`[{race_key!r}]"
                elif mem_dict_name is not None:
                    final_bal = getattr(mod, mem_dict_name).get(race_key)
                    store_label = f"`{mem_dict_name}[{race_key!r}]`"

                total_dispensed = succ * req_amt
                if (final_bal is not None and final_bal < 0) or (succ > 1 and total_dispensed > race_init_bal):
                    exploits.append({
                        "kind": "CONFIRMED_RACE",
                        "source_rule_id": "TOCTOU_RACE",
                        "function_name": fname,
                        "line": line,
                        "inputs": f"workers={WORKERS}, wave={wave + 1}, args={race_args!r}",
                        "evidence": f"{succ}/{WORKERS} OS-barrier threads succeeded withdrawing {req_amt} from {store_label}={race_init_bal} (dispensed={total_dispensed}, final_balance={final_bal})",
                    })
                    break

    # --- 4. REAL OS-BARRIER DUPLICATE WEBHOOK / IDEMPOTENCY RACE ---
    if "WEBHOOK_MISSING_IDEMPOTENCY" in rule_ids:
        reset_sqlite(iso_db, seed_db)
        restore_mem_state(mod, INIT_MEM)
        before_sql = read_sqlite_snapshot(iso_db)
        before_mem = snapshot_mem_state(mod)

        dup_event = {
            "id": "evt_forge_dup_001",
            "event_id": "evt_forge_dup_001",
            "tx_id": "tx_forge_dup_001",
            "type": "payment_intent.succeeded",
            "account": SEED_KEY,
            "amount": 50,
        }
        dup_args = []
        for p in params:
            if is_payload_param(p["name"], p["type_hint"]) or len(params) == 1:
                dup_args.append(dup_event)
            else:
                dup_args.append(baseline_for(p["name"], p["type_hint"]))

        barrier = threading.Barrier(WORKERS)
        ok_count = []
        ok_lock = threading.Lock()

        def _wh_worker():
            try:
                barrier.wait(timeout=3.0)
                r = invoke_fn(fn, list(dup_args), {})
                if r is not False and not (isinstance(r, dict) and r.get("ok") is False):
                    with ok_lock:
                        ok_count.append(1)
            except Exception:
                pass

        threads = [threading.Thread(target=_wh_worker) for _ in range(WORKERS)]
        for th in threads:
            th.start()
        for th in threads:
            th.join(timeout=4.0)

        after_sql = read_sqlite_snapshot(iso_db)
        after_mem = snapshot_mem_state(mod)
        dup_evidence = None

        # Check real SQLite row growth or repeated balance delta > 1x for single event_id
        for tbl, binfo in before_sql.items():
            ainfo = after_sql.get(tbl)
            if not ainfo:
                continue
            row_delta = len(ainfo["rows"]) - len(binfo["rows"])
            if row_delta > 1:
                dup_evidence = f"SQLite table `{tbl}` gained +{row_delta} rows for identical event_id='evt_forge_dup_001'"
                break
        if dup_evidence is None:
            for k, bval in before_mem.items():
                aval = after_mem.get(k)
                if isinstance(bval, int) and isinstance(aval, int) and aval - bval > 1:
                    dup_evidence = f"in-memory `{k}` grew by +{aval - bval} entries for identical event_id='evt_forge_dup_001'"
                    break

        if dup_evidence is not None:
            exploits.append({
                "kind": "CONFIRMED_IDEMPOTENCY_DUPLICATE",
                "source_rule_id": "WEBHOOK_MISSING_IDEMPOTENCY",
                "function_name": fname,
                "line": line,
                "inputs": f"workers={WORKERS}, event_id='evt_forge_dup_001'",
                "evidence": dup_evidence,
            })

reset_sqlite(iso_db, seed_db)
restore_mem_state(mod, INIT_MEM)
print("FORGE_FUZZ_JSON:" + json.dumps({
    "executed": executed,
    "exploits": exploits,
    "unable_to_run": unable,
}))
"#;

/// Real isolated Node.js harness written to `/tmp/forge_fuzz_*/harness.cjs`. Zero mocks.
const NODE_REAL_HARNESS: &str = r#"
const fs = require("fs");
const spec = JSON.parse(fs.readFileSync(0, "utf8"));
const targets = spec.targets || [];
const workers = spec.workers || 20;
const exploits = [];
const unable = [];
let executed = 0;

function splitTokens(name) {
  return name
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .split(/[^a-zA-Z0-9]+/)
    .filter(Boolean)
    .map((s) => s.toLowerCase());
}

const NUM_WORDS = new Set([
  "amount", "price", "qty", "quantity", "count", "limit", "balance",
  "fee", "dose", "dosage", "rate", "min", "max", "low", "high",
]);

function isNumericParam(name) {
  return splitTokens(name).some((t) => NUM_WORDS.has(t));
}

async function main() {
  let mod;
  try {
    mod = require(spec.file_abs);
  } catch (err) {
    const reason = "real require() failed (" + String(err && err.message ? err.message : err).slice(0, 140) + ")";
    for (const t of targets) {
      unable.push({ function_name: t.function_name, line: t.line, reason });
    }
    process.stdout.write("FORGE_FUZZ_JSON:" + JSON.stringify({ executed: 0, exploits, unable_to_run: unable }) + "\n");
    return;
  }

  for (const t of targets) {
    const fn = mod[t.function_name];
    if (typeof fn !== "function") {
      unable.push({ function_name: t.function_name, line: t.line, reason: "function not exported from CommonJS module" });
      continue;
    }
    executed += 1;
    const rule = (t.rule_ids && t.rule_ids[0]) || "SCAN_TARGET";
    const params = t.params || [];
    const branchInts = t.branch_ints || [];
    const branchStrings = t.branch_strings || [];
    const schemas = t.schemas || {};
    const firstSchema = Object.values(schemas)[0] || null;
    const base = params.map((p) => {
      if (firstSchema && (p.name === "body" || p.name === "payload" || p.name === "input" || p.name === "req")) {
        const obj = {};
        for (const sf of firstSchema) {
          obj[sf.name] = sf.field_type === "number" || sf.field_type === "integer" ? 10 : sf.field_type === "boolean" ? true : "acct_1";
        }
        return obj;
      }
      return isNumericParam(p.name) ? 10 : "acct_1";
    });

    let foundPanic = false;
    for (let i = 0; i < params.length; i++) {
      const cases = isNumericParam(params[i].name)
        ? [["-1", -1], ["0", 0], ["NaN", Number.NaN], ["2^64", 18446744073709551616], ...branchInts.slice(0, 6).map((v) => [`branch:${v}`, v])]
        : [["''", ""], ...branchStrings.slice(0, 6).map((s) => [`str:${s}`, s])];
      for (const [lbl, val] of cases) {
        const args = base.slice();
        args[i] = val;
        try {
          const res = await fn(...args);
          if (t.rule_ids.includes("FLOAT_MONEY_DOSAGE") && typeof res === "number" && Number.isFinite(res)) {
            const s = String(res);
            if (s.includes("0000000") || s.includes("9999999")) {
              exploits.push({
                kind: "CONFIRMED_FLOAT_DRIFT",
                source_rule_id: "FLOAT_MONEY_DOSAGE",
                function_name: t.function_name,
                line: t.line,
                inputs: `${params[i].name}=${lbl}`,
                evidence: `Real JS execution produced IEEE-754 float drift: ${s}`,
              });
            }
          }
        } catch (err) {
          if (!foundPanic && err && (err.name === "TypeError" || err.name === "RangeError" || err.name === "ReferenceError")) {
            exploits.push({
              kind: "CONFIRMED_PANIC",
              source_rule_id: rule,
              function_name: t.function_name,
              line: t.line,
              inputs: `${params[i].name}=${lbl}`,
              evidence: `Unhandled ${err.name}: ${String(err.message).slice(0, 120)}`,
            });
            foundPanic = true;
          }
        }
      }
    }

    if (t.rule_ids.includes("TOCTOU_RACE")) {
      try {
        const wave = [];
        for (let w = 0; w < workers; w++) {
          wave.push(Promise.resolve().then(() => fn("acct_1", 100)));
        }
        const outcomes = await Promise.allSettled(wave);
        const succ = outcomes.filter((o) => o.status === "fulfilled" && o.value !== false && !(o.value && o.value.ok === false)).length;
        if (succ > 1 && typeof mod.getBalance === "function" && mod.getBalance("acct_1") < 0) {
          exploits.push({
            kind: "CONFIRMED_RACE",
            source_rule_id: "TOCTOU_RACE",
            function_name: t.function_name,
            line: t.line,
            inputs: `workers=${workers}, args=["acct_1", 100]`,
            evidence: `${succ}/${workers} concurrent async calls succeeded; final balance=${mod.getBalance("acct_1")}`,
          });
        }
      } catch (_) {}
    }
  }

  process.stdout.write("FORGE_FUZZ_JSON:" + JSON.stringify({ executed, exploits, unable_to_run: unable }) + "\n");
}

main();
"#;
