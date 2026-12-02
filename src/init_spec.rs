use crate::model::{AiToolBlast, Finding, ObservedGuards, ScanReport, SinkCategory, SinkRecord};
use crate::scanner::{scan_repo, ScanOptions};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InitResult {
    pub output_path: String,
    pub yaml_content: String,
    pub discovered_sinks: usize,
    pub discovered_ai_tools: usize,
    pub sysverify_ran: bool,
    pub sysverify_ok: Option<bool>,
    pub sysverify_output: Option<String>,
    pub llm_notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SysVerifyResult {
    pub graph_path: String,
    pub binary_path: String,
    pub ok: bool,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

pub fn init_forge_spec(
    root: &Path,
    out_path: &Path,
    dry_run: bool,
    use_llm: bool,
) -> Result<InitResult, String> {
    let opts = ScanOptions::new(root.to_path_buf());
    let report = scan_repo(&opts)?;
    let yaml_content = render_starter_forge_yaml(&report);

    let llm_notes = if use_llm {
        Some(run_byok_llm_enrichment(&report)?)
    } else {
        None
    };

    let full_yaml = if let Some(ref notes) = llm_notes {
        format!("{yaml_content}\n# BYOK LLM Architectural Suggestions (Advisory Only)\n# {}\n", notes.replace('\n', "\n# "))
    } else {
        yaml_content
    };

    if !dry_run {
        if let Some(parent) = out_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create directory `{}`: {e}", parent.display()))?;
            }
        }
        fs::write(out_path, &full_yaml)
            .map_err(|e| format!("failed to write `{}`: {e}", out_path.display()))?;
    }

    // Run tools/forge-sysverify automatically if a system.graph exists in root
    let mut sysverify_ran = false;
    let mut sysverify_ok = None;
    let mut sysverify_output = None;

    if let Some(graph_path) = find_first_system_graph(root) {
        if let Ok(sv) = run_forge_sysverify(root, &graph_path, true) {
            sysverify_ran = true;
            sysverify_ok = Some(sv.ok);
            sysverify_output = Some(if sv.stdout.is_empty() {
                sv.stderr
            } else {
                sv.stdout
            });
        }
    }

    Ok(InitResult {
        output_path: out_path.display().to_string(),
        yaml_content: full_yaml,
        discovered_sinks: report.sinks.len(),
        discovered_ai_tools: report.ai_tools.len(),
        sysverify_ran,
        sysverify_ok,
        sysverify_output,
        llm_notes,
    })
}

pub fn run_forge_sysverify(
    root: &Path,
    graph_path: &Path,
    graph_only: bool,
) -> Result<SysVerifyResult, String> {
    let bin = locate_sysverify_binary(root)?;
    let mut cmd = Command::new(&bin);
    cmd.arg("--graph")
        .arg(graph_path)
        .arg("--root")
        .arg(root)
        .arg("--json");
    if graph_only {
        cmd.arg("--graph-only");
    }
    let output = cmd
        .output()
        .map_err(|e| format!("failed to execute `{}`: {e}", bin.display()))?;
    let exit_code = output.status.code().unwrap_or(-1);
    Ok(SysVerifyResult {
        graph_path: graph_path.display().to_string(),
        binary_path: bin.display().to_string(),
        ok: output.status.success(),
        exit_code,
        stdout: String::from_utf8_lossy(&output.stdout).trim().to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
    })
}

pub fn find_first_system_graph(root: &Path) -> Option<PathBuf> {
    let direct = root.join("system.graph");
    if direct.is_file() {
        return Some(direct);
    }
    let systems_dir = root.join("systems");
    if systems_dir.is_dir() {
        if let Ok(entries) = fs::read_dir(&systems_dir) {
            let mut dirs: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path().join("system.graph"))
                .filter(|p| p.is_file())
                .collect();
            dirs.sort();
            if let Some(first) = dirs.into_iter().next() {
                return Some(first);
            }
        }
    }
    None
}

fn locate_sysverify_binary(root: &Path) -> Result<PathBuf, String> {
    let mut candidates = vec![
        root.join("tools/forge-sysverify/target/release/forge-sysverify"),
        root.join("tools/forge-sysverify/target/debug/forge-sysverify"),
    ];

    if let Ok(exe) = env::current_exe() {
        if let Some(parent) = exe.parent() {
            candidates.push(parent.join("forge-sysverify"));
            // Handle .../tools/forge-scan/target/release/forge-scan -> .../tools/forge-sysverify/target/release/forge-sysverify
            if let Some(tools_dir) = parent.parent().and_then(|p| p.parent()).and_then(|p| p.parent()) {
                candidates.push(tools_dir.join("forge-sysverify/target/release/forge-sysverify"));
                candidates.push(tools_dir.join("forge-sysverify/target/debug/forge-sysverify"));
            }
        }
    }

    for cand in candidates {
        if cand.is_file() {
            return Ok(cand);
        }
    }

    // Fallback to PATH lookup
    if let Ok(path_var) = env::var("PATH") {
        for dir in env::split_paths(&path_var) {
            let cand = dir.join("forge-sysverify");
            if cand.is_file() {
                return Ok(cand);
            }
        }
    }

    Err("forge-sysverify binary not found; build `tools/forge-sysverify` with `cargo build --release`".to_string())
}

fn sanitize_ident(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_us = true;
    for c in raw.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c);
            prev_us = false;
        } else if !prev_us {
            out.push('_');
            prev_us = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        out = "forge_app".to_string();
    }
    if out.len() > 48 {
        out.truncate(48);
        while out.ends_with('_') {
            out.pop();
        }
    }
    if out.is_empty() {
        "forge_app".to_string()
    } else {
        out
    }
}

fn sanitize_env_name(raw: &str) -> Option<String> {
    let up = raw.trim().to_ascii_uppercase();
    if !up.is_empty()
        && up.len() <= 64
        && up
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        Some(up)
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum SinkSubKind {
    Payment,
    HardwareDose,
    HardwareActuator,
    PaidLlmOpenAi,
    PaidLlmAnthropic,
    PaidLlmGemini,
    PaidLlmGeneric,
    ObjectStorage,
    DbSql,
    OutboundComms,
    DynamicEscape,
}

impl SinkSubKind {
    fn classify(sink: &SinkRecord) -> Self {
        let low = format!(
            "{} {} {} {}",
            sink.file, sink.function_name, sink.callee, sink.matched_code
        )
        .to_ascii_lowercase();
        match sink.category {
            SinkCategory::Payment => Self::Payment,
            SinkCategory::HardwareActuator => {
                if low.contains("dose")
                    || low.contains("bolus")
                    || low.contains("insulin")
                    || low.contains("infusion")
                    || low.contains("pump")
                {
                    Self::HardwareDose
                } else {
                    Self::HardwareActuator
                }
            }
            SinkCategory::PaidLlmApi => {
                if low.contains("anthropic") || low.contains("claude") {
                    Self::PaidLlmAnthropic
                } else if low.contains("generativelanguage") || low.contains("gemini") {
                    Self::PaidLlmGemini
                } else if low.contains("openai") || low.contains("gpt") {
                    Self::PaidLlmOpenAi
                } else {
                    Self::PaidLlmGeneric
                }
            }
            SinkCategory::DbMutation => {
                if low.contains("putobject")
                    || low.contains("deleteobject")
                    || low.contains("s3.")
                    || low.contains("s3client")
                    || low.contains("r2.")
                    || low.contains("bucket")
                    || low.contains("storage.from")
                {
                    Self::ObjectStorage
                } else {
                    Self::DbSql
                }
            }
            SinkCategory::OutboundComms => Self::OutboundComms,
            SinkCategory::DynamicEscape => Self::DynamicEscape,
        }
    }

    fn suffix(self) -> &'static str {
        match self {
            Self::Payment => "payment",
            Self::HardwareDose => "infusion",
            Self::HardwareActuator => "actuator",
            Self::PaidLlmOpenAi => "openai_quota",
            Self::PaidLlmAnthropic => "anthropic_quota",
            Self::PaidLlmGemini => "gemini_quota",
            Self::PaidLlmGeneric => "llm_quota",
            Self::ObjectStorage => "object_store",
            Self::DbSql => "db_write",
            Self::OutboundComms => "outbound",
            Self::DynamicEscape => "exec_guard",
        }
    }

    fn flow_kind(self) -> &'static str {
        match self {
            Self::Payment | Self::ObjectStorage | Self::DbSql => "saga_hold",
            Self::HardwareDose
            | Self::HardwareActuator
            | Self::PaidLlmOpenAi
            | Self::PaidLlmAnthropic
            | Self::PaidLlmGemini
            | Self::PaidLlmGeneric
            | Self::OutboundComms
            | Self::DynamicEscape => "guardrail_tool",
        }
    }

    fn unit(self) -> &'static str {
        match self {
            Self::Payment => "USD_CENTS",
            Self::HardwareDose => "DOSE_UL",
            Self::HardwareActuator => "THRUST_MILLI",
            Self::PaidLlmOpenAi
            | Self::PaidLlmAnthropic
            | Self::PaidLlmGemini
            | Self::PaidLlmGeneric => "LLM_TOKENS",
            Self::ObjectStorage => "STORAGE_OBJECTS",
            Self::DbSql => "DB_RECORDS",
            Self::OutboundComms => "MESSAGES",
            Self::DynamicEscape => "EXEC_OPS",
        }
    }

    fn default_param(self) -> (&'static str, i64, i64) {
        match self {
            Self::Payment => ("amount", 1, 100_000),
            Self::HardwareDose => ("dose_ul", 1, 5_000),
            Self::HardwareActuator => ("throttle", 0, 1_000),
            Self::PaidLlmOpenAi
            | Self::PaidLlmAnthropic
            | Self::PaidLlmGemini
            | Self::PaidLlmGeneric => ("max_tokens", 1, 16_384),
            Self::ObjectStorage => ("max_bytes", 1, 10_485_760),
            Self::DbSql => ("row_limit", 1, 1_000),
            Self::OutboundComms => ("max_recipients", 1, 10),
            Self::DynamicEscape => ("op_quota", 1, 1),
        }
    }

    fn default_guards(self) -> Vec<String> {
        match self {
            Self::Payment => vec![
                "authenticated_user".to_string(),
                "idempotent_tx_id".to_string(),
                "atomic_hold_commit".to_string(),
            ],
            Self::HardwareDose => vec![
                "dosage_rate_clamp".to_string(),
                "fail_closed_estop".to_string(),
            ],
            Self::HardwareActuator => vec![
                "hardware_geofence_clamp".to_string(),
                "fail_closed_estop".to_string(),
            ],
            Self::PaidLlmOpenAi
            | Self::PaidLlmAnthropic
            | Self::PaidLlmGemini
            | Self::PaidLlmGeneric => vec![
                "authenticated_user".to_string(),
                "rate_limit_quota".to_string(),
                "token_budget_cap".to_string(),
            ],
            Self::ObjectStorage => vec![
                "authenticated_user".to_string(),
                "tenant_key_prefix".to_string(),
                "atomic_hold_commit".to_string(),
            ],
            Self::DbSql => vec![
                "authenticated_user".to_string(),
                "tenant_scope_guard".to_string(),
                "parameterized_sql_only".to_string(),
            ],
            Self::OutboundComms => vec![
                "authenticated_user".to_string(),
                "rate_limit_quota".to_string(),
            ],
            Self::DynamicEscape => vec![
                "authenticated_user".to_string(),
                "static_allowlist_only".to_string(),
            ],
        }
    }
}

struct SynthesizedFlow {
    comments: Vec<String>,
    name: String,
    kind: String,
    unit: String,
    rollback_enabled: bool,
    finality_checked: bool,
    route: Option<String>,
    params: Vec<(String, i64, i64)>,
    policy_guards: Vec<String>,
    missing_guards: Vec<String>,
}

fn is_eval_or_sandbox_path(rel_path: &str) -> bool {
    let low = rel_path.to_ascii_lowercase();
    low.starts_with("evals/")
        || low.contains("/evals/")
        || low.starts_with("benchmarks/")
        || low.contains("/benchmarks/")
        || low.starts_with("training/")
        || low.contains("/training/")
        || low.starts_with("scripts/")
}

fn is_cli_or_migration_path(rel_path: &str) -> bool {
    let low = rel_path.to_ascii_lowercase();
    let stem = Path::new(&low)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    matches!(
        stem,
        "migrate"
            | "migrator"
            | "migration"
            | "migrations"
            | "seed"
            | "seeds"
            | "bootstrap"
            | "admin-bootstrap"
            | "aurora-role-bootstrap"
            | "db-task"
            | "db_task"
            | "backfill"
            | "cli"
    ) || stem.starts_with("migrate-")
        || stem.starts_with("migrate_")
        || stem.ends_with("-bootstrap")
        || stem.ends_with("_bootstrap")
}

fn to_snake_words(raw: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    for ch in raw.chars() {
        if !ch.is_ascii_alphanumeric() {
            if !cur.is_empty() {
                words.push(cur.to_ascii_lowercase());
                cur.clear();
            }
            continue;
        }
        if ch.is_ascii_uppercase()
            && !cur.is_empty()
            && cur.chars().last().is_some_and(|p| p.is_ascii_lowercase())
        {
            words.push(cur.to_ascii_lowercase());
            cur.clear();
        }
        cur.push(ch);
    }
    if !cur.is_empty() {
        words.push(cur.to_ascii_lowercase());
    }
    words
}

fn file_stem_ident(rel_path: &str) -> String {
    let stem = Path::new(rel_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("app");
    let cleaned = to_snake_words(stem).join("_");
    let cleaned = if cleaned.is_empty() {
        "app".to_string()
    } else {
        cleaned
    };
    if matches!(cleaned.as_str(), "index" | "mod" | "route" | "main" | "server" | "app") {
        if let Some(parent) = Path::new(rel_path)
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
        {
            let p_clean = to_snake_words(parent).join("_");
            if !p_clean.is_empty() && p_clean != "src" {
                return format!("{p_clean}_{cleaned}");
            }
        }
    }
    cleaned
}

fn truncate_words_to_budget(words: &[String], budget: usize) -> String {
    let mut out = String::new();
    for w in words {
        if w.is_empty() {
            continue;
        }
        let add_len = if out.is_empty() { w.len() } else { 1 + w.len() };
        if out.len() + add_len <= budget {
            if !out.is_empty() {
                out.push('_');
            }
            out.push_str(w);
        } else {
            break;
        }
    }
    if out.is_empty() {
        if let Some(first) = words.first() {
            out = first.chars().take(budget).collect();
        }
    }
    out
}

/// Build a concise, human-readable flow name (`<= 48` chars) that NEVER clips mid-word
/// or truncates its semantic `_{suffix}` (`_db_write`, `_object_store`, `_payment`, etc.).
fn build_flow_name(
    stem: &str,
    fn_name: &str,
    suffix: &str,
    used: &mut HashSet<String>,
) -> String {
    const MAX_LEN: usize = 48;
    let stem_words = to_snake_words(stem);
    let fn_words = if fn_name.is_empty()
        || fn_name == "<module>"
        || fn_name.starts_with("<anon")
        || fn_name == "<sql>"
    {
        Vec::new()
    } else {
        to_snake_words(fn_name)
    };

    let is_generic_fn = fn_words.is_empty()
        || (fn_words.len() == 1
            && matches!(
                fn_words[0].as_str(),
                "run"
                    | "execute"
                    | "exec"
                    | "query"
                    | "call"
                    | "write"
                    | "save"
                    | "handle"
                    | "handler"
                    | "post"
                    | "put"
                    | "patch"
                    | "delete"
                    | "get"
                    | "process"
            ));

    let prefix_words: Vec<String> = if is_generic_fn {
        stem_words
    } else {
        // If `fn_words` already covers >= 2 words (or >= 50%) of `stem_words`, avoid stuttering!
        let stem_set: HashSet<&str> = stem_words.iter().map(String::as_str).collect();
        let overlap = fn_words
            .iter()
            .filter(|w| stem_set.contains(w.as_str()))
            .count();
        if overlap >= 2 || (!stem_words.is_empty() && overlap * 2 >= stem_words.len()) {
            fn_words
        } else {
            // Strip generic file-role suffixes (`repository`, `store`, `service`, `handler`, `index`) when combining
            let mut combined: Vec<String> = stem_words
                .into_iter()
                .filter(|w| {
                    !matches!(
                        w.as_str(),
                        "repository" | "repo" | "store" | "service" | "index"
                    )
                })
                .collect();
            for w in fn_words {
                if combined.last().map(String::as_str) != Some(w.as_str()) {
                    combined.push(w);
                }
            }
            combined
        }
    };

    let suffix_clean = sanitize_ident(suffix).to_ascii_lowercase();
    let prefix_budget = MAX_LEN.saturating_sub(1 + suffix_clean.len()).max(6);
    let prefix = truncate_words_to_budget(&prefix_words, prefix_budget);
    let base = if prefix.is_empty() {
        suffix_clean.clone()
    } else if prefix.ends_with(&suffix_clean) {
        prefix
    } else {
        format!("{prefix}_{suffix_clean}")
    };

    if used.insert(base.clone()) {
        return base;
    }

    for n in 2..=99 {
        let num_suf = format!("_{n}");
        let p_budget = MAX_LEN
            .saturating_sub(1 + suffix_clean.len() + num_suf.len())
            .max(4);
        let p = truncate_words_to_budget(&prefix_words, p_budget);
        let candidate = if p.is_empty() {
            format!("{suffix_clean}{num_suf}")
        } else {
            format!("{p}_{suffix_clean}{num_suf}")
        };
        if used.insert(candidate.clone()) {
            return candidate;
        }
    }
    base
}

fn make_unique_flow_name(base: &str, used: &mut HashSet<String>) -> String {
    let words = to_snake_words(base);
    let clean = truncate_words_to_budget(&words, 48);
    let clean = if clean.is_empty() {
        "forge_flow".to_string()
    } else {
        clean
    };
    if used.insert(clean.clone()) {
        return clean;
    }
    for n in 2..=99 {
        let suffix = format!("_{n}");
        let p = truncate_words_to_budget(&words, 48 - suffix.len());
        let candidate = format!("{p}{suffix}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
    }
    clean
}

fn extract_route_from_entrypoint_label(ep_label: &str) -> Option<String> {
    // Extract quoted route path like `@app.post("/withdraw")` or `app.post("/api/orders")`
    for quote in ['"', '\''] {
        if let Some((_, rest)) = ep_label.split_once(quote) {
            if let Some((candidate, _)) = rest.split_once(quote) {
                if is_valid_forge_route(candidate) {
                    return Some(candidate.to_string());
                }
            }
        }
    }
    // Extract bare `/api/...` token from labels like `POST app/api/checkout/route.ts`
    for tok in ep_label.split_whitespace() {
        if is_valid_forge_route(tok) {
            return Some(tok.to_string());
        }
        if tok.contains("/api/") && (tok.ends_with("/route.ts") || tok.ends_with("/route.js")) {
            if let Some(idx) = tok.find("/api/") {
                let route = tok[idx..]
                    .trim_end_matches("/route.ts")
                    .trim_end_matches("/route.js");
                if is_valid_forge_route(route) {
                    return Some(route.to_string());
                }
            }
        }
    }
    None
}

fn is_valid_forge_route(s: &str) -> bool {
    s.starts_with('/')
        && s.len() <= 96
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'{' | b'}')
        })
}

fn collect_isolated_secrets(report: &ScanReport) -> Vec<String> {
    let mut secrets: BTreeSet<String> = BTreeSet::new();
    let mut has_webhook = report
        .findings
        .iter()
        .any(|f| f.rule_id == "WEBHOOK_MISSING_IDEMPOTENCY");

    for s in &report.sinks {
        let sub = SinkSubKind::classify(s);
        let low = format!("{} {} {}", s.file, s.callee, s.matched_code).to_ascii_lowercase();
        if low.contains("webhook") {
            has_webhook = true;
        }
        match sub {
            SinkSubKind::Payment => {
                secrets.insert("STRIPE_SECRET_KEY".to_string());
                if has_webhook {
                    secrets.insert("STRIPE_WEBHOOK_SECRET".to_string());
                }
            }
            SinkSubKind::PaidLlmOpenAi => {
                secrets.insert("OPENAI_API_KEY".to_string());
            }
            SinkSubKind::PaidLlmAnthropic => {
                secrets.insert("ANTHROPIC_API_KEY".to_string());
            }
            SinkSubKind::PaidLlmGemini => {
                secrets.insert("GEMINI_API_KEY".to_string());
            }
            SinkSubKind::PaidLlmGeneric => {
                secrets.insert("LLM_API_KEY".to_string());
            }
            SinkSubKind::ObjectStorage => {
                secrets.insert("AWS_SECRET_ACCESS_KEY".to_string());
            }
            SinkSubKind::DbSql => {
                secrets.insert("DATABASE_URL".to_string());
            }
            SinkSubKind::OutboundComms => {
                if low.contains("twilio") || low.contains("sms") {
                    secrets.insert("TWILIO_AUTH_TOKEN".to_string());
                } else if low.contains("resend") || low.contains("sendgrid") || low.contains("mail") {
                    secrets.insert("EMAIL_API_KEY".to_string());
                } else {
                    secrets.insert("WEBHOOK_SIGNING_SECRET".to_string());
                }
            }
            SinkSubKind::HardwareDose | SinkSubKind::HardwareActuator => {
                secrets.insert("ACTUATOR_BUS_KEY".to_string());
            }
            SinkSubKind::DynamicEscape => {}
        }
    }

    // Add framework-level AI keys only when PaidLlmApi sinks were actually discovered
    let has_llm_sink = report
        .sinks
        .iter()
        .any(|s| s.category == SinkCategory::PaidLlmApi);
    if has_llm_sink {
        for fw in &report.stack_profile.frameworks {
            let low = fw.to_ascii_lowercase();
            if low.contains("openai") {
                secrets.insert("OPENAI_API_KEY".to_string());
            } else if low.contains("anthropic") {
                secrets.insert("ANTHROPIC_API_KEY".to_string());
            }
        }
    }

    // Include explicit uppercase secret env vars flagged in findings (e.g., KEY_ISOLATION_VIOLATION)
    for f in &report.findings {
        if matches!(
            f.rule_id.as_str(),
            "KEY_ISOLATION_VIOLATION" | "CLIENT_EXPOSED_SECRET_ENV" | "DOCKER_BAKED_SECRET"
        ) {
            let mut rest = f.title.as_str();
            while let Some((_, after)) = rest.split_once('`') {
                let Some((token, tail)) = after.split_once('`') else {
                    break;
                };
                rest = tail;
                // Only extract actual ALL_CAPS environment variable identifiers, never camelCase function names
                let is_env_var = token.len() >= 3
                    && token
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                    && token.bytes().any(|b| b.is_ascii_uppercase());
                if is_env_var {
                    if let Some(clean_env) = sanitize_env_name(token) {
                        if clean_env.contains("KEY")
                            || clean_env.contains("SECRET")
                            || clean_env.contains("TOKEN")
                            || clean_env.contains("URL")
                        {
                            secrets.insert(clean_env);
                        }
                    }
                }
            }
        }
    }

    if secrets.is_empty() {
        secrets.insert("DATABASE_URL".to_string());
    }
    secrets.into_iter().take(16).collect()
}

fn find_matching_chain_for_sink<'a>(sink: &SinkRecord, findings: &'a [Finding]) -> Option<&'a Finding> {
    let target_suffix = format!("({}:{})", sink.file, sink.line);
    findings
        .iter()
        .filter(|f| {
            f.call_chain.len() >= 2
                && f.call_chain
                    .last()
                    .is_some_and(|last| last.ends_with(&target_suffix))
        })
        .max_by_key(|f| f.call_chain.len())
}

fn finding_matches_sink_or_entrypoints(
    f: &Finding,
    sink_file: &str,
    reachable_entrypoints: &[String],
) -> bool {
    if f.file == sink_file || f.call_chain.iter().any(|hop| hop.contains(sink_file)) {
        return true;
    }
    reachable_entrypoints
        .iter()
        .any(|ep| ep.contains(&format!("({}:", f.file)))
}

fn sink_has_active_finding(sink: &SinkRecord, findings: &[Finding]) -> bool {
    findings.iter().any(|f| {
        matches!(
            f.rule_id.as_str(),
            "WEBHOOK_MISSING_IDEMPOTENCY"
                | "AUTH_IDOR_WAYPOINT"
                | "TOCTOU_RACE"
                | "ASYNC_CHECK_AWAIT_WRITE_RACE"
                | "ON_CONFLICT_BLIND_DUPLICATE"
                | "SINK_BYPASS_PAYMENT"
                | "SINK_BYPASS_ACTUATOR"
                | "AI_PROMPT_TO_TOOL_TAINT"
                | "LLM_OUTPUT_TO_SINK"
                | "SSRF_UNVALIDATED_URL"
        ) && finding_matches_sink_or_entrypoints(f, &sink.file, &sink.reachable_entrypoints)
    })
}

fn enrich_guards_from_findings(
    base_guards: &mut Vec<String>,
    sink_file: &str,
    reachable_entrypoints: &[String],
    findings: &[Finding],
) {
    let mut add = |g: &str| {
        if !base_guards.iter().any(|x| x == g) {
            base_guards.push(g.to_string());
        }
    };
    for f in findings {
        if !finding_matches_sink_or_entrypoints(f, sink_file, reachable_entrypoints) {
            continue;
        }
        match f.rule_id.as_str() {
            "TOCTOU_RACE" => add("atomic_tx_lock"),
            "ASYNC_CHECK_AWAIT_WRITE_RACE" => add("serialized_inflight_lock"),
            "ON_CONFLICT_BLIND_DUPLICATE" => add("atomic_idempotency_flag"),
            "LLM_UNBOUNDED_PROMPT_PAYLOAD" => add("bounded_prompt_length"),
            "WEBHOOK_MISSING_IDEMPOTENCY" => add("idempotent_tx_id"),
            "SSRF_UNVALIDATED_URL" => add("ssrf_host_allowlist"),
            "LLM_UNVALIDATED_STRUCTURED_OUTPUT" => add("strict_json_schema"),
            "LLM_OUTPUT_TO_SINK" | "AI_PROMPT_TO_TOOL_TAINT" => add("prompt_injection_isolation"),
            _ => {}
        }
    }
}

fn split_observed_and_missing_guards(
    base_obs: &ObservedGuards,
    verified_by_forge: bool,
    expected_guards: Vec<String>,
    sink_file: &str,
    reachable_entrypoints: &[String],
    findings: &[Finding],
) -> (Vec<String>, Vec<String>, bool, bool) {
    let mut obs = base_obs.clone();
    if !verified_by_forge {
        for f in findings {
            if !finding_matches_sink_or_entrypoints(f, sink_file, reachable_entrypoints) {
                continue;
            }
            match f.rule_id.as_str() {
                "AUTH_IDOR_WAYPOINT" => obs.auth = false,
                "WEBHOOK_MISSING_IDEMPOTENCY" | "ON_CONFLICT_BLIND_DUPLICATE" => {
                    obs.idempotency = false;
                }
                "TOCTOU_RACE" | "ASYNC_CHECK_AWAIT_WRITE_RACE" => {
                    obs.tx_lock = false;
                }
                "RAW_SQL_INTERPOLATION" | "LLM_OUTPUT_TO_SINK" => {
                    obs.parameterized_sql = false;
                }
                _ => {}
            }
        }
    }

    let rollback_enabled = verified_by_forge || obs.rollback;
    let finality_checked = verified_by_forge || obs.idempotency;

    let mut observed: Vec<String> = Vec::new();
    let mut push_obs = |g: &str| {
        if !observed.iter().any(|x| x == g) {
            observed.push(g.to_string());
        }
    };

    if verified_by_forge {
        push_obs("forge_airlock");
        for g in &expected_guards {
            push_obs(g);
        }
    } else {
        if obs.auth {
            push_obs("authenticated_user");
        }
        if obs.idempotency {
            push_obs("idempotent_tx_id");
        }
        if obs.rollback {
            push_obs("atomic_hold_commit");
        }
        if obs.tx_lock {
            push_obs("atomic_tx_lock");
        }
        if obs.rate_limit {
            push_obs("rate_limit_quota");
        }
        if obs.numeric_clamp {
            push_obs("numeric_clamp");
        }
        if obs.parameterized_sql {
            push_obs("parameterized_sql_only");
        }
        if obs.tenant_scope {
            push_obs("tenant_scope_guard");
        }
    }

    let missing: Vec<String> = expected_guards
        .into_iter()
        .filter(|g| !observed.iter().any(|o| o == g))
        .collect();

    (observed, missing, rollback_enabled, finality_checked)
}

fn synthesize_ai_tool_flow(
    tool: &AiToolBlast,
    findings: &[Finding],
    used_names: &mut HashSet<String>,
) -> SynthesizedFlow {
    let sinks_joined = tool.reachable_sinks.join(" ").to_ascii_lowercase();
    let unit = if sinks_joined.contains("[payment]") {
        "USD_CENTS"
    } else if sinks_joined.contains("[hardware/actuator]") {
        if sinks_joined.contains("dose") || sinks_joined.contains("bolus") {
            "DOSE_UL"
        } else {
            "THRUST_MILLI"
        }
    } else if sinks_joined.contains("[paid llm api]") {
        "LLM_TOKENS"
    } else if sinks_joined.contains("[db/orm mutation]") {
        "DB_RECORDS"
    } else if sinks_joined.contains("[outbound comms]") {
        "MESSAGES"
    } else {
        "TOOL_CALLS"
    };

    let raw_name = format!("ai_tool_{}", sanitize_ident(&tool.name).to_ascii_lowercase());
    let name = make_unique_flow_name(&raw_name, used_names);

    let mut params: Vec<(String, i64, i64)> = Vec::new();
    let mut seen_params: HashSet<String> = HashSet::new();
    for raw_p in &tool.unclamped_params {
        let pname_raw = raw_p.split(':').next().unwrap_or(raw_p).trim();
        let pname = sanitize_ident(pname_raw).to_ascii_lowercase();
        if !pname.is_empty() && seen_params.insert(pname.clone()) {
            let max_v = if pname.contains("amount") || pname.contains("price") || pname.contains("refund") {
                100_000
            } else if pname.contains("throttle") || pname.contains("speed") {
                1_000
            } else {
                10_000
            };
            params.push((pname, 1, max_v));
        }
        if params.len() >= 4 {
            break;
        }
    }
    if params.is_empty() {
        params.push(("max_calls".to_string(), 1, 100));
    }

    let mut expected_guards = vec![
        "authenticated_user".to_string(),
        "numeric_clamp".to_string(),
        "ai_tool_airlock".to_string(),
    ];
    if tool.prompt_taint_risk {
        expected_guards.push("prompt_injection_isolation".to_string());
    }
    enrich_guards_from_findings(&mut expected_guards, &tool.file, &[], findings);

    let (policy_guards, missing_guards, rollback_enabled, finality_checked) =
        split_observed_and_missing_guards(
            &tool.observed_guards,
            tool.verified_by_forge,
            expected_guards,
            &tool.file,
            &[],
            findings,
        );

    let mut comments = vec![format!(
        "AI/MCP Tool: {} ({}:{}) [{}]",
        tool.name, tool.file, tool.line, tool.framework
    )];
    if let Some(first_sink) = tool.reachable_sinks.first() {
        comments.push(format!("Reaches sink: {first_sink}"));
    }

    SynthesizedFlow {
        comments,
        name,
        kind: "guardrail_tool".to_string(),
        unit: unit.to_string(),
        rollback_enabled,
        finality_checked,
        route: None,
        params,
        policy_guards,
        missing_guards,
    }
}

fn synthesize_flows(report: &ScanReport) -> Vec<SynthesizedFlow> {
    const MAX_FLOWS: usize = 8;
    let mut flows: Vec<SynthesizedFlow> = Vec::new();
    let mut used_names: HashSet<String> = HashSet::new();
    let mut covered_sink_keys: HashSet<(String, SinkSubKind)> = HashSet::new();
    let mut seen_subkinds: HashSet<SinkSubKind> = HashSet::new();

    // Priority 1: Real reachable Entrypoint -> Sink chains (highest-value airlock boundaries!)
    let mut reachable_sinks: Vec<&SinkRecord> = report
        .sinks
        .iter()
        .filter(|s| !s.reachable_entrypoints.is_empty())
        .collect();
    let reachable_subkinds: HashSet<SinkSubKind> = reachable_sinks
        .iter()
        .map(|s| SinkSubKind::classify(s))
        .collect();
    let distinct_unreachable_non_db: usize = report
        .sinks
        .iter()
        .filter(|s| s.reachable_entrypoints.is_empty() && !is_eval_or_sandbox_path(&s.file))
        .map(SinkSubKind::classify)
        .filter(|sub| *sub != SinkSubKind::DbSql && !reachable_subkinds.contains(sub))
        .collect::<HashSet<_>>()
        .len();
    let reserved_for_ai_and_subsystems =
        report.ai_tools.len().min(2) + distinct_unreachable_non_db.min(2);
    let reachable_budget = MAX_FLOWS
        .saturating_sub(reserved_for_ai_and_subsystems)
        .max(4);

    reachable_sinks.sort_by(|a, b| {
        let a_is_migrate =
            a.function_name.eq_ignore_ascii_case("migrate") || is_cli_or_migration_path(&a.file);
        let b_is_migrate =
            b.function_name.eq_ignore_ascii_case("migrate") || is_cli_or_migration_path(&b.file);
        let a_finding = sink_has_active_finding(a, &report.findings);
        let b_finding = sink_has_active_finding(b, &report.findings);
        a.verified_by_forge
            .cmp(&b.verified_by_forge)
            .then_with(|| a_is_migrate.cmp(&b_is_migrate))
            .then_with(|| b_finding.cmp(&a_finding))
            .then_with(|| b.reachable_entrypoints.len().cmp(&a.reachable_entrypoints.len()))
            .then_with(|| SinkSubKind::classify(a).cmp(&SinkSubKind::classify(b)))
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
    });

    for sink in reachable_sinks {
        if flows.len() >= reachable_budget {
            break;
        }
        let sub = SinkSubKind::classify(sink);
        let group_key = (sink.file.clone(), sub);
        if !covered_sink_keys.insert(group_key) {
            continue;
        }
        seen_subkinds.insert(sub);

        let stem = file_stem_ident(&sink.file);
        let name = build_flow_name(&stem, &sink.function_name, sub.suffix(), &mut used_names);

        let matching_finding = find_matching_chain_for_sink(sink, &report.findings);
        let route = sink
            .reachable_entrypoints
            .iter()
            .find_map(|ep| extract_route_from_entrypoint_label(ep));

        let mut comments = Vec::new();
        // Prefer production (non-sandbox) entrypoints first when summarizing reachable entrypoints
        let mut sorted_eps = sink.reachable_entrypoints.clone();
        sorted_eps.sort_by_key(|ep| {
            let low = ep.to_ascii_lowercase();
            (
                low.contains("sandbox/") || low.contains("evals/"),
                ep.clone(),
            )
        });
        if let Some(mf) = matching_finding {
            let lb = if mf.loopback_only {
                " [loopback-only listener]"
            } else {
                ""
            };
            comments.push(format!(
                "Entrypoint -> Sink: {}{lb}",
                mf.call_chain.join(" -> ")
            ));
            let extra_eps: Vec<&str> = sorted_eps
                .iter()
                .map(String::as_str)
                .filter(|ep| {
                    !mf.call_chain
                        .first()
                        .is_some_and(|first| ep.contains(first.split(' ').next().unwrap_or("")))
                })
                .take(3)
                .collect();
            if !extra_eps.is_empty() {
                comments.push(format!(
                    "Also reachable from: {}",
                    extra_eps.join(", ")
                ));
            }
        } else if !sorted_eps.is_empty() {
            comments.push(format!(
                "Entrypoint -> Sink: {} -> {} ({}:{})",
                sorted_eps.iter().take(3).cloned().collect::<Vec<_>>().join(", "),
                sink.callee,
                sink.file,
                sink.line
            ));
        }
        comments.push(format!(
            "Discovered sink: {}:{} (`{}`) [{}]",
            sink.file,
            sink.line,
            sink.callee,
            sink.category.label()
        ));

        let (pname, pmin, pmax) = sub.default_param();
        let mut expected_guards = sub.default_guards();
        enrich_guards_from_findings(
            &mut expected_guards,
            &sink.file,
            &sink.reachable_entrypoints,
            &report.findings,
        );
        let (policy_guards, missing_guards, rollback_enabled, finality_checked) =
            split_observed_and_missing_guards(
                &sink.observed_guards,
                sink.verified_by_forge,
                expected_guards,
                &sink.file,
                &sink.reachable_entrypoints,
                &report.findings,
            );

        flows.push(SynthesizedFlow {
            comments,
            name,
            kind: sub.flow_kind().to_string(),
            unit: sub.unit().to_string(),
            rollback_enabled,
            finality_checked,
            route,
            params: vec![(pname.to_string(), pmin, pmax)],
            policy_guards,
            missing_guards,
        });
    }

    // Priority 2: Discovered AI/MCP & Raw LLM Tools
    for tool in &report.ai_tools {
        if flows.len() >= MAX_FLOWS {
            break;
        }
        flows.push(synthesize_ai_tool_flow(tool, &report.findings, &mut used_names));
    }

    // Priority 3: Unreached critical sinks grouped by (file, SinkSubKind), preferring production code over evals/
    if flows.len() < MAX_FLOWS && !report.sinks.is_empty() {
        let has_prod_sinks = report
            .sinks
            .iter()
            .any(|s| !is_eval_or_sandbox_path(&s.file));

        let mut grouped: BTreeMap<(String, SinkSubKind), Vec<&SinkRecord>> = BTreeMap::new();
        for sink in &report.sinks {
            if has_prod_sinks && is_eval_or_sandbox_path(&sink.file) {
                continue;
            }
            let sub = SinkSubKind::classify(sink);
            if covered_sink_keys.contains(&(sink.file.clone(), sub)) {
                continue;
            }
            grouped
                .entry((sink.file.clone(), sub))
                .or_default()
                .push(sink);
        }

        // First pass: pick 1 representative flow per uncovered SinkSubKind so every subsystem is represented
        // (always preferring runtime services/workers over CLI migrator/seed/bootstrap files)
        let mut selected_keys: Vec<(String, SinkSubKind)> = Vec::new();

        let mut all_groups: Vec<((String, SinkSubKind), Vec<&SinkRecord>)> =
            grouped.into_iter().collect();
        all_groups.sort_by(|a, b| {
            is_cli_or_migration_path(&a.0 .0)
                .cmp(&is_cli_or_migration_path(&b.0 .0))
                .then_with(|| a.0 .1.cmp(&b.0 .1))
                .then_with(|| b.1.len().cmp(&a.1.len()))
                .then_with(|| a.0 .0.cmp(&b.0 .0))
        });

        for ((file, sub), members) in &all_groups {
            if flows.len() >= MAX_FLOWS {
                break;
            }
            if seen_subkinds.insert(*sub) {
                selected_keys.push((file.clone(), *sub));
                push_grouped_sink_flow(
                    file,
                    *sub,
                    members,
                    &report.findings,
                    &mut used_names,
                    &mut flows,
                );
            }
        }

        // Second pass: fill remaining slots up to MAX_FLOWS preferring runtime services over CLI migrators
        let selected_set: HashSet<(String, SinkSubKind)> = selected_keys.into_iter().collect();
        all_groups.sort_by(|a, b| {
            is_cli_or_migration_path(&a.0 .0)
                .cmp(&is_cli_or_migration_path(&b.0 .0))
                .then_with(|| b.1.len().cmp(&a.1.len()))
                .then_with(|| a.0 .1.cmp(&b.0 .1))
                .then_with(|| a.0 .0.cmp(&b.0 .0))
        });
        for ((file, sub), members) in &all_groups {
            if flows.len() >= MAX_FLOWS {
                break;
            }
            if selected_set.contains(&(file.clone(), *sub)) {
                continue;
            }
            push_grouped_sink_flow(
                file,
                *sub,
                members,
                &report.findings,
                &mut used_names,
                &mut flows,
            );
        }
    }

    // Priority 4: Fallback ONLY for empty repos with 0 discovered sinks and 0 discovered AI tools
    if flows.is_empty() {
        flows.push(SynthesizedFlow {
            comments: vec![
                "No critical sinks or AI tools discovered; generated minimal starter template"
                    .to_string(),
            ],
            name: "ledger_airlock".to_string(),
            kind: "saga_hold".to_string(),
            unit: "USD_CENTS".to_string(),
            rollback_enabled: true,
            finality_checked: true,
            route: Some("/api/withdraw".to_string()),
            params: vec![("amount".to_string(), 1, 10_000)],
            policy_guards: vec![
                "authenticated_user".to_string(),
                "atomic_hold_commit".to_string(),
            ],
            missing_guards: Vec::new(),
        });
    }

    flows
}

fn push_grouped_sink_flow(
    file: &str,
    sub: SinkSubKind,
    members: &[&SinkRecord],
    findings: &[Finding],
    used_names: &mut HashSet<String>,
    flows: &mut Vec<SynthesizedFlow>,
) {
    let Some(first) = members.first() else {
        return;
    };
    let stem = file_stem_ident(file);
    let name = build_flow_name(&stem, "", sub.suffix(), used_names);
    let (pname, pmin, pmax) = sub.default_param();
    let mut expected_guards = sub.default_guards();
    enrich_guards_from_findings(&mut expected_guards, file, &[], findings);

    let all_verified = members.iter().all(|m| m.verified_by_forge);
    let combined_obs = ObservedGuards {
        auth: members.iter().all(|m| m.observed_guards.auth),
        idempotency: members.iter().all(|m| m.observed_guards.idempotency),
        rollback: members.iter().all(|m| m.observed_guards.rollback),
        rate_limit: members.iter().all(|m| m.observed_guards.rate_limit),
        tx_lock: members.iter().all(|m| m.observed_guards.tx_lock),
        numeric_clamp: members.iter().all(|m| m.observed_guards.numeric_clamp),
        parameterized_sql: members.iter().all(|m| m.observed_guards.parameterized_sql),
        tenant_scope: members.iter().all(|m| m.observed_guards.tenant_scope),
    };
    let (policy_guards, missing_guards, rollback_enabled, finality_checked) =
        split_observed_and_missing_guards(
            &combined_obs,
            all_verified,
            expected_guards,
            file,
            &[],
            findings,
        );

    let site_note = if members.len() > 1 {
        format!(" [{} call sites in {}]", members.len(), file)
    } else {
        String::new()
    };
    let comments = vec![format!(
        "Discovered sink: {}:{} (`{}` [{}]){site_note}",
        first.file,
        first.line,
        first.callee,
        first.category.label()
    )];

    flows.push(SynthesizedFlow {
        comments,
        name,
        kind: sub.flow_kind().to_string(),
        unit: sub.unit().to_string(),
        rollback_enabled,
        finality_checked,
        route: None,
        params: vec![(pname.to_string(), pmin, pmax)],
        policy_guards,
        missing_guards,
    });
}

fn render_starter_forge_yaml(report: &ScanReport) -> String {
    let raw_name = Path::new(&report.root)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("forge_app");
    let repo_name = sanitize_ident(raw_name);

    let mut out = String::new();
    out.push_str("# Forge Airlock Specification (Cloud-Verifiable Schema)\n");
    out.push_str("# Synthesized deterministically offline by `forge-scan init` from discovered entrypoints & sinks\n");
    out.push_str("version: 1\n");
    out.push_str(&format!("service: {repo_name}\n"));
    out.push_str("graph_id: 101\n");

    let secrets = collect_isolated_secrets(report);
    out.push_str("\nforge_relay:\n");
    out.push_str("  bus_key_domain: 1\n");
    out.push_str("  relay_key_domain: 2\n");
    out.push_str("  isolated_secrets:\n");
    for sec in &secrets {
        out.push_str(&format!("    - {sec}\n"));
    }

    let flows = synthesize_flows(report);
    out.push_str("\nflows:\n");
    for fl in &flows {
        for c in &fl.comments {
            out.push_str(&format!("  # {c}\n"));
        }
        out.push_str(&format!("  - name: {}\n", fl.name));
        out.push_str(&format!("    kind: {}\n", fl.kind));
        out.push_str(&format!("    unit: {}\n", fl.unit));
        out.push_str(&format!("    output_unit: {}\n", fl.unit));
        if fl.rollback_enabled {
            out.push_str("    rollback_enabled: true\n");
        } else {
            out.push_str(
                "    rollback_enabled: false  # DETECTED MISSING IN CODE: no transaction/rollback boundary observed; add rollback or lock with forge_sdk\n",
            );
        }
        if fl.finality_checked {
            out.push_str("    finality: checked\n");
        } else {
            out.push_str(
                "    finality: unchecked  # DETECTED MISSING IN CODE: no idempotency_key / event_id dedup observed; add idempotency or lock with forge_sdk\n",
            );
        }
        if let Some(ref route) = fl.route {
            out.push_str(&format!("    route: {route}\n"));
        }
        out.push_str("    params:\n");
        for (pname, pmin, pmax) in &fl.params {
            out.push_str(&format!("      {pname}:\n"));
            out.push_str(&format!("        min: {pmin}\n"));
            out.push_str(&format!("        max: {pmax}\n"));
            out.push_str("        integer_only: true\n");
        }
        if fl.policy_guards.is_empty() {
            out.push_str(
                "    policy_guards: []  # DETECTED MISSING IN CODE: no auth, idempotency, or lock guards observed\n",
            );
            for mg in &fl.missing_guards {
                out.push_str(&format!("      # DETECTED MISSING IN CODE: {mg}\n"));
            }
        } else {
            out.push_str("    policy_guards:\n");
            for g in &fl.policy_guards {
                out.push_str(&format!("      - {g}\n"));
            }
            for mg in &fl.missing_guards {
                out.push_str(&format!("      # DETECTED MISSING IN CODE: {mg}\n"));
            }
        }
    }

    out.push_str(&format!(
        "\n# Discovery summary: {} critical sink(s) ({} reachable), {} AI/MCP tool(s), {:.1}% verified coverage\n",
        report.coverage.total_critical_sinks,
        report.coverage.sinks_reachable_from_entrypoints,
        report.ai_tools.len(),
        report.coverage.verified_sink_coverage_pct,
    ));
    out
}

/// Optional BYOK LLM enrichment — ONLY executes when explicitly requested via `--llm` + `FORGE_LLM_URL`.
/// Sends ONLY extracted sink snippets (never full repository files).
fn run_byok_llm_enrichment(report: &ScanReport) -> Result<String, String> {
    let endpoint = env::var("FORGE_LLM_URL").map_err(|_| {
        "--llm requires FORGE_LLM_URL (e.g., https://api.openai.com/v1/chat/completions or local Ollama endpoint)".to_string()
    })?;
    let api_key = env::var("FORGE_LLM_API_KEY").unwrap_or_default();
    let model = env::var("FORGE_LLM_MODEL").unwrap_or_else(|_| "gpt-4o-mini".to_string());

    let sink_summary: Vec<String> = report
        .sinks
        .iter()
        .take(10)
        .map(|s| format!("{}:{} {} [{}]", s.file, s.line, s.callee, s.category.label()))
        .collect();

    let payload = serde_json::json!({
        "model": model,
        "messages": [
            {
                "role": "system",
                "content": "You are a Forge formal-verification architect. Propose 3 concise airlock invariants for these sink snippets."
            },
            {
                "role": "user",
                "content": format!("Discovered critical sinks:\n{}", sink_summary.join("\n"))
            }
        ],
        "max_tokens": 300
    });

    let mut cmd = Command::new("curl");
    cmd.args([
        "-sS",
        "--max-time",
        "15",
        "-X",
        "POST",
        "-H",
        "Content-Type: application/json",
    ]);
    if !api_key.is_empty() {
        cmd.args(["-H", &format!("Authorization: Bearer {api_key}")]);
    }
    cmd.args(["-d", &payload.to_string(), &endpoint]);

    let out = cmd
        .output()
        .map_err(|e| format!("BYOK LLM curl invocation failed: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "BYOK LLM endpoint returned error: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let body = String::from_utf8_lossy(&out.stdout);
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) {
        if let Some(msg) = v["choices"][0]["message"]["content"].as_str() {
            return Ok(msg.trim().to_string());
        }
    }
    Ok(body.chars().take(400).collect())
}
