use crate::model::{DomainPack, ScanReport, SinkCategory};
use crate::scanner::{scan_repo, ScanOptions};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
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
    let mut s: String = raw
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
        .collect();
    if s.is_empty() {
        s = "forge_app".to_string();
    }
    s.truncate(48);
    s
}

fn render_starter_forge_yaml(report: &ScanReport) -> String {
    let raw_name = Path::new(&report.root)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("forge_app");
    let repo_name = sanitize_ident(raw_name);

    let mut out = String::new();
    out.push_str("# Starter Forge Airlock Specification (Cloud-Verifiable Schema)\n");
    out.push_str("# Generated deterministically offline by `forge-scan init`\n");
    out.push_str("version: 1\n");
    out.push_str(&format!("service: {repo_name}\n"));
    out.push_str("graph_id: 101\n");

    let mut cats: BTreeSet<SinkCategory> = BTreeSet::new();
    for s in &report.sinks {
        cats.insert(s.category);
    }

    out.push_str("\nforge_relay:\n");
    out.push_str("  bus_key_domain: 1\n");
    out.push_str("  relay_key_domain: 2\n");
    out.push_str("  isolated_secrets:\n");
    if cats.contains(&SinkCategory::Payment) {
        out.push_str("    - STRIPE_SECRET_KEY\n");
        out.push_str("    - STRIPE_WEBHOOK_SECRET\n");
    }
    if cats.contains(&SinkCategory::OutboundComms) {
        out.push_str("    - TWILIO_AUTH_TOKEN\n");
    }
    if cats.contains(&SinkCategory::DbMutation) || cats.is_empty() {
        out.push_str("    - DATABASE_URL\n");
    }

    out.push_str("\nflows:\n");
    let has_commerce = report.stack_profile.active_packs.contains(&DomainPack::CommerceLedger)
        || cats.contains(&SinkCategory::Payment);
    let has_ai = report.stack_profile.active_packs.contains(&DomainPack::AiMcpAgent)
        || !report.ai_tools.is_empty();
    let has_hw = report
        .stack_profile
        .active_packs
        .contains(&DomainPack::CyberPhysicalHardware)
        || cats.contains(&SinkCategory::HardwareActuator);

    if has_commerce || (!has_ai && !has_hw) {
        out.push_str("  - name: ledger_airlock\n");
        out.push_str("    kind: saga_hold\n");
        out.push_str("    unit: USD_CENTS\n");
        out.push_str("    output_unit: USD_CENTS\n");
        out.push_str("    rollback_enabled: true\n");
        out.push_str("    finality: checked\n");
        out.push_str("    route: /api/withdraw\n");
        out.push_str("    params:\n");
        out.push_str("      amount:\n");
        out.push_str("        min: 1\n");
        out.push_str("        max: 10000\n");
        out.push_str("        integer_only: true\n");
        out.push_str("    policy_guards:\n");
        out.push_str("      - authenticated_user\n");
        out.push_str("      - atomic_hold_commit\n");
    }
    if has_ai {
        out.push_str("  - name: ai_tool_guardrail\n");
        out.push_str("    kind: guardrail_tool\n");
        out.push_str("    unit: USD_CENTS\n");
        out.push_str("    output_unit: USD_CENTS\n");
        out.push_str("    rollback_enabled: true\n");
        out.push_str("    finality: checked\n");
        out.push_str("    route: /api/ai/adjust\n");
        out.push_str("    params:\n");
        out.push_str("      amount:\n");
        out.push_str("        min: 1\n");
        out.push_str("        max: 10000\n");
        out.push_str("        integer_only: true\n");
        out.push_str("    policy_guards:\n");
        out.push_str("      - authenticated_user\n");
        out.push_str("      - numeric_clamp\n");
    }
    if has_hw {
        out.push_str("  - name: actuator_envelope\n");
        out.push_str("    kind: guardrail_tool\n");
        out.push_str("    unit: THRUST_MILLI\n");
        out.push_str("    output_unit: THRUST_MILLI\n");
        out.push_str("    rollback_enabled: true\n");
        out.push_str("    finality: checked\n");
        out.push_str("    params:\n");
        out.push_str("      throttle:\n");
        out.push_str("        min: 0\n");
        out.push_str("        max: 1000\n");
        out.push_str("        integer_only: true\n");
        out.push_str("    policy_guards:\n");
        out.push_str("      - hardware_geofence_clamp\n");
    }

    out.push_str(&format!(
        "\n# Discovery summary: {} critical sink(s), {} AI/MCP tool(s), {:.1}% verified coverage\n",
        report.coverage.total_critical_sinks,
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
