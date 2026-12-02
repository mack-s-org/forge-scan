use crate::model::{Finding, ScanReport, Severity};
use crate::sample_receipt::sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineEntry {
    pub fingerprint: String,
    pub rule_id: String,
    pub file: String,
    pub line: usize,
    pub matched_code: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineFile {
    pub version: u32,
    pub tool: String,
    pub entries: Vec<BaselineEntry>,
}

/// Stable 128-bit hex fingerprint for baseline diffing and SARIF `partialFingerprints`.
/// Intentionally omits line numbers so inserting unrelated lines above a finding does not break baselines.
pub fn finding_fingerprint(f: &Finding) -> String {
    let payload = format!("v1\0{}\0{}\0{}", f.rule_id, f.file, f.matched_code.trim());
    let full = sha256_hex(payload.as_bytes());
    full[..32].to_string()
}

pub fn load_baseline_fingerprints(path: &Path) -> Result<HashSet<String>, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("cannot read baseline file `{}`: {e}", path.display()))?;
    let parsed: BaselineFile = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid baseline JSON `{}`: {e}", path.display()))?;
    Ok(parsed.entries.into_iter().map(|e| e.fingerprint).collect())
}

pub fn write_baseline_file(path: &Path, findings: &[Finding]) -> Result<usize, String> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut entries: Vec<BaselineEntry> = Vec::new();
    for f in findings {
        let fp = finding_fingerprint(f);
        if seen.insert(fp.clone()) {
            entries.push(BaselineEntry {
                fingerprint: fp,
                rule_id: f.rule_id.clone(),
                file: f.file.clone(),
                line: f.line,
                matched_code: f.matched_code.clone(),
            });
        }
    }
    entries.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.fingerprint.cmp(&b.fingerprint))
    });
    let count = entries.len();
    let doc = BaselineFile {
        version: 1,
        tool: "forge-scan".to_string(),
        entries,
    };
    let serialized = serde_json::to_string_pretty(&doc)
        .map_err(|e| format!("failed to serialize baseline JSON: {e}"))?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create parent dir `{}`: {e}", parent.display()))?;
        }
    }
    fs::write(path, format!("{serialized}\n"))
        .map_err(|e| format!("cannot write baseline file `{}`: {e}", path.display()))?;
    Ok(count)
}

/// Check if a finding at 1-based `line` is suppressed by an inline comment on `line` or `line - 1`:
///   `// forge-ignore: RULE_ID -- reason`
///   `# forge-ignore: RULE_A, RULE_B`
///   `/* forge-ignore: all */`
///   `-- forge-ignore: SUPABASE_MISSING_RLS`
pub fn is_finding_inline_suppressed(source: &str, line: usize, rule_id: &str) -> bool {
    if line == 0 {
        return false;
    }
    let lines: Vec<&str> = source.lines().collect();
    let idx = line.saturating_sub(1);
    let rule_upper = rule_id.to_ascii_uppercase();
    let check_indices = if idx > 0 {
        vec![idx, idx - 1]
    } else {
        vec![idx]
    };
    for li in check_indices {
        if let Some(text) = lines.get(li) {
            if line_has_forge_ignore(text, &rule_upper) {
                return true;
            }
        }
    }
    false
}

fn line_has_forge_ignore(line_text: &str, rule_upper: &str) -> bool {
    let Some(comment_tail) = extract_comment_tail(line_text) else {
        return false;
    };
    let lower = comment_tail.to_ascii_lowercase();
    let Some(pos) = lower.find("forge-ignore:") else {
        return false;
    };
    let after = &comment_tail[pos + "forge-ignore:".len()..];
    // Stop before rationale separator `--` or block comment terminator `*/`
    let before_close = after.split("*/").next().unwrap_or(after);
    let rule_list = before_close.split("--").next().unwrap_or(before_close);
    for token in rule_list.split(|c: char| c == ',' || c.is_whitespace()) {
        let tok = token.trim().to_ascii_uppercase();
        if tok.is_empty() {
            continue;
        }
        if tok == "ALL" || tok == "*" || tok == rule_upper {
            return true;
        }
    }
    false
}

/// Extract comment text on a source line while avoiding false matches inside quoted strings.
fn extract_comment_tail(line: &str) -> Option<&str> {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    let mut escaped = false;
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if (in_single || in_double || in_backtick) && b == b'\\' {
            escaped = true;
            i += 1;
            continue;
        }
        if !in_double && !in_backtick && b == b'\'' {
            in_single = !in_single;
            i += 1;
            continue;
        }
        if !in_single && !in_backtick && b == b'"' {
            in_double = !in_double;
            i += 1;
            continue;
        }
        if !in_single && !in_double && b == b'`' {
            in_backtick = !in_backtick;
            i += 1;
            continue;
        }
        if !in_single && !in_double && !in_backtick {
            if b == b'#' {
                return Some(&line[i + 1..]);
            }
            if i + 1 < bytes.len() {
                let next = bytes[i + 1];
                if (b == b'/' && (next == b'/' || next == b'*')) || (b == b'-' && next == b'-') {
                    return Some(&line[i + 2..]);
                }
            }
        }
        i += 1;
    }
    None
}

fn sarif_level(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low => "note",
    }
}

fn sarif_security_severity(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical => "9.0",
        Severity::High => "7.5",
        Severity::Medium => "5.0",
        Severity::Low => "2.5",
    }
}

/// Format a `ScanReport` as OASIS SARIF 2.1.0 compatible with GitHub Code Scanning.
pub fn format_sarif_report(report: &ScanReport) -> Result<String, String> {
    let mut rules_by_id: BTreeMap<String, Value> = BTreeMap::new();
    let mut results: Vec<Value> = Vec::with_capacity(report.findings.len());

    for f in &report.findings {
        rules_by_id.entry(f.rule_id.clone()).or_insert_with(|| {
            json!({
                "id": f.rule_id,
                "name": f.rule_id,
                "shortDescription": { "text": f.title },
                "fullDescription": { "text": f.attack_vector },
                "help": { "text": format!("{}\n\nRemediation: {}", f.rationale, f.remediation) },
                "defaultConfiguration": { "level": sarif_level(f.severity) },
                "properties": {
                    "tags": ["security", f.domain.label()],
                    "security-severity": sarif_security_severity(f.severity),
                    "precision": "high"
                }
            })
        });

        let chain_suffix = if f.call_chain.is_empty() {
            String::new()
        } else {
            format!("\nCall chain: {}", f.call_chain.join(" -> "))
        };
        let msg = format!(
            "{}\nWhy: {}{chain_suffix}\nFix: {}",
            f.title, f.rationale, f.remediation
        );
        let fp = finding_fingerprint(f);

        results.push(json!({
            "ruleId": f.rule_id,
            "level": sarif_level(f.severity),
            "message": { "text": msg },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": f.file },
                    "region": { "startLine": f.line.max(1) }
                }
            }],
            "partialFingerprints": {
                "primaryLocationLineHash": fp
            },
            "properties": {
                "domain": f.domain.label(),
                "severity": f.severity.label(),
                "loopbackOnly": f.loopback_only
            }
        }));
    }

    let rules: Vec<Value> = rules_by_id.into_values().collect();
    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "forge-scan",
                    "version": report.version,
                    "informationUri": "https://github.com/mack-s-org/forge-scan",
                    "rules": rules
                }
            },
            "results": results,
            "properties": {
                "scannedFiles": report.scanned_files,
                "totalLines": report.total_lines,
                "scanElapsedMs": report.scan_elapsed_ms,
                "suppressedCount": report.suppressed_count,
                "baselinedCount": report.baselined_count
            }
        }]
    });

    serde_json::to_string_pretty(&sarif)
        .map_err(|e| format!("failed to serialize SARIF report: {e}"))
}
