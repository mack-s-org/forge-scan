use forge_scan::model::Severity;
use forge_scan::scanner::{scan_repo, ScanOptions};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("forge_scan_v021_{label}_{nanos}"));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn collapses_duplicate_chain_hops_and_tags_loopback_vs_exposed_servers() {
    let dir = temp_dir("hops_loopback");
    fs::create_dir_all(dir.join("sandbox")).unwrap();
    fs::create_dir_all(dir.join("prod")).unwrap();
    fs::create_dir_all(dir.join("storage")).unwrap();

    fs::write(
        dir.join("storage/log.ts"),
        r#"
export class EventLog {
  #sql: any;
  async append(event: string) {
    await this.#sql.query(`INSERT INTO events (body) VALUES ($1)`, [event]);
  }
}
"#,
    )
    .unwrap();

    // Loopback-only 3-entrypoint nested chain (createServer -> handle -> handleRedteam -> append -> this.#sql.query)
    fs::write(
        dir.join("sandbox/server.ts"),
        r#"
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { EventLog } from "../storage/log.ts";

const log = new EventLog();

async function handleRedteam(req: IncomingMessage, res: ServerResponse) {
  await log.append(req.url ?? "/");
  res.end("ok");
}

async function handle(req: IncomingMessage, res: ServerResponse) {
  await handleRedteam(req, res);
}

createServer((req, res) => void handle(req, res)).listen(4848, "127.0.0.1", () => {
  console.log("sandbox listening on 127.0.0.1:4848");
});
"#,
    )
    .unwrap();

    // Exposed production listener (no host -> binds 0.0.0.0 / ::) MUST remain CRITICAL!
    fs::write(
        dir.join("prod/server.ts"),
        r#"
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { EventLog } from "../storage/log.ts";

const prodLog = new EventLog();

async function handleProd(req: IncomingMessage, res: ServerResponse) {
  await prodLog.append(req.url ?? "/");
  res.end("ok");
}

createServer((req, res) => void handleProd(req, res)).listen(8080);
"#,
    )
    .unwrap();

    let report = scan_repo(&ScanOptions::new(dir.clone())).expect("scan_repo");
    let auth_findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "AUTH_IDOR_WAYPOINT")
        .collect();

    // Expect EXACTLY 2 findings total: 1 collapsed outermost chain in sandbox/server.ts + 1 in prod/server.ts
    // (handle, handleRedteam, and handleProd must NOT emit duplicate findings!)
    let sandbox_findings: Vec<_> = auth_findings
        .iter()
        .filter(|f| f.file == "sandbox/server.ts")
        .collect();
    assert_eq!(
        sandbox_findings.len(),
        1,
        "duplicate inner chain hops (handle / handleRedteam) must collapse into 1 outermost finding: {sandbox_findings:?}"
    );
    let sb = sandbox_findings[0];
    assert_eq!(
        sb.severity,
        Severity::Medium,
        "loopback-only listener (127.0.0.1) must downgrade from CRITICAL to MEDIUM: {sb:?}"
    );
    assert!(sb.loopback_only, "loopback_only flag must be true: {sb:?}");
    assert!(
        sb.call_chain.len() >= 4,
        "outermost chain must preserve full hop sequence: {:?}",
        sb.call_chain
    );
    assert!(
        sb.call_chain.iter().any(|c| c.contains("handleRedteam")),
        "collapsed chain must still show intermediate hop handleRedteam: {:?}",
        sb.call_chain
    );

    let prod_findings: Vec<_> = auth_findings
        .iter()
        .filter(|f| f.file == "prod/server.ts")
        .collect();
    assert_eq!(
        prod_findings.len(),
        1,
        "prod/server.ts must collapse handleProd into outermost createServer finding: {prod_findings:?}"
    );
    let pr = prod_findings[0];
    assert_eq!(
        pr.severity,
        Severity::Critical,
        "exposed listener (.listen(8080)) must stay CRITICAL: {pr:?}"
    );
    assert!(
        !pr.loopback_only,
        "exposed listener must have loopback_only=false: {pr:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn inline_forge_ignore_and_string_literal_negative_control() {
    let dir = temp_dir("forge_ignore");
    fs::write(
        dir.join("queries.ts"),
        r#"
export async function okSuppressedSameLine(tx: any, col: string) {
  return tx.query(`SELECT * FROM t WHERE id = '${col}'`); // forge-ignore: RAW_SQL_INTERPOLATION -- safe allowlisted id
}

export async function okSuppressedPrevLine(tx: any, col: string) {
  // forge-ignore: RAW_SQL_INTERPOLATION -- audited migration helper
  return tx.query(`SELECT * FROM t WHERE name = '${col}'`);
}

export async function mustNotSuppressInsideString(tx: any, col: string) {
  const note = "// forge-ignore: RAW_SQL_INTERPOLATION";
  return tx.query(`SELECT * FROM t WHERE note = '${note}' AND id = '${col}'`);
}
"#,
    )
    .unwrap();

    let report = scan_repo(&ScanOptions::new(dir.clone())).expect("scan_repo");
    let sql_findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "RAW_SQL_INTERPOLATION")
        .collect();
    assert_eq!(
        report.suppressed_count, 2,
        "expected exactly 2 inline forge-ignore suppressions: {report:?}"
    );
    assert_eq!(
        sql_findings.len(),
        1,
        "unsuppressed query (and string-literal fake ignore) must still fire: {sql_findings:?}"
    );
    assert!(sql_findings[0].matched_code.contains("WHERE note"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn baseline_diffing_survives_line_shifts_and_sarif_2_1_0_is_valid() {
    let bin = env!("CARGO_BIN_EXE_forge-scan");
    let dir = temp_dir("baseline_sarif");
    let baseline_file = dir.join(".forge-baseline.json");
    let sarif_file = dir.join("forge-scan.sarif");

    let initial_src = r#"
export async function legacyQuery(tx: any, userId: string) {
  return tx.query(`SELECT * FROM users WHERE id = '${userId}'`);
}
"#;
    fs::write(dir.join("db.ts"), initial_src).unwrap();

    // 1. Write baseline + emit SARIF to file and stdout
    let out_sarif = Command::new(bin)
        .args([
            "scan",
            dir.to_str().unwrap(),
            "--write-baseline",
            baseline_file.to_str().unwrap(),
            "--sarif",
            "--sarif-out",
            sarif_file.to_str().unwrap(),
        ])
        .output()
        .expect("run forge-scan --sarif --write-baseline");
    assert!(
        out_sarif.status.success(),
        "sarif run failed: {}",
        String::from_utf8_lossy(&out_sarif.stderr)
    );
    let sarif_stdout = String::from_utf8_lossy(&out_sarif.stdout);
    assert!(
        !sarif_stdout.contains("Audit the source"),
        "SARIF output must not include plain-text CLI footer"
    );
    let sarif_val: serde_json::Value =
        serde_json::from_str(&sarif_stdout).expect("stdout must be valid SARIF JSON");
    assert_eq!(sarif_val["version"], "2.1.0");
    assert_eq!(sarif_val["runs"][0]["tool"]["driver"]["name"], "forge-scan");
    assert_eq!(
        sarif_val["runs"][0]["tool"]["driver"]["version"],
        env!("CARGO_PKG_VERSION")
    );
    let results = sarif_val["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["ruleId"], "RAW_SQL_INTERPOLATION");
    assert_eq!(results[0]["level"], "error");
    assert!(results[0]["partialFingerprints"]["primaryLocationLineHash"]
        .as_str()
        .map(|s| s.len() == 32)
        .unwrap_or(false));
    assert!(sarif_file.exists(), "--sarif-out file must be written");

    // 2. Shift line numbers by prepending 5 lines -> --baseline --strict MUST STILL PASS (exit 0)!
    let shifted_src = format!("// line 1\n// line 2\n// line 3\n// line 4\n// line 5\n{initial_src}");
    fs::write(dir.join("db.ts"), &shifted_src).unwrap();
    let out_base_ok = Command::new(bin)
        .args([
            "scan",
            dir.to_str().unwrap(),
            "--baseline",
            baseline_file.to_str().unwrap(),
            "--strict",
            "--json",
        ])
        .output()
        .expect("run forge-scan --baseline --strict");
    assert!(
        out_base_ok.status.success(),
        "baselined finding shifted by 5 lines must still pass --strict:\n{}",
        String::from_utf8_lossy(&out_base_ok.stdout)
    );
    let base_ok_json: serde_json::Value =
        serde_json::from_slice(&out_base_ok.stdout).expect("valid json");
    assert_eq!(base_ok_json["findings"].as_array().unwrap().len(), 0);
    assert_eq!(base_ok_json["baselined_count"], 1);

    // 3. Add a brand-new regression -> --baseline --strict MUST FAIL (exit 1) reporting ONLY the new finding!
    let regressed_src = format!(
        "{shifted_src}\nexport async function brandNewLeak(tx: any, acct: string) {{\n  return tx.query(`DELETE FROM accounts WHERE id = '${{acct}}'`);\n}}\n"
    );
    fs::write(dir.join("db.ts"), &regressed_src).unwrap();
    let out_base_fail = Command::new(bin)
        .args([
            "scan",
            dir.to_str().unwrap(),
            "--baseline",
            baseline_file.to_str().unwrap(),
            "--strict",
            "--json",
        ])
        .output()
        .expect("run forge-scan --baseline --strict on regression");
    assert!(
        !out_base_fail.status.success(),
        "new regression must fail --strict even with baseline"
    );
    let base_fail_json: serde_json::Value =
        serde_json::from_slice(&out_base_fail.stdout).expect("valid json");
    let new_findings = base_fail_json["findings"].as_array().unwrap();
    assert_eq!(new_findings.len(), 1);
    assert!(new_findings[0]["matched_code"]
        .as_str()
        .unwrap()
        .contains("DELETE FROM accounts"));
    assert_eq!(base_fail_json["baselined_count"], 1);

    let _ = fs::remove_dir_all(&dir);
}
