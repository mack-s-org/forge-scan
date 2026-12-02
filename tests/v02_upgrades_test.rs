use forge_scan::blueprint::{check_forge_yaml_file, run_verify_verifier};
use forge_scan::fuzz::{fuzz_repo, FuzzOptions};
use forge_scan::model::Language;
use forge_scan::sample_receipt::{sha256_hex, CLAMP16_ARM64_BYTES, CLAMP16_EXPECTED_SHA256};
use forge_scan::scanner::{scan_repo, ScanOptions};
use forge_scan::whitebox::extract_whitebox_hints;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("forge_scan_v02_{label}_{nanos}"));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn chronicle_four_blind_spots_are_fixed_cleanly() {
    let dir = temp_dir("chronicle_fixes");
    fs::create_dir_all(dir.join("service")).unwrap();
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::create_dir_all(dir.join("evals")).unwrap();

    // 1. Parameterized tx.query($1, [`claims/${...}`]) MUST NOT fire RAW_SQL_INTERPOLATION,
    //    while real args[0] interpolation MUST fire!
    fs::write(
        dir.join("src/claims.ts"),
        r#"
export async function lockClaims(tx: any, scope: { tenantId: string; householdId: string }) {
  await tx.query(`SELECT pg_advisory_xact_lock(hashtext($1))`, [`claims/${scope.tenantId}/${scope.householdId}`]);
  await tx.query(`INSERT INTO claims (tenant_id) VALUES ($1)`, [scope.tenantId]);
}
export async function unsafeSearch(tx: any, tenantId: string) {
  return tx.query(`SELECT * FROM claims WHERE tenant_id = '${tenantId}'`);
}
"#,
    )
    .unwrap();

    // 2. Raw node:http createServer + (req: IncomingMessage, res: ServerResponse) -> reachable Postgres + S3 + raw OpenAI fetch
    fs::write(
        dir.join("service/server.ts"),
        r#"
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { lockClaims } from "../src/claims.ts";

export async function handleTurn(req: IncomingMessage, res: ServerResponse, tx: any, s3: any) {
  if (req.url?.startsWith("/v1/turn")) {
    await lockClaims(tx, { tenantId: "t1", householdId: "h1" });
    await s3.putObject({ Bucket: "b", Key: "k", Body: "v" });
    await fetch("https://api.openai.com/v1/responses", {
      method: "POST",
      body: JSON.stringify({ model: "gpt-4.1", input: "hello" }),
      signal: AbortSignal.timeout(5000),
    });
  }
  res.end("ok");
}

const server = createServer((req, res) => void handleTurn(req, res, null, null));
server.listen(8080);
"#,
    )
    .unwrap();

    // 3. Static execSync literal MUST NOT be flagged as critical sink, and evals/ LLM token-cost `/ 1e6` MUST NOT fire FLOAT_MONEY_DOSAGE
    fs::write(
        dir.join("evals/score.ts"),
        r#"
import { execSync } from "node:child_process";
const PRICE = { in: 2.5, out: 10.0 };
export function runEval(inputTokens: number, outputTokens: number) {
  const sha = execSync("git rev-parse --short HEAD", { encoding: "utf8" });
  const cost = (inputTokens * PRICE.in + outputTokens * PRICE.out) / 1e6;
  return { sha, cost };
}
"#,
    )
    .unwrap();

    let report = scan_repo(&ScanOptions::new(dir.clone())).expect("scan_repo");

    // Fix 1: Only line 7 (`unsafeSearch`) fires RAW_SQL_INTERPOLATION; line 3 parameterized query is 0 FP!
    let sql_findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "RAW_SQL_INTERPOLATION")
        .collect();
    assert_eq!(
        sql_findings.len(),
        1,
        "expected exactly 1 RAW_SQL_INTERPOLATION (unsafeSearch), got: {sql_findings:?}"
    );
    assert!(sql_findings[0].matched_code.contains("WHERE tenant_id"));

    // Fix 2 & 3: node:http entrypoint traces reachability to Postgres, S3, and raw OpenAI fetch!
    assert!(
        report.coverage.sinks_reachable_from_entrypoints >= 2,
        "expected >=2 sinks reachable from node:http entrypoint, got {}",
        report.coverage.sinks_reachable_from_entrypoints
    );
    assert!(
        !report.sinks.iter().any(|s| s.callee.contains("execSync")),
        "static literal execSync must not appear as critical sink: {:?}",
        report.sinks
    );
    assert!(
        report.sinks.iter().any(|s| s.callee == "fetch"),
        "raw OpenAI fetch must be classified as PaidLlmApi sink: {:?}",
        report.sinks
    );

    // Fix 4: Zero FLOAT_MONEY_DOSAGE in evals/score.ts!
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.rule_id == "FLOAT_MONEY_DOSAGE"),
        "LLM token-cost estimator in evals/ must not fire FLOAT_MONEY_DOSAGE: {:?}",
        report.findings
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn local_check_and_verify_verifier_15_of_15_zero_mocks() {
    // 1. FIPS 180-4 SHA-256 NIST vector + exact 1,968-byte clamp16 check
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(CLAMP16_ARM64_BYTES.len(), 1968);
    assert_eq!(sha256_hex(&CLAMP16_ARM64_BYTES), CLAMP16_EXPECTED_SHA256);

    // 2. forge-scan check on valid vs broken forge.yaml
    let dir = temp_dir("check_specs");
    let good = dir.join("good.yaml");
    fs::write(
        &good,
        r#"version: 1
service: wallet_demo
graph_id: 101
forge_relay:
  bus_key_domain: 11
  relay_key_domain: 22
  isolated_secrets: [STRIPE_SECRET_KEY]
flows:
  - name: withdraw
    kind: saga_hold
    unit: USD_CENTS
    output_unit: USD_CENTS
    rollback_enabled: true
    refund_multiplier: 1
    finality: checked
    policy_guards: [authenticated_user]
    params:
      amount:
        min: 1
        max: 50000
"#,
    )
    .unwrap();
    let ok_rep = check_forge_yaml_file(&good).expect("check valid yaml");
    assert!(ok_rep.passed, "expected valid spec to pass: {ok_rep:?}");
    assert!(ok_rep.elapsed_ms < 50.0);
    assert!(ok_rep
        .intent_cards
        .as_ref()
        .unwrap()
        .upgrade_note
        .contains("Local structural check passed (<5 ms)"));

    let bad = dir.join("bad.yaml");
    fs::write(
        &bad,
        fs::read_to_string(&good)
            .unwrap()
            .replace("rollback_enabled: true", "rollback_enabled: false"),
    )
    .unwrap();
    let bad_rep = check_forge_yaml_file(&bad).expect("check broken yaml");
    assert!(!bad_rep.passed);
    assert!(bad_rep.violations.iter().any(|v| v.code == "ORPHAN_HOLD"));
    assert!(bad_rep.violations[0]
        .counterexample_movie
        .contains("ORPHAN_HOLD"));

    // 3. Full 15-trap verify-verifier + custom trap
    let vv = run_verify_verifier(None, Some(&bad)).expect("verify-verifier");
    assert!(vv.control_passed, "unmutated control must pass");
    assert_eq!(vv.traps_total, 15);
    assert_eq!(vv.traps_blocked, 15, "all 15 traps must be BLOCKED: {:?}", vv.traps);
    assert!(vv.silicon_receipt.bytes_match);
    assert!(vv.silicon_receipt.merkle_inclusion_valid);
    assert!(vv.silicon_receipt.merkle_consistency_valid);
    assert!(!vv.custom_trap_report.as_ref().unwrap().passed);

    // 4. CLI end-to-end exit codes for `check` and `verify-verifier`
    let bin = env!("CARGO_BIN_EXE_forge-scan");
    let vv_out = Command::new(bin)
        .args(["verify-verifier"])
        .output()
        .expect("run verify-verifier");
    assert!(vv_out.status.success());
    let vv_stdout = String::from_utf8_lossy(&vv_out.stdout);
    assert!(vv_stdout.contains("Scoreboard: 15/15 BLOCKED"));
    assert!(vv_stdout.contains("1968 bytes"));

    let chk_bad = Command::new(bin)
        .args(["check", bad.to_str().unwrap()])
        .output()
        .expect("run check on broken yaml");
    assert!(!chk_bad.status.success());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn whitebox_branch_extraction_and_schema_discovery_hit_deep_python_branch() {
    let py_src = r#"
from pydantic import BaseModel

class WithdrawReq(BaseModel):
    user_id: str
    amount: int

@tool
def deep_branch_tool(user_id: str, amount: int):
    if amount == 1337:
        return 1 // 0
    if user_id == "vip_admin":
        return {"ok": True, "amount": amount}
    return {"ok": True, "amount": amount}
"#;
    let hints = extract_whitebox_hints(py_src, Language::Python, "deep_branch_tool");
    assert!(
        hints.branch_ints.contains(&1336)
            && hints.branch_ints.contains(&1337)
            && hints.branch_ints.contains(&1338),
        "expected C-1, C, C+1 for 1337, got: {:?}",
        hints.branch_ints
    );
    assert!(hints.branch_strings.contains(&"vip_admin".to_string()));
    assert!(hints.schemas.contains_key("WithdrawReq"));

    // Verify Zod & TypeScript interface schema extraction too
    let ts_src = r#"
interface PayoutInput {
  recipient: string;
  amount: number;
}
const RefundSchema = z.object({
  orderId: z.string(),
  cents: z.number(),
});
export function checkTier(amount: number) {
  if (amount > 5000) return "review";
  return "ok";
}
"#;
    let ts_hints = extract_whitebox_hints(ts_src, Language::TypeScript, "checkTier");
    assert!(ts_hints.branch_ints.contains(&4999) && ts_hints.branch_ints.contains(&5001));
    assert!(ts_hints.schemas.contains_key("PayoutInput"));
    assert!(ts_hints.schemas.contains_key("RefundSchema"));

    // Live zero-mock fuzz execution hits the hidden `amount == 1337` ZeroDivisionError via white-box C extraction!
    let dir = temp_dir("whitebox_fuzz");
    fs::write(
        dir.join("agent_tools.py"),
        r#"
def tool(fn): return fn

@tool
def process_refund(user_id: str, amount: int):
    if amount == 1337:
        return 1 // 0
    return {"refunded": amount}
"#,
    )
    .unwrap();

    let fuzz_rep = fuzz_repo(&FuzzOptions::new(dir.clone())).expect("fuzz_repo");
    assert!(
        fuzz_rep
            .confirmed_exploits
            .iter()
            .any(|e| e.inputs.contains("1337") && e.evidence.contains("ZeroDivisionError")),
        "expected white-box fuzzer to hit hidden branch amount==1337 and confirm ZeroDivisionError, got: {:?}",
        fuzz_rep.confirmed_exploits
    );

    let _ = fs::remove_dir_all(&dir);
}
