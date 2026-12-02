use forge_scan::fuzz::{fuzz_repo, ExploitKind, FuzzOptions};
use forge_scan::init_spec::init_forge_spec;
use forge_scan::model::DomainPack;
use forge_scan::scanner::{scan_repo, ScanOptions};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicI64, Ordering},
    Arc,
};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn make_temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("forge_scan_unit_{tag}_{nanos}"));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn detects_polyglot_sinks_and_bug_packs_with_exact_lines() {
    let dir = make_temp_dir("polyglot");

    fs::write(
        dir.join("package.json"),
        r#"{"dependencies": {"stripe": "^14.0.0", "@supabase/supabase-js": "^2.40.0", "next": "14.2.0"}}"#,
    )
    .unwrap();
    fs::write(
        dir.join("pyproject.toml"),
        "[project]\ndependencies = [\"fastapi\", \"openai\", \"pymavlink\", \"mcp\"]\n",
    )
    .unwrap();

    fs::create_dir_all(dir.join("backend")).unwrap();
    fs::write(
        dir.join("backend/app.py"),
        r#"import os
import pickle
import requests
import subprocess
import stripe
from fastapi import FastAPI
from openai import OpenAI

app = FastAPI()
client = OpenAI()

@app.post("/api/refund")
def refund_order(order_id: str, amount: float):
    key = os.environ["STRIPE_SECRET_KEY"]
    fee_amount = amount * 0.029
    bal = get_balance(order_id)
    if bal >= amount:
        set_balance(order_id, bal - amount)
    try:
        stripe.Refund.create(amount=int(amount), metadata={"fee": fee_amount})
    except Exception:
        pass
    requests.post("https://hooks.example.com/notify", json={"id": order_id})
    return {"ok": True, "k": bool(key)}

@app.post("/api/chat")
def public_chat(user_message: str):
    return client.chat.completions.create(
        model="gpt-4o",
        messages=[{"role": "user", "content": user_message}],
        tools=[{"type": "function", "function": {"name": "issue_refund"}}],
    )

@mcp.tool()
def issue_refund(order_id: str, amount: int):
    return stripe.Refund.create(amount=amount)

def dangerous_helpers(user_cmd: str, payload: bytes, uid: str, cursor):
    subprocess.run(f"echo {user_cmd}", shell=True)
    pickle.loads(payload)
    cursor.execute(f"DELETE FROM users WHERE id = '{uid}'")
"#,
    )
    .unwrap();

    fs::create_dir_all(dir.join("supabase/migrations")).unwrap();
    fs::write(
        dir.join("supabase/migrations/001_init.sql"),
        r#"CREATE TABLE public.orders (id uuid primary key, total bigint);
CREATE TABLE public.invoices (id uuid primary key, total bigint);
ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;
INSERT INTO storage.buckets (id, name, public) VALUES ('receipts', 'receipts', true);
"#,
    )
    .unwrap();

    fs::create_dir_all(dir.join("robotics")).unwrap();
    fs::write(
        dir.join("robotics/drone.py"),
        r#"from pymavlink import mavutil

def arm_vehicle():
    master = mavutil.mavlink_connection("/dev/ttyACM0")
    master.mav.command_long_send(1, 1, 400, 0, 1, 0, 0, 0, 0, 0, 0)
"#,
    )
    .unwrap();

    fs::create_dir_all(dir.join("app/api/webhook")).unwrap();
    fs::write(
        dir.join("app/api/webhook/route.ts"),
        r#"import { prisma } from "@/lib/prisma";

export async function POST(req: Request) {
  const body = await req.json();
  await prisma.ledgerEntry.create({ data: { amount: body.amount } });
  return Response.json({ ok: true });
}
"#,
    )
    .unwrap();

    fs::write(
        dir.join(".env.example"),
        "NEXT_PUBLIC_STRIPE_SECRET_KEY=sk_test_placeholder\n",
    )
    .unwrap();

    let opts = ScanOptions::new(dir.clone());
    let report = scan_repo(&opts).expect("scan succeeds");

    assert!(report.stack_profile.active_packs.contains(&DomainPack::CommerceLedger));
    assert!(report.stack_profile.active_packs.contains(&DomainPack::AiMcpAgent));
    assert!(report.stack_profile.active_packs.contains(&DomainPack::WebAuthSupabase));
    assert!(report.stack_profile.active_packs.contains(&DomainPack::CyberPhysicalHardware));

    let rule_ids: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
    for expected in [
        "SINK_BYPASS_PAYMENT",
        "SINK_BYPASS_ACTUATOR",
        "AUTH_IDOR_WAYPOINT",
        "TOCTOU_RACE",
        "FLOAT_MONEY_DOSAGE",
        "SILENT_ERROR_SWALLOW",
        "MISSING_HTTP_TIMEOUT",
        "AI_PROMPT_TO_TOOL_TAINT",
        "AI_TOOL_BLAST_RADIUS",
        "AI_TOOL_UNCLAMPED_ARG",
        "PAID_API_UNBOUNDED_DRAIN",
        "KEY_ISOLATION_VIOLATION",
        "KEY_ISOLATION_HARDWARE_DEV",
        "COMMAND_INJECTION",
        "UNSAFE_DESERIALIZATION",
        "RAW_SQL_INTERPOLATION",
        "SUPABASE_MISSING_RLS",
        "PUBLIC_STORAGE_BUCKET",
        "WEBHOOK_MISSING_IDEMPOTENCY",
        "CLIENT_EXPOSED_SECRET_ENV",
    ] {
        assert!(
            rule_ids.contains(&expected),
            "expected rule `{expected}` in {:?}",
            rule_ids
        );
    }

    let rls_findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "SUPABASE_MISSING_RLS")
        .collect();
    assert_eq!(rls_findings.len(), 1);
    assert!(rls_findings[0].title.contains("invoices"));

    let init = init_forge_spec(&dir, &dir.join("forge.yaml"), true, false).expect("init");
    assert!(
        init.yaml_content.contains("USD_CENTS"),
        "payment sink must synthesize USD_CENTS flow:\n{}",
        init.yaml_content
    );
    assert!(
        init.yaml_content.contains("ai_tool_"),
        "discovered AI tool must synthesize real ai_tool_ flow:\n{}",
        init.yaml_content
    );
    assert!(
        init.yaml_content.contains("THRUST_MILLI") || init.yaml_content.contains("DOSE_UL"),
        "discovered hardware sink must synthesize actuator flow:\n{}",
        init.yaml_content
    );
    let chk = forge_scan::blueprint::check_forge_yaml_str(&init.yaml_content)
        .expect("synthesized forge.yaml must parse in local verifier");
    assert!(
        !chk.passed && init.yaml_content.contains("# DETECTED MISSING IN CODE"),
        "unguarded polyglot repo must honestly fail forge-scan check with DETECTED MISSING IN CODE comments: {chk:?}\n{}",
        init.yaml_content
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn safe_forge_airlocked_code_has_zero_false_positives_and_full_coverage() {
    let dir = make_temp_dir("safe");
    fs::create_dir_all(dir.join("services")).unwrap();
    fs::write(
        dir.join("services/billing.py"),
        r#"from decimal import Decimal
import requests
import stripe
from forge_airlock import ForgeClient

def charge_verified(user_id: str, amount_cents: int, tx_id: str):
    # Comments mentioning eval(user_input) or subprocess.run(shell=True) must never trigger AST rules
    forge = ForgeClient()
    baton = forge.forge_hold(tx_id=tx_id, amount_cents=amount_cents)
    res = requests.post("https://relay.internal/charge", json={"baton": baton}, timeout=5)
    return res.json()

def pure_helper(x: int) -> int:
    try:
        return int(x)
    except ValueError:
        pass
    return 0

def safe_sql(cursor, user_id: str):
    cursor.execute("SELECT id FROM users WHERE id = %s", (user_id,))
"#,
    )
    .unwrap();

    fs::create_dir_all(dir.join("forge-relay")).unwrap();
    fs::write(
        dir.join("forge-relay/relay.py"),
        r#"import os
import stripe

def execute_verified_baton(baton):
    stripe.api_key = os.environ["STRIPE_SECRET_KEY"]
    return stripe.PaymentIntent.create(amount=baton.amount_cents, currency="usd")
"#,
    )
    .unwrap();

    let report = scan_repo(&ScanOptions::new(dir.clone())).expect("scan safe repo");
    assert!(
        report.findings.is_empty(),
        "expected 0 false positives on safe code, got: {:?}",
        report
            .findings
            .iter()
            .map(|f| (&f.rule_id, &f.file, f.line, &f.title))
            .collect::<Vec<_>>()
    );
    assert!(
        (report.coverage.verified_sink_coverage_pct - 100.0).abs() < 0.01,
        "expected 100% verified sink coverage inside forge-relay, got {:.1}%",
        report.coverage.verified_sink_coverage_pct
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fuzz_real_sqlite_confirms_race_webhook_dup_boundaries_panics_and_honest_unable_to_run() {
    let dir = make_temp_dir("fuzz_real_sqlite");
    fs::create_dir_all(dir.join("services")).unwrap();

    // Real SQLite-backed Python service (ZERO mocks: pure stdlib sqlite3!)
    fs::write(
        dir.join("services/ledger.py"),
        r#"import os
import sqlite3
import time

DB_PATH = os.environ.get("DB_PATH", "ledger.db")

def init_db():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("CREATE TABLE IF NOT EXISTS accounts (account TEXT PRIMARY KEY, balance INTEGER)")
    cur.execute("CREATE TABLE IF NOT EXISTS ledger_events (id INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT, amount INTEGER)")
    cur.execute("INSERT OR REPLACE INTO accounts (account, balance) VALUES ('acct_1', 100)")
    conn.commit()
    conn.close()

def get_balance(account: str) -> int:
    conn = sqlite3.connect(DB_PATH, timeout=5.0)
    cur = conn.cursor()
    row = cur.execute("SELECT balance FROM accounts WHERE account = ?", (account,)).fetchone()
    conn.close()
    return row[0] if row else 0

def set_balance(account: str, new_balance: int) -> None:
    conn = sqlite3.connect(DB_PATH, timeout=5.0)
    cur = conn.cursor()
    cur.execute("UPDATE accounts SET balance = ? WHERE account = ?", (new_balance, account))
    conn.commit()
    conn.close()

def withdraw_toctou(account: str, amount: int) -> bool:
    bal = get_balance(account)
    if bal >= amount:
        # Realistic I/O gap between DB read and write
        time.sleep(0.005)
        set_balance(account, bal - amount)
        return True
    return False

def process_webhook(event: dict) -> dict:
    conn = sqlite3.connect(DB_PATH, timeout=5.0)
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO ledger_events (event_id, amount) VALUES (?, ?)",
        (event["event_id"], event["amount"]),
    )
    conn.commit()
    conn.close()
    return {"ok": True}

def tool(fn):
    return fn

@tool
def adjust_credit_band(account: str, min_price: int, max_price: int) -> dict:
    bal = get_balance(account)
    set_balance(account, bal - int(max_price))
    return {"ok": True, "min": min_price, "max": max_price}

def compute_unit_fee(amount: float, count: int) -> float:
    fee_amount = (amount * 0.029) / count
    return fee_amount + 0.2
"#,
    )
    .unwrap();

    // Second file importing an uninstalled SDK must report UNABLE_TO_RUN cleanly (zero faking!)
    fs::write(
        dir.join("services/missing_dep.py"),
        r#"import nonexistent_payments_sdk_xyz

def pay_external(amount: int):
    return nonexistent_payments_sdk_xyz.stripe.Charge.create(amount=amount)
"#,
    )
    .unwrap();

    let mut opts = FuzzOptions::new(dir.clone());
    opts.workers = 20;
    let report = fuzz_repo(&opts).expect("real sqlite fuzz succeeds");

    // Verify the scanned repo itself was NEVER mutated (no ledger.db created inside dir!)
    assert!(
        !dir.join("ledger.db").exists() && !dir.join("services/ledger.db").exists(),
        "fuzz must execute inside /tmp without mutating scanned repo"
    );

    let kinds: Vec<ExploitKind> = report.confirmed_exploits.iter().map(|e| e.kind).collect();
    assert!(
        kinds.contains(&ExploitKind::ConfirmedRace),
        "expected real SQLite CONFIRMED_RACE, got: {:?}",
        report.confirmed_exploits
    );
    assert!(
        kinds.contains(&ExploitKind::ConfirmedIdempotencyDuplicate),
        "expected real SQLite CONFIRMED_IDEMPOTENCY_DUPLICATE, got: {:?}",
        report.confirmed_exploits
    );
    assert!(
        kinds.contains(&ExploitKind::ConfirmedBoundaryBypass),
        "expected real CONFIRMED_BOUNDARY_BYPASS (-1 / inverted min>max), got: {:?}",
        report.confirmed_exploits
    );
    assert!(
        kinds.contains(&ExploitKind::ConfirmedPanic),
        "expected real CONFIRMED_PANIC (ZeroDivisionError / int(NaN) / sqlite3.OverflowError), got: {:?}",
        report.confirmed_exploits
    );
    assert!(
        kinds.contains(&ExploitKind::ConfirmedFloatDrift),
        "expected real CONFIRMED_FLOAT_DRIFT, got: {:?}",
        report.confirmed_exploits
    );

    // Missing runtime dependency MUST be honestly reported as UNABLE_TO_RUN
    assert!(
        report
            .unable_to_run
            .iter()
            .any(|u| u.status == "UNABLE_TO_RUN" && u.file == "services/missing_dep.py"),
        "expected UNABLE_TO_RUN for missing_dep.py, got: {:?}",
        report.unable_to_run
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fuzz_rejects_remote_url_and_confirms_loopback_http_barrier_race_when_bind_permitted() {
    let dir = make_temp_dir("fuzz_http_race");

    // 1. Always refuse non-loopback hosts
    let mut bad_opts = FuzzOptions::new(dir.clone());
    bad_opts.local_url = Some("http://example.com/api/withdraw".to_string());
    assert!(fuzz_repo(&bad_opts).is_err());

    // 2. Bind ephemeral loopback server if sandbox allows loopback sockets (never hangs!)
    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(l) => l,
        Err(_) => {
            let _ = fs::remove_dir_all(&dir);
            return;
        }
    };
    let _ = listener.set_nonblocking(true);
    let port = listener.local_addr().unwrap().port();
    let balance = Arc::new(AtomicI64::new(100));
    let bal_srv = Arc::clone(&balance);
    let srv_thread = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut handlers = Vec::new();
        let mut accepted = 0usize;
        while accepted < 9 && Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    accepted += 1;
                    let b = Arc::clone(&bal_srv);
                    handlers.push(thread::spawn(move || {
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                        let mut buf = [0u8; 512];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        if n == 0 {
                            return; // pre-flight probe closed immediately
                        }
                        let cur = b.load(Ordering::SeqCst);
                        thread::sleep(Duration::from_millis(20));
                        if cur >= 100 {
                            b.fetch_sub(100, Ordering::SeqCst);
                            let _ = stream.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}",
                            );
                        } else {
                            let _ = stream.write_all(
                                b"HTTP/1.1 409 Conflict\r\nContent-Length: 12\r\nConnection: close\r\n\r\n{\"ok\":false}",
                            );
                        }
                    }));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for h in handlers {
            let _ = h.join();
        }
    });

    let mut ok_opts = FuzzOptions::new(dir.clone());
    ok_opts.workers = 8;
    ok_opts.local_url = Some(format!("http://127.0.0.1:{port}/withdraw"));
    let report = fuzz_repo(&ok_opts).expect("loopback barrier fuzz");
    let _ = srv_thread.join();

    if report
        .unable_to_run
        .iter()
        .any(|u| u.reason.contains("Operation not permitted") || u.reason.contains("Permission denied"))
    {
        let _ = fs::remove_dir_all(&dir);
        return;
    }

    assert!(
        report
            .confirmed_exploits
            .iter()
            .any(|e| e.kind == ExploitKind::ConfirmedRace),
        "expected CONFIRMED_RACE on loopback HTTP server, got exploits={:?} unable={:?}",
        report.confirmed_exploits,
        report.unable_to_run
    );
    assert!(balance.load(Ordering::SeqCst) < 0);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn native_plugin_configs_and_hooks_have_zero_mcp_and_valid_schemas() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let plugins = manifest_dir.join("plugins");

    let plugin_json: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(plugins.join("claude-code/.claude-plugin/plugin.json"))
            .expect("read plugin.json"),
    )
    .expect("valid plugin.json");
    assert_eq!(plugin_json["name"], "forge-scan");
    assert!(plugin_json.get("mcpServers").is_none());

    let hooks_json: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(plugins.join("claude-code/hooks/hooks.json"))
            .expect("read hooks.json"),
    )
    .expect("valid hooks.json");
    let cmd = hooks_json["hooks"]["PostToolUse"][0]["hooks"][0]["command"]
        .as_str()
        .expect("PostToolUse command");
    assert!(cmd.contains("forge-scan scan") && cmd.contains("--diff"));

    assert!(plugins.join("claude-code/skills/forge-scan/SKILL.md").is_file());
    assert!(plugins.join("cursor/.cursor/rules/forge.mdc").is_file());
    assert!(plugins.join("codex/AGENTS.md").is_file());
    assert!(plugins.join("codex/SKILL.md").is_file());
    assert!(plugins.join("hooks/pre-commit").is_file());
    assert!(!plugins.join("cursor/.cursor/mcp.json").exists());
    assert!(!plugins.join("codex/mcp_config.toml").exists());
    assert!(!plugins.join("generic_mcp.json").exists());
}
