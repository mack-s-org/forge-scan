use forge_scan::blueprint::check_forge_yaml_str;
use forge_scan::init_spec::init_forge_spec;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("forge_scan_v028_{label}_{nanos}"));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn init_honestly_fails_check_when_route_lacks_auth_idempotency_and_rollback() {
    let dir = temp_dir("unguarded");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(
        dir.join("package.json"),
        r#"{"name": "spm", "dependencies": {"express": "^4.22.0", "pg": "^8.12.0"}}"#,
    )
    .unwrap();
    fs::write(
        dir.join("src/payout.ts"),
        r#"import { Router } from 'express';
export const router = Router();
router.post('/api/payout', async (req, res) => {
  await db.query('INSERT INTO payouts (amount) VALUES ($1)', [req.body.amount]);
  res.json({ ok: true });
});
"#,
    )
    .unwrap();

    let init = init_forge_spec(&dir, &dir.join("forge.yaml"), true, false).expect("init");
    let yaml = &init.yaml_content;

    assert!(
        yaml.contains("rollback_enabled: false  # DETECTED MISSING IN CODE:"),
        "missing rollback must emit rollback_enabled: false with comment:\n{yaml}"
    );
    assert!(
        yaml.contains("finality: unchecked  # DETECTED MISSING IN CODE:"),
        "missing idempotency must emit finality: unchecked with comment:\n{yaml}"
    );
    assert!(
        yaml.contains("      - parameterized_sql_only\n"),
        "parameterized $1 query must be recognized as parameterized_sql_only:\n{yaml}"
    );
    assert!(
        !yaml.contains("# DETECTED MISSING IN CODE: parameterized_sql_only"),
        "parameterized $1 query must NOT emit false-missing parameterized_sql_only:\n{yaml}"
    );
    assert!(
        yaml.contains("# DETECTED MISSING IN CODE: authenticated_user"),
        "missing authenticated_user must be commented out:\n{yaml}"
    );

    let chk = check_forge_yaml_str(yaml).expect("parse yaml");
    assert!(!chk.passed, "unguarded repo must FAIL forge-scan check");
    let codes: Vec<&str> = chk.violations.iter().map(|v| v.code.as_str()).collect();
    assert!(codes.contains(&"ORPHAN_HOLD"), "expected ORPHAN_HOLD: {codes:?}");
    assert!(
        codes.contains(&"REPLAY_VULNERABILITY"),
        "expected REPLAY_VULNERABILITY: {codes:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn init_reflects_partial_auth_guard_while_failing_missing_rollback_and_finality() {
    let dir = temp_dir("partial_auth");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(
        dir.join("package.json"),
        r#"{"name": "partial-app", "dependencies": {"express": "^4.22.0", "pg": "^8.12.0"}}"#,
    )
    .unwrap();
    fs::write(
        dir.join("src/orders.ts"),
        r#"import { Router } from 'express';
export const router = Router();
router.post('/api/orders', requireAuth, async (req, res) => {
  await db.query('INSERT INTO orders (total) VALUES ($1)', [req.body.total]);
  res.json({ ok: true });
});
"#,
    )
    .unwrap();

    let init = init_forge_spec(&dir, &dir.join("forge.yaml"), true, false).expect("init");
    let yaml = &init.yaml_content;

    assert!(
        yaml.contains("      - authenticated_user\n"),
        "observed requireAuth must populate authenticated_user:\n{yaml}"
    );
    assert!(
        yaml.contains("rollback_enabled: false  # DETECTED MISSING IN CODE:"),
        "missing rollback must remain false:\n{yaml}"
    );
    assert!(
        yaml.contains("finality: unchecked  # DETECTED MISSING IN CODE:"),
        "missing idempotency must remain unchecked:\n{yaml}"
    );

    let chk = check_forge_yaml_str(yaml).expect("parse yaml");
    assert!(!chk.passed, "partial guard repo must still fail check");
    let codes: Vec<&str> = chk.violations.iter().map(|v| v.code.as_str()).collect();
    assert!(codes.contains(&"ORPHAN_HOLD"), "expected ORPHAN_HOLD: {codes:?}");
    assert!(
        codes.contains(&"REPLAY_VULNERABILITY"),
        "expected REPLAY_VULNERABILITY: {codes:?}"
    );
    assert!(
        !codes.contains(&"MISSING_POLICY_GUARD"),
        "authenticated_user was observed, so MISSING_POLICY_GUARD must NOT fire: {codes:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn init_passes_check_when_code_implements_guards_or_locks_with_forge_sdk() {
    // 1. Code that explicitly implements auth + idempotency + transactional rollback
    let guarded_dir = temp_dir("fully_guarded");
    fs::create_dir_all(guarded_dir.join("src")).unwrap();
    fs::write(
        guarded_dir.join("package.json"),
        r#"{"name": "guarded-app", "dependencies": {"express": "^4.22.0", "pg": "^8.12.0"}}"#,
    )
    .unwrap();
    fs::write(
        guarded_dir.join("src/orders.ts"),
        r#"import { Router } from 'express';
export const router = Router();
router.post('/api/orders', requireAuth, async (req, res) => {
  const idempotencyKey = req.headers['idempotency-key'];
  await db.transaction(async (tx) => {
    try {
      await tx.query(
        'INSERT INTO orders (id, total) VALUES ($1, $2) ON CONFLICT (id) DO NOTHING',
        [idempotencyKey, req.body.total],
      );
    } catch (err) {
      await tx.rollback();
      throw err;
    }
  });
  res.json({ ok: true });
});
"#,
    )
    .unwrap();

    let guarded_init = init_forge_spec(&guarded_dir, &guarded_dir.join("forge.yaml"), true, false)
        .expect("init guarded");
    let g_yaml = &guarded_init.yaml_content;
    assert!(g_yaml.contains("rollback_enabled: true\n"), "{g_yaml}");
    assert!(g_yaml.contains("finality: checked\n"), "{g_yaml}");
    assert!(g_yaml.contains("      - authenticated_user\n"), "{g_yaml}");
    assert!(g_yaml.contains("      - idempotent_tx_id\n"), "{g_yaml}");
    assert!(g_yaml.contains("      - atomic_hold_commit\n"), "{g_yaml}");
    let g_chk = check_forge_yaml_str(g_yaml).expect("check guarded");
    assert!(
        g_chk.passed,
        "fully guarded code MUST pass forge-scan check: {g_chk:?}\n{g_yaml}"
    );

    // 2. Code locked with forge_sdk
    let sdk_dir = temp_dir("forge_sdk_locked");
    fs::create_dir_all(sdk_dir.join("src")).unwrap();
    fs::write(
        sdk_dir.join("src/payout.py"),
        r#"from fastapi import FastAPI
from forge_sdk import forge_hold, forge_relay

app = FastAPI()

@app.post("/api/payout")
def payout(amount: int, tx_id: str):
    permit = forge_hold(tx_id=tx_id, amount=amount)
    return forge_relay(permit, "stripe.transfers.create", amount=amount)
"#,
    )
    .unwrap();

    let sdk_init =
        init_forge_spec(&sdk_dir, &sdk_dir.join("forge.yaml"), true, false).expect("init sdk");
    let s_yaml = &sdk_init.yaml_content;
    assert!(s_yaml.contains("rollback_enabled: true\n"), "{s_yaml}");
    assert!(s_yaml.contains("finality: checked\n"), "{s_yaml}");
    assert!(
        !s_yaml.contains("# DETECTED MISSING IN CODE"),
        "forge_sdk-locked code must have zero missing guards:\n{s_yaml}"
    );
    let s_chk = check_forge_yaml_str(s_yaml).expect("check sdk");
    assert!(
        s_chk.passed,
        "forge_sdk-locked code MUST pass forge-scan check: {s_chk:?}\n{s_yaml}"
    );

    let _ = fs::remove_dir_all(&guarded_dir);
    let _ = fs::remove_dir_all(&sdk_dir);
}

#[test]
fn init_does_not_claim_auth_when_one_of_two_routes_to_same_sink_is_unguarded() {
    let dir = temp_dir("mixed_routes");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(
        dir.join("package.json"),
        r#"{"name": "mixed-app", "dependencies": {"express": "^4.22.0", "pg": "^8.12.0"}}"#,
    )
    .unwrap();
    fs::write(
        dir.join("src/store.ts"),
        r#"export async function writeLedger(db: any, amount: number) {
  return db.query('INSERT INTO ledger (amount) VALUES ($1)', [amount]);
}
"#,
    )
    .unwrap();
    fs::write(
        dir.join("src/routes.ts"),
        r#"import { Router } from 'express';
import { writeLedger } from './store.js';

export const authedRoutes = Router();
authedRoutes.post('/api/admin/ledger', requireAuth, async (req, res) => {
  await writeLedger(req.db, req.body.amount);
  res.json({ ok: true });
});

export const publicRoutes = Router();
publicRoutes.post('/api/public/ledger', async (req, res) => {
  await writeLedger(req.db, req.body.amount);
  res.json({ ok: true });
});
"#,
    )
    .unwrap();

    let init = init_forge_spec(&dir, &dir.join("forge.yaml"), true, false).expect("init");
    let yaml = &init.yaml_content;
    assert!(
        !yaml.contains("      - authenticated_user\n"),
        "sink reachable from an unguarded public route must NOT claim authenticated_user:\n{yaml}"
    );
    assert!(
        yaml.contains("# DETECTED MISSING IN CODE: authenticated_user"),
        "sink reachable from an unguarded public route must mark authenticated_user missing:\n{yaml}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn init_detects_parameterized_sql_tenant_scope_and_rollback_wrapper_while_flagging_raw_sqli() {
    let dir = temp_dir("param_tenant_rollback");
    fs::create_dir_all(dir.join("packages/database/src")).unwrap();
    fs::create_dir_all(dir.join("apps/api/src")).unwrap();
    fs::write(
        dir.join("package.json"),
        r#"{"name": "spm-test", "dependencies": {"express": "^4.22.0", "pg": "^8.12.0"}}"#,
    )
    .unwrap();

    // 1. Transaction/rollback engine module (`rollbackTransactionSql` constant in enclosing file)
    fs::write(
        dir.join("packages/database/src/index.ts"),
        r#"import type pg from 'pg';
const rollbackTransactionSql = 'ROLLBACK';
export async function runOrdered(client: pg.PoolClient, householdId: string, body: string) {
  await establishTenantContext(client, householdId);
  return client.query(
    'UPDATE households SET note = $2 WHERE household_id = $1::uuid',
    [householdId, body],
  );
}
export function getRollbackSql() {
  return rollbackTransactionSql;
}
"#,
    )
    .unwrap();

    // 2. Raw string-interpolated SQL — MUST still mark `parameterized_sql_only` as missing!
    fs::write(
        dir.join("apps/api/src/unsafe.py"),
        r#"def delete_user(cursor, uid: str):
    cursor.execute(f"DELETE FROM users WHERE id = '{uid}'")
"#,
    )
    .unwrap();

    let init = init_forge_spec(&dir, &dir.join("forge.yaml"), true, false).expect("init");
    let yaml = &init.yaml_content;

    // packages/database/src/index.ts must get rollback_enabled: true, parameterized_sql_only, and tenant_scope_guard
    let db_section = yaml
        .split("  - name: ")
        .find(|s| s.starts_with("index_db_write"))
        .unwrap_or_else(|| panic!("index_db_write flow missing from:\n{yaml}"));
    assert!(
        db_section.contains("rollback_enabled: true\n"),
        "transaction engine with rollbackTransactionSql must have rollback_enabled: true:\n{db_section}"
    );
    assert!(
        db_section.contains("      - parameterized_sql_only\n"),
        "parameterized $1::uuid query must emit parameterized_sql_only:\n{db_section}"
    );
    assert!(
        db_section.contains("      - tenant_scope_guard\n"),
        "establishTenantContext / household_id = $1 must emit tenant_scope_guard:\n{db_section}"
    );

    // apps/api/src/unsafe.py MUST still mark parameterized_sql_only as missing and fail check
    let unsafe_section = yaml
        .split("  - name: ")
        .find(|s| s.starts_with("unsafe_db_write"))
        .expect("unsafe_db_write flow present");
    assert!(
        unsafe_section.contains("# DETECTED MISSING IN CODE: parameterized_sql_only"),
        "raw SQL f-string interpolation MUST flag parameterized_sql_only as missing:\n{unsafe_section}"
    );
    assert!(
        unsafe_section.contains("policy_guards: []"),
        "raw unguarded SQL must have empty policy_guards:\n{unsafe_section}"
    );

    let chk = check_forge_yaml_str(yaml).expect("parse yaml");
    assert!(!chk.passed, "repo with raw SQLi + missing finality must still fail check");
    assert!(
        chk.violations.iter().any(|v| v.code == "MISSING_POLICY_GUARD" && v.flow == "unsafe_db_write"),
        "unsafe_db_write must trigger MISSING_POLICY_GUARD: {:?}",
        chk.violations
    );

    let _ = fs::remove_dir_all(&dir);
}
