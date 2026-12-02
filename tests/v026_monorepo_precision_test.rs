use forge_scan::blueprint::check_forge_yaml_str;
use forge_scan::init_spec::init_forge_spec;
use forge_scan::scanner::{scan_repo, ScanOptions};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn make_temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("forge_scan_v026_{tag}_{nanos}"));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn supabase_rls_is_gated_on_supabase_context_and_respects_revoke_public_and_migrations() {
    // 1. AWS/Aurora Postgres repo (uses Postgres RLS on one table + REVOKE ALL FROM public, NO Supabase)
    let aurora = make_temp_dir("aurora");
    fs::create_dir_all(aurora.join("db/migrations")).unwrap();
    fs::create_dir_all(aurora.join("ops")).unwrap();
    fs::write(
        aurora.join("package.json"),
        r#"{"name": "aurora-app", "dependencies": {"pg": "^8.12.0"}}"#,
    )
    .unwrap();
    fs::write(
        aurora.join("db/migrations/001_schema.sql"),
        r#"
CREATE TABLE public.webhook_configs (id uuid primary key, url text not null);
REVOKE ALL ON TABLE public.webhook_configs FROM public, app_user;
CREATE TABLE public.tenant_rows (id uuid primary key, tenant_id uuid not null);
ALTER TABLE public.tenant_rows ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON public.tenant_rows USING (true);
CREATE TABLE public.internal_ledger (id uuid primary key, amount bigint not null);
"#,
    )
    .unwrap();
    fs::write(
        aurora.join("db/migrations/002_backfill.sql"),
        r#"
ALTER TABLE public.internal_ledger ADD COLUMN status text;
UPDATE public.internal_ledger SET status = 'settled';
CREATE FUNCTION public.fn_example() RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  UPDATE public.internal_ledger SET status = 'done' WHERE id IS NOT NULL;
END;
$$;
"#,
    )
    .unwrap();
    // Non-migration SQL script with unfiltered DELETE MUST still be flagged!
    fs::write(
        aurora.join("ops/wipe.sql"),
        "DELETE FROM public.internal_ledger;\n",
    )
    .unwrap();

    let aurora_report = scan_repo(&ScanOptions::new(aurora.clone())).expect("aurora scan");
    let aurora_rls: Vec<_> = aurora_report
        .findings
        .iter()
        .filter(|f| f.rule_id == "SUPABASE_MISSING_RLS")
        .collect();
    assert!(
        aurora_rls.is_empty(),
        "non-Supabase Aurora Postgres repo must NOT fire SUPABASE_MISSING_RLS, got: {aurora_rls:?}"
    );
    let unbounded: Vec<_> = aurora_report
        .findings
        .iter()
        .filter(|f| f.rule_id == "SQL_UNBOUNDED_MUTATION")
        .collect();
    assert_eq!(
        unbounded.len(),
        1,
        "only non-migration ops/wipe.sql must fire SQL_UNBOUNDED_MUTATION (migrations exempt), got: {unbounded:?}"
    );
    assert_eq!(unbounded[0].file, "ops/wipe.sql");

    // 2. Actual Supabase repo: REVOKE ALL FROM public exempts a table, unrevoked/no-RLS table STILL fires!
    let supa = make_temp_dir("supabase");
    fs::create_dir_all(supa.join("supabase/migrations")).unwrap();
    fs::write(
        supa.join("package.json"),
        r#"{"dependencies": {"@supabase/supabase-js": "^2.40.0"}}"#,
    )
    .unwrap();
    fs::write(
        supa.join("supabase/migrations/001_init.sql"),
        r#"
CREATE TABLE public.rls_ok (id uuid primary key);
ALTER TABLE public.rls_ok ENABLE ROW LEVEL SECURITY;

CREATE TABLE public.revoked_ok (id uuid primary key);
REVOKE ALL ON TABLE public.revoked_ok FROM PUBLIC, anon;

CREATE TABLE public.exposed_invoices (id uuid primary key, amount bigint);
"#,
    )
    .unwrap();

    let supa_report = scan_repo(&ScanOptions::new(supa.clone())).expect("supabase scan");
    let supa_rls: Vec<_> = supa_report
        .findings
        .iter()
        .filter(|f| f.rule_id == "SUPABASE_MISSING_RLS")
        .collect();
    assert_eq!(
        supa_rls.len(),
        1,
        "expected exactly 1 SUPABASE_MISSING_RLS on public.exposed_invoices, got: {supa_rls:?}"
    );
    assert!(supa_rls[0].title.contains("exposed_invoices"));

    let _ = fs::remove_dir_all(&aurora);
    let _ = fs::remove_dir_all(&supa);
}

#[test]
fn test_fixture_profiling_and_tools_scripts_excluded_by_default_and_included_with_flag() {
    let dir = make_temp_dir("exclusions");
    fs::create_dir_all(dir.join("packages/test-utils/src")).unwrap();
    fs::create_dir_all(dir.join("packages/database/src/testing")).unwrap();
    fs::create_dir_all(dir.join("apps/api/src/domains/auth/integration")).unwrap();
    fs::create_dir_all(dir.join("apps/api/src/profiling/fleet")).unwrap();
    fs::create_dir_all(dir.join("tools/scripts/video")).unwrap();
    fs::create_dir_all(dir.join("apps/api/src")).unwrap();

    let untimed_fetch = r#"export async function call(url: string) {
  return fetch("https://example.com/api", { method: "POST" });
}
"#;
    fs::write(dir.join("packages/test-utils/src/fetch.ts"), untimed_fetch).unwrap();
    fs::write(dir.join("packages/database/src/testing/seed.ts"), untimed_fetch).unwrap();
    fs::write(
        dir.join("apps/api/src/domains/auth/integration/invitation-http-fixture.ts"),
        untimed_fetch,
    )
    .unwrap();
    fs::write(dir.join("apps/api/src/profiling/fleet/run.ts"), untimed_fetch).unwrap();
    fs::write(dir.join("tools/scripts/video/profile.mjs"), untimed_fetch).unwrap();
    fs::write(dir.join("apps/api/src/prod-client.ts"), untimed_fetch).unwrap();

    let default_report = scan_repo(&ScanOptions::new(dir.clone())).expect("default scan");
    let default_files: Vec<&str> = default_report
        .findings
        .iter()
        .filter(|f| f.rule_id == "MISSING_HTTP_TIMEOUT")
        .map(|f| f.file.as_str())
        .collect();
    assert_eq!(
        default_files,
        vec!["apps/api/src/prod-client.ts"],
        "test-utils/testing/fixture/profiling/tools-scripts must be excluded by default"
    );

    let mut inc_opts = ScanOptions::new(dir.clone());
    inc_opts.include_tests = true;
    let inc_report = scan_repo(&inc_opts).expect("include_tests scan");
    let inc_count = inc_report
        .findings
        .iter()
        .filter(|f| f.rule_id == "MISSING_HTTP_TIMEOUT")
        .count();
    assert_eq!(
        inc_count, 6,
        "--include-tests must scan all 6 files including fixtures/profiling/scripts"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rollback_cleanup_catch_is_exempt_while_real_sink_swallowing_still_fires() {
    let dir = make_temp_dir("rollback_catch");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(
        dir.join("package.json"),
        r#"{"dependencies": {"pg": "^8.12.0", "stripe": "^14.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        dir.join("src/tx.ts"),
        r#"import pg from 'pg';
import Stripe from 'stripe';

const rollbackTransactionSql = 'ROLLBACK';

export async function safeRollback(client: pg.PoolClient, work: () => Promise<void>) {
  try {
    await work();
  } catch (err) {
    try {
      await client.query(rollbackTransactionSql);
    } catch {
      // Do not mask primary failure
    }
    await client.query('ROLLBACK TO SAVEPOINT work').catch(() => {});
    throw err;
  }
}

export async function badSwallowedWrite(client: pg.PoolClient, stripe: Stripe, id: string, amount: number) {
  try {
    await client.query('UPDATE accounts SET balance = 0 WHERE id = $1', [id]);
  } catch {}

  try {
    await stripe.charges.create({ amount, currency: 'usd' });
  } catch {
  }
}
"#,
    )
    .unwrap();

    let report = scan_repo(&ScanOptions::new(dir.clone())).expect("scan");
    let swallows: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "SILENT_ERROR_SWALLOW")
        .collect();
    assert_eq!(
        swallows.len(),
        2,
        "expected exactly 2 SILENT_ERROR_SWALLOW (UPDATE + stripe.charges.create) and 0 on ROLLBACK cleanup, got: {swallows:?}"
    );
    assert!(swallows.iter().all(|f| f.line >= 20));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn constant_sql_interpolation_and_js_exec_are_exempt_while_real_sqli_and_py_exec_fire() {
    let dir = make_temp_dir("const_sql");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(
        dir.join("package.json"),
        r#"{"dependencies": {"pg": "^8.12.0"}}"#,
    )
    .unwrap();
    fs::write(
        dir.join("src/repo.ts"),
        r#"import pg from 'pg';

const counters = ['plans', 'calls', 'rows'] as const;
const STATEMENT_COUNTERS = ['calls', 'total_exec_time'] as const;

export async function safeConstArrayQueries(admin: pg.PoolClient) {
  await admin.query(`select queryid, ${counters.join(',')} from pg_stat_statements`);
  await admin.query(`select ${STATEMENT_COUNTERS.map((n) => `s.${n}`).join(', ')} from pg_stat_statements s`);
}

export function createSafeRepo(executor: pg.PoolClient) {
  async function call(name: string, args: unknown[]) {
    return executor.query(
      `select ${name}(${args.map((_, i) => `$${i + 1}`).join(',')}) as value`,
      args,
    );
  }
  return {
    admit: (id: string) => call('session_transcript_release_admit', [id]),
    reconcile: () => call('session_transcript_release_reconcile', [100]),
  };
}

export function createUnsafeRepo(executor: pg.PoolClient) {
  async function unsafeCall(name: string, args: unknown[]) {
    return executor.query(
      `select ${name}(${args.map((_, i) => `$${i + 1}`).join(',')}) as value`,
      args,
    );
  }
  return {
    admit: (id: string) => unsafeCall('safe_rpc', [id]),
    dynamicRpc: (rpcName: string, id: string) => unsafeCall(rpcName, [id]),
  };
}

export async function realSqlInjections(db: pg.PoolClient, userId: string, tags: string[]) {
  await db.query(`SELECT * FROM users WHERE id = '${userId}'`);
  await db.query(`SELECT * FROM items WHERE tag IN (${tags.map((v) => `'${v}'`).join(',')})`);
}

export async function jsExecHelper(command: string, args: string[]) {
  const exec = async (_c: string, _a: string[]) => ({ code: 0 });
  return exec(command, args);
}
"#,
    )
    .unwrap();
    fs::write(
        dir.join("src/eval_py.py"),
        "def run_user(code: str):\n    exec(code)\n",
    )
    .unwrap();

    let report = scan_repo(&ScanOptions::new(dir.clone())).expect("scan");
    let sqli: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "RAW_SQL_INTERPOLATION")
        .collect();
    assert_eq!(
        sqli.len(),
        3,
        "expected exactly 3 RAW_SQL_INTERPOLATION (unsafeCall + userId + tags.map(v)), got: {sqli:?}"
    );
    assert!(
        sqli.iter().all(|f| f.line >= 25),
        "safe const arrays and all-literal private helper (lines 1-22) must NOT fire: {sqli:?}"
    );

    let dyn_exec: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "DYNAMIC_CODE_EXEC")
        .collect();
    assert_eq!(
        dyn_exec.len(),
        1,
        "only Python exec(code) must fire DYNAMIC_CODE_EXEC (not JS helper exec()), got: {dyn_exec:?}"
    );
    assert_eq!(dyn_exec[0].file, "src/eval_py.py");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn workspace_package_imports_and_express_routes_trace_across_monorepo_for_scan_and_init() {
    let dir = make_temp_dir("workspace_monorepo");
    fs::create_dir_all(dir.join("packages/database/src")).unwrap();
    fs::create_dir_all(dir.join("packages/test-utils/src")).unwrap();
    fs::create_dir_all(dir.join("apps/api/src/domains/roles")).unwrap();
    fs::create_dir_all(dir.join("apps/api/src/domains/public")).unwrap();

    fs::write(
        dir.join("package.json"),
        r#"{"name": "acme-monorepo", "private": true, "workspaces": ["apps/*", "packages/*"]}"#,
    )
    .unwrap();
    fs::write(
        dir.join("packages/database/package.json"),
        r#"{
  "name": "@acme/database",
  "type": "module",
  "exports": {
    ".": "./src/index.ts"
  },
  "dependencies": { "pg": "^8.12.0" }
}"#,
    )
    .unwrap();
    fs::write(
        dir.join("packages/database/src/writer.ts"),
        r#"import pg from 'pg';
export async function saveRoleRecord(client: pg.PoolClient, roleName: string) {
  return client.query('INSERT INTO roles (name) VALUES ($1)', [roleName]);
}
"#,
    )
    .unwrap();
    // NodeNext `.js` specifier re-exporting `.ts` file through barrel index.ts!
    fs::write(
        dir.join("packages/database/src/index.ts"),
        "export { saveRoleRecord } from './writer.js';\n",
    )
    .unwrap();

    // Test harness sink that MUST be ignored by default scan and init!
    fs::write(
        dir.join("packages/test-utils/src/harness.ts"),
        r#"import pg from 'pg';
export async function resetHarnessDb(client: pg.PoolClient) {
  return client.query('DELETE FROM roles WHERE id = $1', ['test']);
}
"#,
    )
    .unwrap();

    fs::write(
        dir.join("apps/api/package.json"),
        r#"{"name": "@acme/api", "dependencies": {"express": "^4.22.0", "@acme/database": "workspace:*"}}"#,
    )
    .unwrap();
    fs::write(
        dir.join("apps/api/src/domains/roles/routes.ts"),
        r#"import { Router } from 'express';
import { saveRoleRecord } from '@acme/database';

export const rolesRoutes = Router();

rolesRoutes.post(
  '/create',
  requirePermission('roles.mutate'),
  asyncRoute(async (req, res) => {
    await saveRoleRecord(req.db, req.body.name);
    res.json({ ok: true });
  }),
);
"#,
    )
    .unwrap();
    fs::write(
        dir.join("apps/api/src/domains/public/routes.ts"),
        r#"import { Router } from 'express';
import { saveRoleRecord } from '@acme/database';

export const publicRoutes = Router();

publicRoutes.post(
  '/public-create',
  asyncRoute(async (req, res) => {
    await saveRoleRecord(req.db, req.body.name);
    res.json({ ok: true });
  }),
);
"#,
    )
    .unwrap();
    // Also add a db-task file with camelCase function name containing "Url" to verify secret extraction!
    fs::write(
        dir.join("apps/api/src/db-task.ts"),
        r#"export function remapDatabaseUrlToMigrator() {
  const url = process.env.DATABASE_URL;
  return url;
}
"#,
    )
    .unwrap();

    let report = scan_repo(&ScanOptions::new(dir.clone())).expect("monorepo scan");
    assert!(
        report.coverage.sinks_reachable_from_entrypoints >= 1,
        "workspace import @acme/database -> writer.ts must be reachable from Express routes: {:?}",
        report.sinks
    );
    let writer_sink = report
        .sinks
        .iter()
        .find(|s| s.file == "packages/database/src/writer.ts")
        .expect("writer.ts sink discovered");
    assert!(
        writer_sink
            .reachable_entrypoints
            .iter()
            .any(|ep| ep.contains("rolesRoutes.post /create")),
        "authenticated Express route must trace across @acme/database barrel to writer.ts: {:?}",
        writer_sink.reachable_entrypoints
    );
    assert!(
        writer_sink
            .reachable_entrypoints
            .iter()
            .any(|ep| ep.contains("publicRoutes.post /public-create")),
        "unauthenticated Express route must trace across @acme/database barrel to writer.ts: {:?}",
        writer_sink.reachable_entrypoints
    );

    // AUTH_IDOR_WAYPOINT must fire ONLY on unauthenticated publicRoutes (NOT on requirePermission rolesRoutes!)
    let auth_findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "AUTH_IDOR_WAYPOINT")
        .collect();
    assert_eq!(
        auth_findings.len(),
        1,
        "expected exactly 1 AUTH_IDOR_WAYPOINT (publicRoutes only), got: {auth_findings:?}"
    );
    assert!(auth_findings[0].title.contains("publicRoutes.post"));

    // init must synthesize writer.ts reachable from Express routes, skip test-utils, and omit camelCase function names from secrets!
    let init = init_forge_spec(&dir, &dir.join("forge.yaml"), true, false).expect("init");
    assert!(
        init.yaml_content.contains("packages/database/src/writer.ts"),
        "init must synthesize production workspace sink:\n{}",
        init.yaml_content
    );
    assert!(
        !init.yaml_content.contains("test-utils"),
        "init must NOT recommend test harnesses:\n{}",
        init.yaml_content
    );
    assert!(
        !init.yaml_content.contains("REMAPDATABASEURLTOMIGRATOR"),
        "init isolated_secrets must NOT include camelCase function names:\n{}",
        init.yaml_content
    );
    let chk = check_forge_yaml_str(&init.yaml_content).expect("parse generated yaml");
    assert!(
        !chk.passed && init.yaml_content.contains("# DETECTED MISSING IN CODE"),
        "unguarded monorepo yaml must honestly fail check until guards are added: {chk:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}
