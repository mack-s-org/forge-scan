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
    let dir = std::env::temp_dir().join(format!("forge_scan_v027_{tag}_{nanos}"));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn sql_sink_classifier_excludes_read_only_selects_and_keeps_mutating_rpcs_and_for_update() {
    let dir = make_temp_dir("sql_rw");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(
        dir.join("package.json"),
        r#"{"name": "rw-test", "dependencies": {"pg": "^8.12.0"}}"#,
    )
    .unwrap();

    fs::write(
        dir.join("src/assert-role.ts"),
        r#"import type pg from 'pg';

const roleProbeSql = `
  select
    session_user::text as session_user,
    current_user::text as current_user
`;

export async function readRoles(client: pg.PoolClient) {
  try {
    await client.query('select pg_advisory_unlock($1)', [42]);
  } catch {}
  return client.query(roleProbeSql);
}
"#,
    )
    .unwrap();

    fs::write(
        dir.join("src/login-memberships.ts"),
        r#"import type pg from 'pg';
import { loginMembershipLoginFactsSql } from './queries';

export async function loadMembershipLoginFacts(db: pg.PoolClient, membershipId: string) {
  return db.query(loginMembershipLoginFactsSql, [membershipId]);
}
"#,
    )
    .unwrap();

    fs::write(
        dir.join("src/binding-repo.ts"),
        r#"import type pg from 'pg';
import { findOrgUnitForUpdateSql } from './queries';

const RESOLVE_BINDING_SQL =
  'select * from internal.resolve_webhook_binding($1::uuid)';
const RECORD_CALLBACK_SQL =
  'select * from internal.record_webhook_callback($1::uuid)';

export async function resolveBinding(client: pg.PoolClient, id: string) {
  return client.query(RESOLVE_BINDING_SQL, [id]);
}

export async function recordAuthenticatedCallback(client: pg.PoolClient, id: string) {
  return client.query(RECORD_CALLBACK_SQL, [id]);
}

export async function findUnitForUpdate(client: pg.PoolClient, id: string) {
  return client.query(findOrgUnitForUpdateSql, [id]);
}
"#,
    )
    .unwrap();

    let report = scan_repo(&ScanOptions::new(dir.clone())).expect("scan");
    let sink_fns: Vec<(&str, &str)> = report
        .sinks
        .iter()
        .map(|s| (s.file.as_str(), s.function_name.as_str()))
        .collect();

    assert!(
        !sink_fns.iter().any(|(f, _)| *f == "src/assert-role.ts"),
        "read-only roleProbeSql & pg_advisory_unlock must NOT be classified as DB mutation: {sink_fns:?}"
    );
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.rule_id == "SILENT_ERROR_SWALLOW" && f.file == "src/assert-role.ts"),
        "pg_advisory_unlock cleanup catch must NOT fire SILENT_ERROR_SWALLOW"
    );
    assert!(
        !sink_fns.iter().any(|(f, _)| *f == "src/login-memberships.ts"),
        "read-only loadMembershipLoginFacts must NOT be classified as DB mutation: {sink_fns:?}"
    );
    assert!(
        !sink_fns.iter().any(|(_, fn_n)| *fn_n == "resolveBinding"),
        "read-only resolve_webhook_binding SELECT must NOT be classified as DB mutation: {sink_fns:?}"
    );
    assert!(
        sink_fns.iter().any(|(_, fn_n)| *fn_n == "recordAuthenticatedCallback"),
        "mutating RPC record_webhook_callback MUST stay classified as DB mutation: {sink_fns:?}"
    );
    assert!(
        sink_fns.iter().any(|(_, fn_n)| *fn_n == "findUnitForUpdate"),
        "FOR UPDATE locking query MUST stay classified as DB mutation: {sink_fns:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn init_prioritizes_webhook_and_runtime_sinks_over_cli_migrators_and_never_clips_flow_names() {
    let dir = make_temp_dir("init_polish");
    fs::create_dir_all(dir.join("apps/api/src/domains/auth")).unwrap();
    fs::create_dir_all(dir.join("apps/session-ingest/src")).unwrap();
    fs::create_dir_all(dir.join("apps/video-worker/src/handlers")).unwrap();
    fs::create_dir_all(dir.join("packages/database/src")).unwrap();

    fs::write(
        dir.join("package.json"),
        r#"{"name": "acme-app", "dependencies": {"express": "^4.22.0", "pg": "^8.12.0"}}"#,
    )
    .unwrap();

    // Reachable long-named auth store write (tests clean snake_case + deduped naming)
    fs::write(
        dir.join("apps/api/src/domains/auth/login-transaction-store.ts"),
        r#"import type pg from 'pg';
export async function createLoginTransaction(db: pg.PoolClient, userId: string) {
  return db.query('INSERT INTO auth_login_transactions (user_id) VALUES ($1)', [userId]);
}
"#,
    )
    .unwrap();
    fs::write(
        dir.join("apps/api/src/domains/auth/routes.ts"),
        r#"import { Router } from 'express';
import { createLoginTransaction } from './login-transaction-store.js';

export const authRoutes = Router();
authRoutes.post('/callback', requireAuth, asyncRoute(async (req, res) => {
  await createLoginTransaction(req.db, req.body.userId);
  res.json({ ok: true });
}));
"#,
    )
    .unwrap();

    // Reachable webhook handler with active WEBHOOK_MISSING_IDEMPOTENCY finding!
    fs::write(
        dir.join("apps/session-ingest/src/scheduling-binding-repository.ts"),
        r#"import type pg from 'pg';
const RECORD_CALLBACK_SQL = 'select * from internal.record_scheduling_webhook_callback($1::uuid)';
export async function recordAuthenticatedCallback(client: pg.PoolClient, bindingId: string) {
  return client.query(RECORD_CALLBACK_SQL, [bindingId]);
}
"#,
    )
    .unwrap();
    fs::write(
        dir.join("apps/session-ingest/src/handler.ts"),
        r#"import { recordAuthenticatedCallback } from './scheduling-binding-repository.js';
export async function handleAcuityWebhook(req: any, client: any) {
  await recordAuthenticatedCallback(client, req.body.bindingId);
  return { statusCode: 202 };
}
"#,
    )
    .unwrap();

    // Unreachable S3 storage worker (distinct STORAGE_OBJECTS subsystem)
    fs::write(
        dir.join("apps/video-worker/src/handlers/transcript-candidate-retention.ts"),
        r#"import { DeleteObjectCommand } from '@aws-sdk/client-s3';
export async function purgeExpiredCandidate(s3: any, key: string) {
  return s3.send(new DeleteObjectCommand({ Bucket: 'b', Key: key }));
}
"#,
    )
    .unwrap();

    // Unreachable CLI migrator with many writes — MUST rank below runtime services/webhooks!
    fs::write(
        dir.join("packages/database/src/migrate.ts"),
        r#"import type pg from 'pg';
export async function runMigrations(client: pg.PoolClient) {
  await client.query('CREATE TABLE t1 (id int)');
  await client.query('CREATE TABLE t2 (id int)');
  await client.query('CREATE TABLE t3 (id int)');
  await client.query('CREATE TABLE t4 (id int)');
  await client.query('CREATE TABLE t5 (id int)');
}
"#,
    )
    .unwrap();

    let init = init_forge_spec(&dir, &dir.join("forge.yaml"), true, false).expect("init");
    let yaml = &init.yaml_content;

    assert!(
        yaml.contains("handleAcuityWebhook"),
        "reachable webhook handler MUST be synthesized in forge.yaml:\n{yaml}"
    );
    assert!(
        yaml.contains("# DETECTED MISSING IN CODE: idempotent_tx_id"),
        "webhook flow MUST flag missing idempotent_tx_id from WEBHOOK_MISSING_IDEMPOTENCY:\n{yaml}"
    );
    assert!(
        yaml.contains("name: create_login_transaction_db_write"),
        "long camelCase function/file pair must produce clean non-clipped name:\n{yaml}"
    );
    assert!(
        yaml.contains("name: transcript_candidate_retention_object_store"),
        "distinct STORAGE_OBJECTS worker must keep its intact _object_store suffix:\n{yaml}"
    );

    // Every generated flow name must be <= 48 chars and end in an intact semantic suffix
    for line in yaml.lines() {
        if let Some(name) = line.trim().strip_prefix("- name: ") {
            assert!(name.len() <= 48, "flow name `{name}` exceeds 48 chars");
            assert!(
                name.ends_with("_db_write")
                    || name.ends_with("_object_store")
                    || name.ends_with("_payment")
                    || name.ends_with("_outbound"),
                "flow name `{name}` was clipped mid-suffix!"
            );
        }
    }

    // Webhook flow must appear BEFORE CLI migrate.ts
    let webhook_pos = yaml.find("handleAcuityWebhook").expect("webhook present");
    if let Some(migrate_pos) = yaml.find("packages/database/src/migrate.ts") {
        assert!(
            webhook_pos < migrate_pos,
            "webhook flow must rank ahead of CLI migrator:\n{yaml}"
        );
    }

    let chk = check_forge_yaml_str(yaml).expect("parse yaml");
    assert!(
        !chk.passed && yaml.contains("# DETECTED MISSING IN CODE"),
        "unguarded synthesized yaml must honestly fail forge-scan check: {chk:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}
