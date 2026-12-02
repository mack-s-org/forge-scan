use forge_scan::model::Severity;
use forge_scan::scanner::{scan_repo, ScanOptions};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("forge_scan_v024_{label}_{nanos}"));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn async_check_await_write_race_and_on_conflict_blind_duplicate_with_sibling_amplifier() {
    let dir = temp_dir("async_race_conflict");

    // 1. Storage layer: blind ON CONFLICT DO NOTHING vs safe inserted-boolean helper
    fs::write(
        dir.join("log.ts"),
        r#"
export class ParentLog {
  #sql: any;
  async appendBlind(key: string, body: string) {
    const { rows } = await this.#sql.query(
      `INSERT INTO parent_log (idempotency_key, text) VALUES ($1, $2) ON CONFLICT (idempotency_key) DO NOTHING RETURNING *`,
      [key, body],
    );
    if (rows[0]) return rows[0];
    const again = await this.#sql.query(`SELECT * FROM parent_log WHERE idempotency_key = $1`, [key]);
    return again.rows[0];
  }

  async appendSafe(key: string, body: string) {
    const { rows } = await this.#sql.query(
      `INSERT INTO parent_log (idempotency_key, text) VALUES ($1, $2) ON CONFLICT (idempotency_key) DO NOTHING RETURNING *`,
      [key, body],
    );
    if (rows[0]) return { row: rows[0], inserted: true };
    const again = await this.#sql.query(`SELECT * FROM parent_log WHERE idempotency_key = $1`, [key]);
    return { row: again.rows[0], inserted: false };
  }
}
"#,
    )
    .unwrap();

    // 2. Companion class: turn() & nudge() serialize via Map lock, while day0Read() skips the lock!
    fs::write(
        dir.join("companion.ts"),
        r#"
export class Companion {
  static #turnRunning = new Map<string, Promise<any>>();
  static #nudgeRunning = new Map<string, Promise<any>>();
  #log: any;
  #llm: any;

  async turn(id: string) {
    const active = Companion.#turnRunning.get(id);
    if (active) await active;
    const p = this.#turnImpl(id);
    Companion.#turnRunning.set(id, p);
    try { return await p; } finally { Companion.#turnRunning.delete(id); }
  }

  async #turnImpl(id: string) {
    const all = await this.#log.all(id);
    const existing = all.find((x: any) => x.id === id);
    if (existing) return existing;
    const reply = await this.#llm.text("turn");
    return await this.#log.append({ id, reply });
  }

  async nudge(id: string) {
    const active = Companion.#nudgeRunning.get(id);
    if (active) await active;
    const p = this.#nudgeImpl(id);
    Companion.#nudgeRunning.set(id, p);
    try { return await p; } finally { Companion.#nudgeRunning.delete(id); }
  }

  async #nudgeImpl(id: string) {
    const all = await this.#log.all(id);
    const existing = all.find((x: any) => x.id === id);
    if (existing) return existing;
    const reply = await this.#llm.text("nudge");
    return await this.#log.append({ id, reply });
  }

  // BUG: Check -> Slow-Await -> Write WITHOUT enclosing lock while 2 siblings lock!
  async day0Read(id: string) {
    const all = await this.#log.all(id);
    const existing = all.find((x: any) => x.kind === "day0");
    if (existing) return { duplicate: true, text: existing.text };
    const text = await this.#llm.text("horoscope");
    await this.#log.append({ id, kind: "day0", text });
    return { duplicate: false, text };
  }
}
"#,
    )
    .unwrap();

    // HTTP route reaching day0Read
    fs::write(
        dir.join("routes.ts"),
        r#"
import express from "express";
import { Companion } from "./companion.ts";
const app = express();
const c = new Companion();
app.post("/v1/day0-read", async (req, res) => {
  res.json(await c.day0Read(req.body.id));
});
"#,
    )
    .unwrap();

    let report = scan_repo(&ScanOptions::new(dir.clone())).expect("scan_repo");

    // ON_CONFLICT_BLIND_DUPLICATE: fires ONLY on appendBlind (0 FP on appendSafe!)
    let conflict_findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "ON_CONFLICT_BLIND_DUPLICATE")
        .collect();
    assert_eq!(
        conflict_findings.len(),
        1,
        "expected exactly 1 ON_CONFLICT_BLIND_DUPLICATE (appendBlind only): {conflict_findings:?}"
    );
    assert!(conflict_findings[0].title.contains("appendBlind"));

    // ASYNC_CHECK_AWAIT_WRITE_RACE: fires ONLY on day0Read (0 FP on locked #turnImpl / #nudgeImpl!)
    let race_findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "ASYNC_CHECK_AWAIT_WRITE_RACE")
        .collect();
    assert_eq!(
        race_findings.len(),
        1,
        "only unlocked day0Read must fire ASYNC_CHECK_AWAIT_WRITE_RACE: {race_findings:?}"
    );
    assert!(race_findings[0].title.contains("day0Read"));
    assert_eq!(
        race_findings[0].severity,
        Severity::Critical,
        "HTTP-reachable race with >=2 locked siblings must amplify to CRITICAL: {:?}",
        race_findings[0]
    );
    assert!(
        race_findings[0].rationale.contains("turn") && race_findings[0].rationale.contains("nudge"),
        "sibling consistency note must name locked siblings: {}",
        race_findings[0].rationale
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn llm_unbounded_prompt_payload_catches_uncapped_and_clears_sliced() {
    let dir = temp_dir("unbounded_prompt");

    fs::write(
        dir.join("prompt.ts"),
        r#"
export async function uncappedDay0(llm: any, answers: Record<string, unknown>) {
  const profileText = Object.entries(answers)
    .map(([k, v]) => `${k}: ${String(v)}`)
    .join("\n");
  return await llm.text({ input: profileText });
}

export async function cappedDay0(llm: any, answers: Record<string, unknown>) {
  const profileText = Object.entries(answers)
    .map(([k, v]) => `${k}: ${String(v)}`)
    .join("\n")
    .slice(0, 4_000);
  return await llm.text({ input: profileText });
}

export async function staticRubricNoFp(llm: any) {
  const rules = { tone: "kind", brevity: "short" };
  const faultList = Object.entries(rules)
    .map(([k, v]) => `${k}: ${v}`)
    .join("\n");
  return await llm.json({ instructions: faultList });
}
"#,
    )
    .unwrap();

    let report = scan_repo(&ScanOptions::new(dir.clone())).expect("scan_repo");
    let prompt_findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "LLM_UNBOUNDED_PROMPT_PAYLOAD")
        .collect();
    assert_eq!(
        prompt_findings.len(),
        1,
        "only uncappedDay0 must fire LLM_UNBOUNDED_PROMPT_PAYLOAD: {prompt_findings:?}"
    );
    assert!(prompt_findings[0].title.contains("uncappedDay0"));
    assert!(prompt_findings[0].title.contains("profileText"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn http_server_and_db_pool_missing_timeouts_respect_loopback_and_configured_timeouts() {
    let dir = temp_dir("server_pool_timeouts");

    // UNSAFE: exposed createServer + untimed pg.Pool
    fs::write(
        dir.join("unsafe_server.ts"),
        r#"
import { createServer } from "node:http";
import pg from "pg";

const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 10 });
const server = createServer((_req, res) => res.end("ok"));
server.listen(8080, "0.0.0.0");
export { pool, server };
"#,
    )
    .unwrap();

    // SAFE 1: properly timed production server + pool
    fs::write(
        dir.join("safe_server.ts"),
        r#"
import { createServer } from "node:http";
import pg from "pg";

const pool = new pg.Pool({
  connectionString: process.env.DATABASE_URL,
  max: 5,
  connectionTimeoutMillis: 5_000,
  query_timeout: 15_000,
});
const server = createServer((_req, res) => res.end("ok"));
server.keepAliveTimeout = 65_000;
server.headersTimeout = 66_000;
server.requestTimeout = 70_000;
server.listen(8080, "0.0.0.0");
export { pool, server };
"#,
    )
    .unwrap();

    // SAFE 2: loopback-only dev server MUST NOT fire HTTP_SERVER_MISSING_TIMEOUTS
    fs::write(
        dir.join("dev_sandbox.ts"),
        r#"
import { createServer } from "node:http";
createServer((_req, res) => res.end("dev")).listen(4848, "127.0.0.1");
"#,
    )
    .unwrap();

    let report = scan_repo(&ScanOptions::new(dir.clone())).expect("scan_repo");

    let srv_findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "HTTP_SERVER_MISSING_TIMEOUTS")
        .collect();
    assert_eq!(
        srv_findings.len(),
        1,
        "only unsafe_server.ts must fire HTTP_SERVER_MISSING_TIMEOUTS: {srv_findings:?}"
    );
    assert_eq!(srv_findings[0].file, "unsafe_server.ts");

    let pool_findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "DB_POOL_MISSING_TIMEOUTS")
        .collect();
    assert_eq!(
        pool_findings.len(),
        1,
        "only unsafe_server.ts must fire DB_POOL_MISSING_TIMEOUTS: {pool_findings:?}"
    );
    assert_eq!(pool_findings[0].file, "unsafe_server.ts");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn verify_error_unmapped_500_catches_leaking_route_and_clears_mapped_route() {
    let dir = temp_dir("verify_unmapped_500");

    fs::write(
        dir.join("intake.ts"),
        r#"
export function verifyAndDecodeDiagnosticToken(token: string) {
  if (!token.startsWith("chr_diag_v1.")) {
    throw new Error("invalid_diagnostic_token: malformed token format");
  }
  return { ok: true };
}
"#,
    )
    .unwrap();

    fs::write(
        dir.join("app.ts"),
        r#"
import type { IncomingMessage, ServerResponse } from "node:http";
import { verifyAndDecodeDiagnosticToken } from "./intake.ts";

export async function handleUnmappedTurn(req: IncomingMessage, res: ServerResponse) {
  try {
    verifyAndDecodeDiagnosticToken(req.url ?? "");
    res.writeHead(200);
    res.end("ok");
  } catch (err) {
    res.writeHead(500);
    res.end(JSON.stringify({ error: "internal" }));
  }
}

export async function handleMappedTurn(req: IncomingMessage, res: ServerResponse) {
  try {
    verifyAndDecodeDiagnosticToken(req.url ?? "");
    res.writeHead(200);
    res.end("ok");
  } catch (err) {
    if (err instanceof Error && err.message.startsWith("invalid_diagnostic_token")) {
      res.writeHead(400);
      res.end(JSON.stringify({ error: "bad_request" }));
      return;
    }
    res.writeHead(500);
    res.end(JSON.stringify({ error: "internal" }));
  }
}
"#,
    )
    .unwrap();

    let report = scan_repo(&ScanOptions::new(dir.clone())).expect("scan_repo");
    let unmapped: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "VERIFY_ERROR_UNMAPPED_500")
        .collect();
    assert_eq!(
        unmapped.len(),
        1,
        "only handleUnmappedTurn must fire VERIFY_ERROR_UNMAPPED_500: {unmapped:?}"
    );
    assert!(unmapped[0].title.contains("handleUnmappedTurn"));
    assert!(unmapped[0].rationale.contains("invalid_diagnostic_token"));

    let _ = fs::remove_dir_all(&dir);
}
