use forge_scan::blueprint::check_forge_yaml_str;
use forge_scan::init_spec::init_forge_spec;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("forge_scan_v023_{label}_{nanos}"));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn init_synthesizes_real_entrypoint_to_sink_flows_without_usd_cents_stub() {
    let dir = temp_dir("real_flows");
    fs::create_dir_all(dir.join("sandbox")).unwrap();
    fs::create_dir_all(dir.join("src")).unwrap();

    fs::write(
        dir.join("src/log.ts"),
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

    fs::write(
        dir.join("src/blob.ts"),
        r#"
export async function archiveArtifact(s3: any, key: string, body: string) {
  await s3.putObject({ Bucket: "chronicle", Key: key, Body: body });
}
"#,
    )
    .unwrap();

    fs::write(
        dir.join("src/llm.ts"),
        r#"
export async function askOpenAi(prompt: string) {
  return await fetch("https://api.openai.com/v1/responses", {
    method: "POST",
    body: JSON.stringify({ model: "gpt-4.1", input: prompt }),
    signal: AbortSignal.timeout(5000),
  });
}
"#,
    )
    .unwrap();

    fs::write(
        dir.join("sandbox/server.ts"),
        r#"
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { EventLog } from "../src/log.ts";

const log = new EventLog();
async function handle(req: IncomingMessage, res: ServerResponse) {
  await log.append(req.url ?? "/");
  res.end("ok");
}
createServer((req, res) => void handle(req, res)).listen(4848, "127.0.0.1");
"#,
    )
    .unwrap();

    let init = init_forge_spec(&dir, &dir.join("forge.yaml"), true, false).expect("init");
    let yaml = &init.yaml_content;

    // Must NOT fall back to USD_CENTS commerce stubs on a Postgres/S3/OpenAI repo!
    assert!(
        !yaml.contains("USD_CENTS"),
        "non-payment repo must not fall back to USD_CENTS stub:\n{yaml}"
    );
    assert!(
        !yaml.contains("/api/withdraw") && !yaml.contains("/api/ai/adjust"),
        "non-payment repo must not emit fake hardcoded routes:\n{yaml}"
    );

    // Must synthesize real domain units, secrets, and Entrypoint -> Sink provenance!
    assert!(yaml.contains("DB_RECORDS"), "expected DB_RECORDS flow:\n{yaml}");
    assert!(
        yaml.contains("STORAGE_OBJECTS"),
        "expected STORAGE_OBJECTS flow:\n{yaml}"
    );
    assert!(yaml.contains("LLM_TOKENS"), "expected LLM_TOKENS flow:\n{yaml}");
    assert!(yaml.contains("DATABASE_URL"), "expected DATABASE_URL secret:\n{yaml}");
    assert!(
        yaml.contains("AWS_SECRET_ACCESS_KEY"),
        "expected AWS_SECRET_ACCESS_KEY secret:\n{yaml}"
    );
    assert!(
        yaml.contains("OPENAI_API_KEY"),
        "expected OPENAI_API_KEY secret:\n{yaml}"
    );
    assert!(
        yaml.contains("Entrypoint -> Sink:") && yaml.contains("sandbox/server.ts:10"),
        "expected real Entrypoint -> Sink provenance comment:\n{yaml}"
    );

    // Unguarded synthesized forge.yaml MUST parse cleanly and honestly FAIL `forge-scan check`
    // until missing rollback/finality/auth guards are added in code or locked with forge_sdk!
    let check = check_forge_yaml_str(yaml).expect("parse synthesized forge.yaml");
    assert!(
        !check.passed && yaml.contains("# DETECTED MISSING IN CODE"),
        "unguarded repo forge.yaml must honestly fail local blueprint verifier: {check:?}\n{yaml}"
    );
    assert!(!check.violations.is_empty());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn init_clamps_discovered_ai_tool_params_and_empty_repo_falls_back_cleanly() {
    let ai_dir = temp_dir("ai_tool_params");
    fs::write(
        ai_dir.join("tools.py"),
        r#"
@tool
def issue_credit(amount: int, max_results: int):
    return {"amount": amount, "max_results": max_results}
"#,
    )
    .unwrap();

    let ai_init = init_forge_spec(&ai_dir, &ai_dir.join("forge.yaml"), true, false).expect("init");
    assert!(ai_init.yaml_content.contains("name: ai_tool_issue_credit"));
    assert!(ai_init.yaml_content.contains("amount:"));
    assert!(ai_init.yaml_content.contains("max_results:"));
    let ai_chk = check_forge_yaml_str(&ai_init.yaml_content).expect("check ai yaml");
    assert!(
        !ai_chk.passed && ai_init.yaml_content.contains("# DETECTED MISSING IN CODE"),
        "unguarded ai tool forge.yaml must honestly fail check until guarded: {ai_chk:?}"
    );

    // Empty repo with 0 sinks/tools still gets a valid minimal starter template
    let empty_dir = temp_dir("empty_repo");
    fs::write(empty_dir.join("math.py"), "def add(a, b):\n    return a + b\n").unwrap();
    let empty_init =
        init_forge_spec(&empty_dir, &empty_dir.join("forge.yaml"), true, false).expect("init");
    assert!(empty_init.yaml_content.contains("name: ledger_airlock"));
    let empty_chk = check_forge_yaml_str(&empty_init.yaml_content).expect("check empty yaml");
    assert!(empty_chk.passed, "empty starter forge.yaml must pass check: {empty_chk:?}");

    let _ = fs::remove_dir_all(&ai_dir);
    let _ = fs::remove_dir_all(&empty_dir);
}

#[test]
fn monorepo_root_scan_matches_subdir_reachability_despite_eval_name_collisions() {
    let dir = temp_dir("monorepo_root_parity");
    fs::create_dir_all(dir.join("chronicle/service")).unwrap();
    fs::create_dir_all(dir.join("chronicle/src")).unwrap();
    fs::create_dir_all(dir.join("evals")).unwrap();

    fs::write(
        dir.join("chronicle/src/claims.ts"),
        r#"
export class ClaimsStore {
  #sql: any;
  async insert(id: string) {
    await this.#sql.query(`INSERT INTO claims (id) VALUES ($1)`, [id]);
  }
}
"#,
    )
    .unwrap();

    fs::write(
        dir.join("chronicle/service/app.ts"),
        r#"
import type { IncomingMessage, ServerResponse } from "node:http";
import { ClaimsStore } from "../src/claims.ts";

export function createHandler(store: ClaimsStore) {
  return async function dispatch(req: IncomingMessage, res: ServerResponse) {
    if (req.url === "/v1/claim") {
      await store.insert("c1");
    }
    res.end("ok");
  };
}
"#,
    )
    .unwrap();

    // Plant 4 identically named `insert` methods in evals/ to try to drown out `by_short_name`!
    for i in 1..=4 {
        fs::write(
            dir.join(format!("evals/mock_{i}.ts")),
            format!("export class Mock{i} {{ insert(x: string) {{ return x; }} }}\n"),
        )
        .unwrap();
    }

    let root_init = init_forge_spec(&dir, &dir.join("forge.yaml"), true, false).expect("root init");
    let sub_init = init_forge_spec(
        &dir.join("chronicle"),
        &dir.join("chronicle/forge.yaml"),
        true,
        false,
    )
    .expect("subdir init");

    assert!(
        root_init.yaml_content.contains("Entrypoint -> Sink:")
            && root_init.yaml_content.contains("chronicle/src/claims.ts"),
        "monorepo root init must trace chronicle/service/app.ts -> chronicle/src/claims.ts even with 4 evals/ mock collisions:\n{}",
        root_init.yaml_content
    );
    assert!(
        sub_init.yaml_content.contains("Entrypoint -> Sink:")
            && sub_init.yaml_content.contains("src/claims.ts"),
        "subdir init must also trace service/app.ts -> src/claims.ts:\n{}",
        sub_init.yaml_content
    );

    let _ = fs::remove_dir_all(&dir);
}
