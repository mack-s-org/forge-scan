use forge_scan::model::{DomainPack, Severity};
use forge_scan::scanner::{scan_repo, ScanOptions};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("forge_scan_v022_{label}_{nanos}"));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn raw_llm_tool_dispatch_is_discovered_without_langchain_or_mcp_decorators() {
    let dir = temp_dir("raw_tool_dispatch");
    fs::write(
        dir.join("agent.ts"),
        r#"
export async function handleToolCall(toolCall: { name: string; input: any }, db: any) {
  switch (toolCall.name) {
    case "delete_user":
      return await db.query("DELETE FROM users WHERE id = $1", [toolCall.input.id]);
    default:
      return null;
  }
}
"#,
    )
    .unwrap();

    let report = scan_repo(&ScanOptions::new(dir.clone())).expect("scan_repo");
    assert_eq!(
        report.coverage.ai_tools_discovered, 1,
        "raw OpenAI/Anthropic tool dispatcher must be discovered in ai_tools: {:?}",
        report.ai_tools
    );
    assert_eq!(report.ai_tools[0].framework, "Raw LLM Tool Dispatch");
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "AI_TOOL_BLAST_RADIUS"),
        "raw tool dispatcher hitting DB mutation must fire AI_TOOL_BLAST_RADIUS: {:?}",
        report.findings
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn llm_output_to_sink_catches_rce_sqli_xss_with_zero_fp_on_parameterized_or_sanitized_code() {
    let dir = temp_dir("llm_output_sink");

    // Unsafe LLM outputs into shell, raw SQL, and unsanitized HTML
    fs::write(
        dir.join("unsafe_agent.tsx"),
        r#"
import { execSync } from "node:child_process";

export async function runModelShell(openai: any, prompt: string) {
  const completion = await openai.chat.completions.create({ model: "gpt-4.1", messages: [{ role: "user", content: prompt }] });
  const cmd = completion.choices[0].message.content;
  return execSync(cmd);
}

export async function runModelSql(openai: any, db: any, prompt: string) {
  const resp = await openai.responses.create({ model: "gpt-4.1", input: prompt });
  const sql = resp.output_text;
  return await db.query(sql);
}

export function RenderModelHtml({ resp }: { resp: any }) {
  const html = resp.output_text;
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}
"#,
    )
    .unwrap();

    // Safe parameterized DB insert + DOMPurify sanitized HTML -> MUST have ZERO LLM_OUTPUT_TO_SINK!
    fs::write(
        dir.join("safe_agent.tsx"),
        r#"
import DOMPurify from "dompurify";

export async function saveModelSummary(openai: any, tx: any, prompt: string) {
  const resp = await openai.responses.create({ model: "gpt-4.1", input: prompt });
  const summary = resp.output_text;
  return await tx.query(`INSERT INTO summaries (body) VALUES ($1)`, [summary]);
}

export function RenderSafeHtml({ resp }: { resp: any }) {
  const clean = DOMPurify.sanitize(resp.output_text);
  return <div dangerouslySetInnerHTML={{ __html: clean }} />;
}
"#,
    )
    .unwrap();

    let report = scan_repo(&ScanOptions::new(dir.clone())).expect("scan_repo");
    let llm_sink_findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "LLM_OUTPUT_TO_SINK")
        .collect();

    assert_eq!(
        llm_sink_findings.len(),
        3,
        "expected exactly 3 LLM_OUTPUT_TO_SINK findings (shell, raw SQL, raw HTML), got: {llm_sink_findings:?}"
    );
    assert!(
        llm_sink_findings
            .iter()
            .all(|f| f.file == "unsafe_agent.tsx" && f.domain == DomainPack::AiMcpAgent),
        "safe_agent.tsx must produce 0 LLM_OUTPUT_TO_SINK false positives: {llm_sink_findings:?}"
    );
    assert!(llm_sink_findings
        .iter()
        .any(|f| f.severity == Severity::Critical && f.title.contains("execSync")));
    assert!(llm_sink_findings
        .iter()
        .any(|f| f.severity == Severity::Critical && f.title.contains("db.query")));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn unvalidated_structured_llm_output_respects_strict_json_schema_and_zod() {
    let dir = temp_dir("structured_output");

    fs::write(
        dir.join("billing_agent.ts"),
        r#"
import Stripe from "stripe";
const stripe = new Stripe("sk_test_placeholder");

// UNSAFE: raw JSON.parse on free-form LLM output straight into Stripe charge
export async function unsafeAutoCharge(openai: any, prompt: string) {
  const resp = await openai.chat.completions.create({ model: "gpt-4.1", messages: [{ role: "user", content: prompt }] });
  const action = JSON.parse(resp.choices[0].message.content);
  return await stripe.charges.create({ amount: action.amount, currency: "usd" });
}

// SAFE 1: strict json_schema structured output
export async function safeStrictSchemaCharge(openai: any, prompt: string, schema: any) {
  const resp = await openai.responses.create({
    model: "gpt-4.1",
    input: prompt,
    text: { format: { type: "json_schema", name: "charge", strict: true, schema } },
  });
  const action = JSON.parse(resp.output_text);
  return await stripe.charges.create({ amount: action.amount, currency: "usd" });
}

// SAFE 2: Zod runtime validation
export async function safeZodCharge(openai: any, prompt: string, ChargeSchema: any) {
  const resp = await openai.responses.create({ model: "gpt-4.1", input: prompt });
  const parsed = ChargeSchema.safeParse(JSON.parse(resp.output_text));
  if (!parsed.success) throw new Error("invalid");
  return await stripe.charges.create({ amount: parsed.data.amount, currency: "usd" });
}
"#,
    )
    .unwrap();

    let report = scan_repo(&ScanOptions::new(dir.clone())).expect("scan_repo");
    let struct_findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "LLM_UNVALIDATED_STRUCTURED_OUTPUT")
        .collect();

    assert_eq!(
        struct_findings.len(),
        1,
        "only unsafeAutoCharge must fire LLM_UNVALIDATED_STRUCTURED_OUTPUT: {struct_findings:?}"
    );
    assert!(struct_findings[0].title.contains("unsafeAutoCharge"));
    assert_eq!(struct_findings[0].severity, Severity::High);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn ssrf_unvalidated_url_catches_user_and_model_urls_with_zero_fp_on_static_origins_and_allowlists() {
    let dir = temp_dir("ssrf_checks");

    fs::write(
        dir.join("server.ts"),
        r#"
import express from "express";
const app = express();

// UNSAFE 1: HTTP route fetches user-supplied req.body.callbackUrl
app.post("/webhook-test", async (req, res) => {
  const r = await fetch(req.body.callbackUrl, { signal: AbortSignal.timeout(5000) });
  res.json({ status: r.status });
});

// UNSAFE 2: Model-generated URL passed straight to fetch
export async function fetchModelLink(openai: any, prompt: string) {
  const resp = await openai.responses.create({ model: "gpt-4.1", input: prompt });
  const target = resp.output_text;
  return await fetch(target, { signal: AbortSignal.timeout(5000) });
}

// SAFE 1: Complete static origin prefix before template interpolation (OpenAI files API)
export async function deleteOpenAiFile(fileId: string) {
  return await fetch(`https://api.openai.com/v1/files/${fileId}`, {
    method: "DELETE",
    signal: AbortSignal.timeout(5000),
  });
}

// SAFE 2: Explicit ALLOWED_HOSTS allowlist guard
const ALLOWED_HOSTS = ["hooks.example.com"];
app.post("/safe-webhook", async (req, res) => {
  const u = new URL(req.body.callbackUrl);
  if (!ALLOWED_HOSTS.includes(u.hostname)) return res.status(403).end();
  const r = await fetch(u.toString(), { signal: AbortSignal.timeout(5000) });
  res.json({ status: r.status });
});

// SAFE 3: Generic internal helper (not an entrypoint, no req/LLM taint) + quoted '+' string regression
export async function internalGetJson(url: string) {
  const plusSign = "a + b";
  const singlePlus = "+";
  return await fetch(url, { headers: { "x-op": plusSign, "x-p": singlePlus }, signal: AbortSignal.timeout(5000) });
}
"#,
    )
    .unwrap();

    // UNSAFE 3: Python AI tool accepting unclamped URL parameter
    fs::write(
        dir.join("tools.py"),
        r#"
import requests

@tool
def browse_webpage(url: str):
    return requests.get(url, timeout=5).text
"#,
    )
    .unwrap();

    let report = scan_repo(&ScanOptions::new(dir.clone())).expect("scan_repo");
    let ssrf_findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "SSRF_UNVALIDATED_URL")
        .collect();

    assert_eq!(
        ssrf_findings.len(),
        3,
        "expected exactly 3 SSRF_UNVALIDATED_URL findings (webhook-test, fetchModelLink, browse_webpage), got: {ssrf_findings:?}"
    );
    assert!(ssrf_findings
        .iter()
        .all(|f| f.severity == Severity::Critical));
    assert!(ssrf_findings.iter().any(|f| f.file == "tools.py" && f.domain == DomainPack::AiMcpAgent));
    assert!(ssrf_findings
        .iter()
        .any(|f| f.file == "server.ts" && f.title.contains("LLM-generated URL")));
    assert!(ssrf_findings
        .iter()
        .any(|f| f.file == "server.ts" && f.title.contains("user-controlled request URL")));

    let _ = fs::remove_dir_all(&dir);
}
