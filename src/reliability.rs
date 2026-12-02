use crate::ast_extract::CallSite;
use crate::model::{extract_snippet, DomainPack, Finding, Language, Severity, SinkCategory};
use std::collections::HashSet;
use tree_sitter::Node;

#[derive(Debug, Clone)]
pub struct CheckAwaitWriteInfo {
    pub write_line: usize,
    pub read_desc: String,
    pub slow_await_desc: String,
    pub write_desc: String,
}

#[derive(Debug, Clone)]
pub struct UntypedVerifyThrow {
    pub line: usize,
    pub error_prefixes: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Catch500Info {
    pub catch_line: usize,
    pub catch_text_lower: String,
}

#[derive(Debug, Clone, Default)]
pub struct FunctionReliabilityMeta {
    pub has_inflight_lock: bool,
    pub check_await_write: Option<CheckAwaitWriteInfo>,
    pub untyped_verify_throw: Option<UntypedVerifyThrow>,
    pub catch_500: Option<Catch500Info>,
}

fn node_text<'a>(node: Node<'_>, bytes: &'a [u8]) -> &'a str {
    node.utf8_text(bytes).unwrap_or("")
}

/// Analyze function-level reliability patterns:
///   - Enclosing in-flight / DB lock presence (for `ASYNC_CHECK_AWAIT_WRITE_RACE` + sibling amplifier)
///   - 3-step Check -> Slow-Await -> Write sequence inside async functions
///   - `ON_CONFLICT_BLIND_DUPLICATE` (`INSERT ... ON CONFLICT DO NOTHING` hiding duplicate vs fresh insert)
///   - `LLM_UNBOUNDED_PROMPT_PAYLOAD` (unbounded serialized data flowing into LLM prompt)
///   - Token verifier untyped throws + HTTP route `catch -> 500` mapping metadata (`VERIFY_ERROR_UNMAPPED_500`)
#[allow(clippy::too_many_arguments)]
pub fn analyze_function_reliability(
    fn_node: Node<'_>,
    fn_name: &str,
    body_text: &str,
    calls: &[CallSite],
    has_tx_lock: bool,
    has_forge_wrapper: bool,
    source: &str,
    rel_path: &str,
    lang: Language,
    bytes: &[u8],
    findings: &mut Vec<Finding>,
) -> FunctionReliabilityMeta {
    let mut meta = FunctionReliabilityMeta {
        has_inflight_lock: has_tx_lock || detect_inflight_or_db_lock(body_text),
        ..Default::default()
    };

    if has_forge_wrapper {
        return meta;
    }

    // 1. Check -> Slow-Await -> Write metadata (resolved across callers/siblings in graph.rs)
    if !meta.has_inflight_lock && is_async_function(fn_node, body_text, lang) {
        meta.check_await_write = detect_check_await_write_sequence(body_text, calls);
    }

    // 2. ON_CONFLICT_BLIND_DUPLICATE
    check_on_conflict_blind_duplicate(fn_name, body_text, calls, source, rel_path, findings);

    // 3. LLM_UNBOUNDED_PROMPT_PAYLOAD (skip offline eval/training/benchmark harnesses)
    let low_path = rel_path.to_ascii_lowercase();
    let is_eval_script = low_path.starts_with("evals/")
        || low_path.contains("/evals/")
        || low_path.starts_with("benchmarks/")
        || low_path.contains("/benchmarks/")
        || low_path.starts_with("training/")
        || low_path.contains("/training/");
    if !is_eval_script {
        check_llm_unbounded_prompt_payload(
            fn_node,
            fn_name,
            body_text,
            calls,
            source,
            rel_path,
            lang,
            bytes,
            findings,
        );
    }

    // 4. Untyped token-verifier throw metadata & HTTP catch -> 500 metadata
    meta.untyped_verify_throw = detect_untyped_verify_throw(fn_node, fn_name, body_text, bytes, lang);
    meta.catch_500 = detect_catch_500_block(fn_node, bytes, lang);

    meta
}

/// File-level reliability checks:
///   - `HTTP_SERVER_MISSING_TIMEOUTS` (non-loopback HTTP servers without headersTimeout/requestTimeout/keepAliveTimeout)
///   - `DB_POOL_MISSING_TIMEOUTS` (DB pools created without connection + query/statement timeouts)
#[allow(clippy::too_many_arguments)]
pub fn analyze_file_reliability(
    root: Node<'_>,
    bytes: &[u8],
    source: &str,
    rel_path: &str,
    lang: Language,
    is_client_component: bool,
    loopback_bind_host: Option<&str>,
    findings: &mut Vec<Finding>,
) {
    if is_client_component {
        return;
    }

    // 1. HTTP_SERVER_MISSING_TIMEOUTS (skip loopback-only dev servers!)
    if loopback_bind_host.is_none() {
        check_http_server_missing_timeouts(root, bytes, source, rel_path, lang, findings);
    }

    // 2. DB_POOL_MISSING_TIMEOUTS
    check_db_pool_missing_timeouts(root, bytes, source, rel_path, lang, findings);
}

pub fn detect_inflight_or_db_lock(body_text: &str) -> bool {
    let low = body_text.to_ascii_lowercase();
    let has_map_inflight = (body_text.contains(".get(") && body_text.contains(".set(") && body_text.contains(".delete("))
        && (low.contains("running")
            || low.contains("inflight")
            || low.contains("in_flight")
            || low.contains("lock")
            || low.contains("pending")
            || low.contains("mutex")
            || low.contains("queue"));
    let has_explicit_lock = low.contains("pg_advisory_xact_lock")
        || low.contains("pg_advisory_lock")
        || low.contains("for update")
        || low.contains("serializable")
        || low.contains("withlock(")
        || low.contains("with_lock(")
        || low.contains("acquirelock")
        || low.contains("acquire_lock")
        || low.contains("asyncmutex")
        || low.contains("asyncio.lock")
        || low.contains("threading.lock")
        || low.contains("sync.mutex")
        || low.contains("mutex.lock")
        || low.contains("redlock");
    has_map_inflight || has_explicit_lock
}

fn is_async_function(fn_node: Node<'_>, body_text: &str, lang: Language) -> bool {
    let head: String = body_text.chars().take(80).collect();
    match lang {
        Language::TypeScript | Language::Tsx | Language::JavaScript | Language::Jsx => {
            head.contains("async ") || body_text.contains("await ")
        }
        Language::Python => head.trim_start().starts_with("async def ") || body_text.contains("await "),
        Language::Rust => head.contains("async fn ") || body_text.contains(".await"),
        Language::Go => fn_node.kind() == "function_declaration" || fn_node.kind() == "method_declaration",
        _ => false,
    }
}

fn detect_check_await_write_sequence(
    body_text: &str,
    calls: &[CallSite],
) -> Option<CheckAwaitWriteInfo> {
    // Step 1: DB/log read call + existence check in body
    let mut first_read: Option<(usize, String)> = None;
    for call in calls {
        let clow = call.callee.to_ascii_lowercase();
        let alow = call.args_text.to_ascii_lowercase();
        let is_read = clow.ends_with(".all")
            || clow.ends_with(".#view")
            || clow.ends_with("#view")
            || clow.ends_with(".findfirst")
            || clow.ends_with(".findunique")
            || clow.ends_with(".findone")
            || clow.ends_with(".get_by_")
            || clow.ends_with(".fetchone")
            || (clow.ends_with(".query") && alow.contains("select "))
            || (clow.ends_with(".execute") && alow.contains("select "));
        if is_read {
            first_read = Some((call.line, call.callee.clone()));
            break;
        }
    }
    let (read_line, read_desc) = first_read?;

    let low = body_text.to_ascii_lowercase();
    let has_existence_check = low.contains("if (existing")
        || low.contains("if (found")
        || low.contains("if (already")
        || low.contains("if (last")
        || low.contains("if (prev")
        || low.contains("if (prior")
        || low.contains("if (cached")
        || low.contains("if (record")
        || low.contains("if (row")
        || low.contains("if (earlier")
        || low.contains("if existing")
        || low.contains("if found")
        || low.contains("if already")
        || low.contains("if last_");
    if !has_existence_check {
        return None;
    }

    // Step 2: Slow yielding network/LLM await AFTER the read
    let mut slow_await: Option<(usize, String)> = None;
    for call in calls {
        if call.line <= read_line {
            continue;
        }
        let clow = call.callee.to_ascii_lowercase();
        let is_slow_io = clow.contains("llm.")
            || clow.contains("#llm.")
            || clow.contains("openai")
            || clow.contains("anthropic")
            || clow.contains("completions.create")
            || clow.contains("messages.create")
            || clow.contains("responses.create")
            || clow.starts_with("generate")
            || clow.contains(".generate")
            || clow.contains("runbrain")
            || clow.contains("runincremental")
            || clow == "fetch"
            || clow.starts_with("axios.")
            || clow.starts_with("httpx.")
            || clow.starts_with("requests.");
        if is_slow_io {
            slow_await = Some((call.line, call.callee.clone()));
            break;
        }
    }
    let (slow_line, slow_desc) = slow_await?;

    // Step 3: DB/log write AFTER the slow await
    for call in calls {
        if call.line <= slow_line {
            continue;
        }
        let clow = call.callee.to_ascii_lowercase();
        let alow = call.args_text.to_ascii_lowercase();
        let is_write = clow.ends_with(".append")
            || clow.ends_with(".insert")
            || clow.ends_with(".create")
            || clow.ends_with(".save")
            || clow.ends_with(".update")
            || clow.ends_with(".putobject")
            || (clow.ends_with(".query")
                && (alow.contains("insert ") || alow.contains("update ") || alow.contains("delete ")))
            || (clow.ends_with(".execute")
                && (alow.contains("insert ") || alow.contains("update ") || alow.contains("delete ")));
        if is_write {
            return Some(CheckAwaitWriteInfo {
                write_line: call.line,
                read_desc,
                slow_await_desc: slow_desc,
                write_desc: call.callee.clone(),
            });
        }
    }

    None
}

fn check_on_conflict_blind_duplicate(
    fn_name: &str,
    body_text: &str,
    calls: &[CallSite],
    source: &str,
    rel_path: &str,
    findings: &mut Vec<Finding>,
) {
    let up = body_text.to_ascii_uppercase();
    if !up.contains("ON CONFLICT") || !up.contains("DO NOTHING") {
        return;
    }
    let has_fallback_select = up.contains("SELECT ");
    if !has_fallback_select {
        return;
    }

    // Safe if the helper explicitly surfaces insertion/duplication status to callers
    let low = body_text.to_ascii_lowercase();
    let surfaces_inserted_flag = low.contains("xmax")
        || low.contains("inserted:")
        || low.contains("inserted =")
        || low.contains("wasinserted")
        || low.contains("was_inserted")
        || low.contains("created:")
        || low.contains("created =")
        || low.contains("duplicate:")
        || low.contains("isduplicate")
        || low.contains("is_duplicate")
        || low.contains("existed:")
        || low.contains("alreadyexisted")
        || low.contains("already_existed");
    if surfaces_inserted_flag {
        return;
    }

    let line = calls
        .iter()
        .find(|c| {
            let au = c.args_text.to_ascii_uppercase();
            au.contains("ON CONFLICT") && au.contains("DO NOTHING")
        })
        .map(|c| c.line)
        .unwrap_or(1);

    let (matched_code, snippet) = extract_snippet(source, line);
    findings.push(Finding {
        rule_id: "ON_CONFLICT_BLIND_DUPLICATE".to_string(),
        title: format!(
            "`ON CONFLICT DO NOTHING` in `{fn_name}` hides duplicate vs. fresh insert from callers"
        ),
        severity: Severity::High,
        domain: DomainPack::CommerceLedger,
        file: rel_path.to_string(),
        line,
        matched_code,
        snippet,
        attack_vector: "Under concurrent retries, Postgres deduplicates the second INSERT via `ON CONFLICT DO NOTHING`, then this helper silently re-SELECTs and returns the existing row without indicating `inserted: false`; callers treat both races as fresh writes and double-send messages, webhooks, or charges.".to_string(),
        rationale: format!(
            "`{fn_name}` runs `INSERT ... ON CONFLICT DO NOTHING` with a fallback `SELECT` but returns no `inserted`/`duplicate` boolean or `(xmax = 0)` indicator."
        ),
        remediation: "Return `{ row, inserted: Boolean(rows[0]) }` (or `RETURNING *, (xmax = 0) AS inserted`) so callers can reliably set `duplicate: !inserted` and suppress duplicate side effects.".to_string(),
        call_chain: vec![format!("{fn_name} ({rel_path}:{line})")],
        sink_category: Some(SinkCategory::DbMutation),
        loopback_only: false,
    });
}

#[allow(clippy::too_many_arguments)]
fn check_llm_unbounded_prompt_payload(
    fn_node: Node<'_>,
    fn_name: &str,
    body_text: &str,
    calls: &[CallSite],
    source: &str,
    rel_path: &str,
    lang: Language,
    bytes: &[u8],
    findings: &mut Vec<Finding>,
) {
    // Only run inside functions that actually invoke an LLM call
    let llm_calls: Vec<&CallSite> = calls
        .iter()
        .filter(|c| {
            let clow = c.callee.to_ascii_lowercase();
            clow.contains("llm.")
                || clow.contains("#llm.")
                || clow.contains("completions.create")
                || clow.contains("messages.create")
                || clow.contains("responses.create")
                || clow.starts_with("generate")
                || clow.contains(".generate")
                || c.sink_match
                    .as_ref()
                    .is_some_and(|m| m.category == SinkCategory::PaidLlmApi)
        })
        .collect();
    if llm_calls.is_empty() {
        return;
    }

    // Collect local variables constructed via unbounded serialization (`Object.entries(...).map(...).join(...)`, `JSON.stringify(...)`)
    let mut unbounded_vars: Vec<(String, usize)> = Vec::new();
    collect_unbounded_prompt_vars(fn_node, bytes, lang, &mut unbounded_vars);
    if unbounded_vars.is_empty() {
        return;
    }

    let mut emitted_lines: HashSet<usize> = HashSet::new();
    for (var_name, _decl_line) in &unbounded_vars {
        // Check if capped later in function via `.slice(0,`, `fit(`, or length check
        if body_has_var_length_cap(body_text, var_name) {
            continue;
        }
        for call in &llm_calls {
            if ident_in_text(&call.args_text, var_name) && emitted_lines.insert(call.line) {
                let (matched_code, snippet) = extract_snippet(source, call.line);
                findings.push(Finding {
                    rule_id: "LLM_UNBOUNDED_PROMPT_PAYLOAD".to_string(),
                    title: format!(
                        "Unbounded serialized payload `{var_name}` passed to LLM call `{}` in `{fn_name}`",
                        call.callee
                    ),
                    severity: Severity::High,
                    domain: DomainPack::AiMcpAgent,
                    file: rel_path.to_string(),
                    line: call.line,
                    matched_code,
                    snippet,
                    attack_vector: format!(
                        "Large or attacker-inflated JSON/object payloads serialized into `{var_name}` without a character/token ceiling blow up context limits, trigger 400/413 model failures, or cause denial-of-wallet token spikes."
                    ),
                    rationale: format!(
                        "Variable `{var_name}` is serialized via `Object.entries`/`JSON.stringify`/`.join(...)` and passed to `{}` with no `.slice(0, N)`, `.substring(0, N)`, or max-length check.",
                        call.callee
                    ),
                    remediation: format!(
                        "Apply an explicit deterministic length cap (e.g., `{var_name}.slice(0, 4_000)`) before passing serialized request/DB content into `{}`.",
                        call.callee
                    ),
                    call_chain: vec![format!("{fn_name} -> {} ({rel_path}:{})", call.callee, call.line)],
                    sink_category: Some(SinkCategory::PaidLlmApi),
                    loopback_only: false,
                });
            }
        }
    }
}

fn collect_unbounded_prompt_vars(
    node: Node<'_>,
    bytes: &[u8],
    lang: Language,
    out: &mut Vec<(String, usize)>,
) {
    let kind = node.kind();
    let pair: Option<(String, String, usize)> = match lang {
        Language::TypeScript | Language::Tsx | Language::JavaScript | Language::Jsx
            if kind == "variable_declarator" =>
        {
            match (
                node.child_by_field_name("name"),
                node.child_by_field_name("value"),
            ) {
                (Some(n), Some(v)) => Some((
                    node_text(n, bytes).trim().to_string(),
                    node_text(v, bytes).to_string(),
                    node.start_position().row + 1,
                )),
                _ => None,
            }
        }
        Language::Python if kind == "assignment" => {
            match (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) {
                (Some(l), Some(r)) => Some((
                    node_text(l, bytes).trim().to_string(),
                    node_text(r, bytes).to_string(),
                    node.start_position().row + 1,
                )),
                _ => None,
            }
        }
        _ => None,
    };

    if let Some((lhs, rhs, line)) = pair {
        let is_ident = !lhs.is_empty()
            && lhs.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if is_ident && is_unbounded_serialization_rhs(&rhs) {
            out.push((lhs, line));
        }
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_unbounded_prompt_vars(child, bytes, lang, out);
    }
}

fn is_unbounded_serialization_rhs(rhs: &str) -> bool {
    let has_serialization = (rhs.contains("Object.entries(") && rhs.contains(".join("))
        || rhs.contains("JSON.stringify(")
        || rhs.contains("json.dumps(")
        || (rhs.contains(".map(") && rhs.contains(".join("));
    if !has_serialization {
        return false;
    }
    // Exclude already-bounded expressions (slice/substring/fit/max cap/small static literals)
    let low = rhs.to_ascii_lowercase();
    let is_bounded = low.contains(".slice(")
        || low.contains(".substring(")
        || low.contains(".substr(")
        || low.contains("[:")
        || low.contains(".fit(")
        || low.contains("fithistory(")
        || low.contains("fitted")
        || low.contains("truncate(")
        || low.contains("max_");
    if is_bounded {
        return false;
    }
    // Exclude tiny structured JSON payloads like `JSON.stringify({ model, input })` (those are API request envelopes, not prompt fields!)
    if rhs.trim_start().starts_with("JSON.stringify({") {
        return false;
    }
    // Require positive dynamic/user/DB/request data signal (word-boundary matched, so `Object.entries(rules)` never matches `entries`!)
    let dynamic_sources = [
        "answers", "profile", "body", "req", "request", "input", "payload", "rows", "entries",
        "records", "messages", "history", "transcript", "notes", "metadata", "user", "params",
        "query", "doc", "document", "content", "data",
    ];
    dynamic_sources.iter().any(|src| ident_in_text(&low, src))
}

fn body_has_var_length_cap(body_text: &str, var_name: &str) -> bool {
    let patterns = [
        format!("{var_name}.slice("),
        format!("{var_name}.substring("),
        format!("{var_name}.substr("),
        format!("{var_name}.length >"),
        format!("{var_name}.length >="),
        format!("len({var_name}) >"),
        format!("{var_name}[:"),
        format!("fit({var_name}"),
        format!("truncate({var_name}"),
    ];
    patterns.iter().any(|p| body_text.contains(p.as_str()))
}

fn ident_in_text(haystack: &str, ident: &str) -> bool {
    if ident.len() < 2 {
        return false;
    }
    let hb = haystack.as_bytes();
    let ib = ident.as_bytes();
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(ident) {
        let abs = start + pos;
        let before_ok = abs == 0
            || !(hb[abs - 1].is_ascii_alphanumeric() || hb[abs - 1] == b'_' || hb[abs - 1] == b'.');
        let after_idx = abs + ib.len();
        let after_ok = after_idx >= hb.len()
            || !(hb[after_idx].is_ascii_alphanumeric() || hb[after_idx] == b'_');
        // Exclude JS/TS object literal property keys like `{ text: ... }` (where `:` follows `ident`, not `::`)
        let is_obj_prop_key = after_idx < hb.len()
            && hb[after_idx] == b':'
            && (after_idx + 1 >= hb.len() || hb[after_idx + 1] != b':');
        if before_ok && after_ok && !is_obj_prop_key {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn check_http_server_missing_timeouts(
    root: Node<'_>,
    bytes: &[u8],
    source: &str,
    rel_path: &str,
    lang: Language,
    findings: &mut Vec<Finding>,
) {
    match lang {
        Language::TypeScript | Language::Tsx | Language::JavaScript | Language::Jsx => {
            let mut server_line: Option<usize> = None;
            find_js_create_server_line(root, bytes, &mut server_line);
            let Some(line) = server_line else {
                return;
            };
            let has_headers = source.contains("headersTimeout");
            let has_request = source.contains("requestTimeout");
            let has_keepalive = source.contains("keepAliveTimeout");
            if !has_headers && !has_request && !has_keepalive {
                let (matched_code, snippet) = extract_snippet(source, line);
                findings.push(Finding {
                    rule_id: "HTTP_SERVER_MISSING_TIMEOUTS".to_string(),
                    title: "Non-loopback HTTP server omits `headersTimeout`, `requestTimeout`, and `keepAliveTimeout`".to_string(),
                    severity: Severity::High,
                    domain: DomainPack::WebAuthSupabase,
                    file: rel_path.to_string(),
                    line,
                    matched_code,
                    snippet,
                    attack_vector: "A slowloris client or mismatched ALB/Render/Nginx idle keep-alive window can exhaust server sockets or trigger intermittent 502 Bad Gateway errors under load.".to_string(),
                    rationale: "`createServer(...)` binds a non-loopback HTTP server without configuring `.headersTimeout`, `.requestTimeout`, or `.keepAliveTimeout`.".to_string(),
                    remediation: "Set `server.keepAliveTimeout = 65_000`, `server.headersTimeout = 66_000`, and an explicit bounded `server.requestTimeout` before `.listen(...)`.".to_string(),
                    call_chain: vec![format!("createServer ({rel_path}:{line})")],
                    sink_category: None,
                    loopback_only: false,
                });
            }
        }
        Language::Go => {
            let mut line_found: Option<usize> = None;
            find_go_bare_listen_and_serve(root, bytes, &mut line_found);
            if let Some(line) = line_found {
                let (matched_code, snippet) = extract_snippet(source, line);
                findings.push(Finding {
                    rule_id: "HTTP_SERVER_MISSING_TIMEOUTS".to_string(),
                    title: "`http.ListenAndServe` runs with zero read/header/write timeouts".to_string(),
                    severity: Severity::High,
                    domain: DomainPack::WebAuthSupabase,
                    file: rel_path.to_string(),
                    line,
                    matched_code,
                    snippet,
                    attack_vector: "Go's default `http.ListenAndServe` has infinite `ReadHeaderTimeout` and `ReadTimeout`, leaving the server vulnerable to slowloris connection exhaustion.".to_string(),
                    rationale: "Bare `http.ListenAndServe` uses Go's untimed default `http.Server`.".to_string(),
                    remediation: "Construct an explicit `&http.Server{Addr: ..., Handler: ..., ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second}`.".to_string(),
                    call_chain: vec![format!("http.ListenAndServe ({rel_path}:{line})")],
                    sink_category: None,
                    loopback_only: false,
                });
            }
        }
        _ => {}
    }
}

fn find_js_create_server_line(node: Node<'_>, bytes: &[u8], out: &mut Option<usize>) {
    if out.is_some() {
        return;
    }
    if node.kind() == "call_expression" {
        if let Some(func) = node.child_by_field_name("function") {
            let ftxt = node_text(func, bytes).trim();
            if ftxt == "createServer" || ftxt == "http.createServer" || ftxt == "https.createServer" {
                *out = Some(node.start_position().row + 1);
                return;
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        find_js_create_server_line(child, bytes, out);
    }
}

fn find_go_bare_listen_and_serve(node: Node<'_>, bytes: &[u8], out: &mut Option<usize>) {
    if out.is_some() {
        return;
    }
    if node.kind() == "call_expression" {
        if let Some(func) = node.child_by_field_name("function") {
            let ftxt = node_text(func, bytes).trim();
            if ftxt == "http.ListenAndServe" || ftxt == "http.ListenAndServeTLS" {
                *out = Some(node.start_position().row + 1);
                return;
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        find_go_bare_listen_and_serve(child, bytes, out);
    }
}

fn check_db_pool_missing_timeouts(
    root: Node<'_>,
    bytes: &[u8],
    source: &str,
    rel_path: &str,
    lang: Language,
    findings: &mut Vec<Finding>,
) {
    let mut emitted_lines: HashSet<usize> = HashSet::new();
    walk_db_pool_inits(root, bytes, source, rel_path, lang, &mut emitted_lines, findings);
}

fn walk_db_pool_inits(
    node: Node<'_>,
    bytes: &[u8],
    source: &str,
    rel_path: &str,
    lang: Language,
    emitted_lines: &mut HashSet<usize>,
    findings: &mut Vec<Finding>,
) {
    let kind = node.kind();
    let hit: Option<(String, String, usize)> = match lang {
        Language::TypeScript | Language::Tsx | Language::JavaScript | Language::Jsx
            if kind == "new_expression" || kind == "call_expression" =>
        {
            let target = if kind == "new_expression" {
                node.child_by_field_name("constructor")
            } else {
                node.child_by_field_name("function")
            };
            if let (Some(t), Some(args)) = (target, node.child_by_field_name("arguments")) {
                let cname = node_text(t, bytes).trim();
                let is_pool = (kind == "new_expression"
                    && (cname == "pg.Pool" || cname == "Pool"))
                    || (kind == "call_expression"
                        && (cname == "mysql2.createPool"
                            || cname == "mysql.createPool"
                            || cname == "createPool"));
                if is_pool {
                    Some((
                        cname.to_string(),
                        node_text(args, bytes).to_string(),
                        node.start_position().row + 1,
                    ))
                } else {
                    None
                }
            } else {
                None
            }
        }
        Language::Python if kind == "call" => {
            if let (Some(f), Some(args)) = (
                node.child_by_field_name("function"),
                node.child_by_field_name("arguments"),
            ) {
                let cname = node_text(f, bytes).trim();
                let is_pool = cname == "create_engine"
                    || cname.ends_with(".create_engine")
                    || cname == "asyncpg.create_pool"
                    || cname.ends_with("ConnectionPool");
                if is_pool {
                    Some((
                        cname.to_string(),
                        node_text(args, bytes).to_string(),
                        node.start_position().row + 1,
                    ))
                } else {
                    None
                }
            } else {
                None
            }
        }
        _ => None,
    };

    if let Some((callee, args_txt, line)) = hit {
        let low = args_txt.to_ascii_lowercase();
        let has_conn_timeout = low.contains("connectiontimeoutmillis")
            || low.contains("connecttimeout")
            || low.contains("connect_timeout")
            || low.contains("acquiretimeout")
            || low.contains("pool_timeout")
            || low.contains("timeout=");
        let has_query_timeout = low.contains("query_timeout")
            || low.contains("statement_timeout")
            || low.contains("command_timeout")
            || low.contains("querytimeout");
        if (!has_conn_timeout || !has_query_timeout) && emitted_lines.insert(line) {
            let missing = match (has_conn_timeout, has_query_timeout) {
                (false, false) => "connection timeout (`connectionTimeoutMillis`) and query/statement timeout (`query_timeout`/`statement_timeout`)",
                (false, true) => "connection timeout (`connectionTimeoutMillis` / `connect_timeout`)",
                (true, false) => "query/statement timeout (`query_timeout` / `statement_timeout`)",
                (true, true) => unreachable!(),
            };
            let (matched_code, snippet) = extract_snippet(source, line);
            findings.push(Finding {
                rule_id: "DB_POOL_MISSING_TIMEOUTS".to_string(),
                title: format!("Database pool `{callee}` created without {missing}"),
                severity: Severity::High,
                domain: DomainPack::WebAuthSupabase,
                file: rel_path.to_string(),
                line,
                matched_code,
                snippet,
                attack_vector: "A stalled Postgres/MySQL lock, slow query, or network partition pins every connection in the pool indefinitely, cascading into total service outage (pool starvation).".to_string(),
                rationale: format!("Pool constructor `{callee}(...)` omits {missing}."),
                remediation: "Configure explicit finite `connectionTimeoutMillis` (e.g. `5_000`) and `query_timeout` / `statement_timeout` (e.g. `15_000`) on every database pool.".to_string(),
                call_chain: vec![format!("{callee} ({rel_path}:{line})")],
                sink_category: Some(SinkCategory::DbMutation),
                loopback_only: false,
            });
        }
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_db_pool_inits(child, bytes, source, rel_path, lang, emitted_lines, findings);
    }
}

fn detect_untyped_verify_throw(
    fn_node: Node<'_>,
    fn_name: &str,
    body_text: &str,
    bytes: &[u8],
    lang: Language,
) -> Option<UntypedVerifyThrow> {
    let low_name = fn_name.to_ascii_lowercase();
    let is_verify_fn = (low_name.contains("verify") || low_name.contains("decode"))
        && (low_name.contains("token")
            || low_name.contains("jwt")
            || low_name.contains("sig")
            || low_name.contains("handoff")
            || low_name.contains("hmac"));
    let calls_jwt_verify = body_text.contains("jwt.verify(") || body_text.contains("jwt.decode(");
    if !is_verify_fn && !calls_jwt_verify {
        return None;
    }

    let mut prefixes: Vec<String> = Vec::new();
    let mut first_line: Option<usize> = None;

    if calls_jwt_verify {
        prefixes.push("jsonwebtoken".to_string());
        first_line = Some(fn_node.start_position().row + 1);
    }

    collect_untyped_error_prefixes(fn_node, bytes, lang, &mut first_line, &mut prefixes);
    prefixes.sort();
    prefixes.dedup();

    if prefixes.is_empty() {
        return None;
    }
    Some(UntypedVerifyThrow {
        line: first_line.unwrap_or_else(|| fn_node.start_position().row + 1),
        error_prefixes: prefixes,
    })
}

fn collect_untyped_error_prefixes(
    node: Node<'_>,
    bytes: &[u8],
    lang: Language,
    first_line: &mut Option<usize>,
    prefixes: &mut Vec<String>,
) {
    let kind = node.kind();
    if matches!(
        lang,
        Language::TypeScript | Language::Tsx | Language::JavaScript | Language::Jsx
    ) && kind == "throw_statement"
    {
        let txt = node_text(node, bytes);
        if txt.contains("new Error(") {
            if first_line.is_none() {
                *first_line = Some(node.start_position().row + 1);
            }
            if let Some(prefix) = extract_error_message_prefix(txt) {
                prefixes.push(prefix);
            }
        }
    } else if lang == Language::Python && kind == "raise_statement" {
        let txt = node_text(node, bytes);
        if txt.contains("ValueError(") || txt.contains("RuntimeError(") || txt.contains("Exception(") {
            if first_line.is_none() {
                *first_line = Some(node.start_position().row + 1);
            }
            if let Some(prefix) = extract_error_message_prefix(txt) {
                prefixes.push(prefix);
            }
        }
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_untyped_error_prefixes(child, bytes, lang, first_line, prefixes);
    }
}

fn extract_error_message_prefix(throw_txt: &str) -> Option<String> {
    for quote in ['"', '\'', '`'] {
        if let Some((_, rest)) = throw_txt.split_once(quote) {
            if let Some((msg, _)) = rest.split_once(quote) {
                let prefix = msg
                    .split(':')
                    .next()
                    .unwrap_or(msg)
                    .trim()
                    .to_ascii_lowercase();
                if prefix.len() >= 4 {
                    return Some(prefix);
                }
            }
        }
    }
    None
}

fn detect_catch_500_block(fn_node: Node<'_>, bytes: &[u8], lang: Language) -> Option<Catch500Info> {
    let mut found: Option<Catch500Info> = None;
    walk_catch_500(fn_node, bytes, lang, &mut found);
    found
}

fn walk_catch_500(
    node: Node<'_>,
    bytes: &[u8],
    lang: Language,
    out: &mut Option<Catch500Info>,
) {
    if out.is_some() {
        return;
    }
    let kind = node.kind();
    let is_catch = match lang {
        Language::TypeScript | Language::Tsx | Language::JavaScript | Language::Jsx => {
            kind == "catch_clause"
        }
        Language::Python => kind == "except_clause",
        _ => false,
    };
    if is_catch {
        let txt = node_text(node, bytes);
        let low = txt.to_ascii_lowercase();
        if low.contains("500") {
            *out = Some(Catch500Info {
                catch_line: node.start_position().row + 1,
                catch_text_lower: low,
            });
            return;
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_catch_500(child, bytes, lang, out);
    }
}
