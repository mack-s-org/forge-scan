use crate::ast_extract::{CallSite, ParamInfo};
use crate::model::{
    extract_snippet, DomainPack, EntrypointKind, Finding, Language, Severity, SinkCategory,
};
use std::collections::HashSet;
use tree_sitter::Node;

#[allow(clippy::too_many_arguments)]
pub fn analyze_ai_and_ssrf(
    fn_node: Node<'_>,
    fn_name: &str,
    body_text: &str,
    params: &[ParamInfo],
    entrypoints: &[EntrypointKind],
    calls: &[CallSite],
    has_forge_wrapper: bool,
    is_client_component: bool,
    source: &str,
    rel_path: &str,
    lang: Language,
    bytes: &[u8],
    findings: &mut Vec<Finding>,
) {
    if has_forge_wrapper {
        return;
    }

    let taint = collect_function_taint(fn_node, bytes, body_text, params, lang);

    // 1. OWASP LLM02: Unvalidated LLM output flowing into dangerous execution/injection sinks
    check_llm_output_to_sink(
        fn_node,
        fn_name,
        body_text,
        calls,
        &taint,
        source,
        rel_path,
        lang,
        bytes,
        findings,
    );

    // 2. Free-form LLM JSON.parse / json.loads into state-mutating sinks without schema validation
    check_unvalidated_structured_llm_output(
        fn_name,
        body_text,
        calls,
        &taint,
        source,
        rel_path,
        findings,
    );

    // 3. Server-Side Request Forgery (SSRF) via user- or model-controlled URLs
    if !is_client_component {
        check_ssrf_unvalidated_url(
            fn_node,
            fn_name,
            body_text,
            params,
            entrypoints,
            &taint,
            source,
            rel_path,
            lang,
            bytes,
            findings,
        );
    }
}

struct FunctionTaint {
    llm_text_vars: HashSet<String>,
    llm_parsed_vars: HashSet<String>,
    req_tainted_vars: HashSet<String>,
    static_url_vars: HashSet<String>,
    param_names: HashSet<String>,
}

fn node_text<'a>(node: Node<'_>, bytes: &'a [u8]) -> &'a str {
    node.utf8_text(bytes).unwrap_or("")
}

fn collect_function_taint(
    fn_node: Node<'_>,
    bytes: &[u8],
    body_text: &str,
    params: &[ParamInfo],
    lang: Language,
) -> FunctionTaint {
    let mut llm_resp_vars: HashSet<String> = HashSet::new();
    let mut llm_text_vars: HashSet<String> = HashSet::new();
    let mut llm_parsed_vars: HashSet<String> = HashSet::new();
    let mut req_tainted_vars: HashSet<String> = HashSet::new();
    let mut static_url_vars: HashSet<String> = HashSet::new();
    let mut assignments: Vec<(String, String)> = Vec::new();

    collect_assignments(fn_node, bytes, lang, &mut assignments);

    let has_llm_context = {
        let low = body_text.to_ascii_lowercase();
        low.contains("openai")
            || low.contains("anthropic")
            || low.contains("generativelanguage")
            || low.contains("completions.create")
            || low.contains("messages.create")
            || low.contains("responses.create")
            || low.contains("generatetext")
            || low.contains("streamtext")
            || low.contains("output_text")
            || low.contains("outputtext")
    };

    // Pass 1: Direct sources (LLM calls, direct LLM output fields, request inputs, static URLs)
    for (lhs, rhs) in &assignments {
        let rlow = rhs.to_ascii_lowercase();
        if is_static_safe_url_expr(rhs) {
            static_url_vars.insert(lhs.clone());
        }
        if is_direct_llm_call_expr(&rlow) {
            llm_resp_vars.insert(lhs.clone());
            // `generateText` / `askLlm` often return text/response directly
            if rlow.contains("generatetext") || rlow.contains("streamtext") {
                llm_text_vars.insert(lhs.clone());
            }
        }
        if is_direct_llm_text_expr(rhs, has_llm_context) {
            llm_text_vars.insert(lhs.clone());
            if is_json_parse_expr(&rlow) {
                llm_parsed_vars.insert(lhs.clone());
            }
        }
        if is_direct_req_input_expr(&rlow) {
            req_tainted_vars.insert(lhs.clone());
        }
    }

    // Pass 2 & 3: Local variable propagation (2 hops handles `resp -> text -> parsed -> field`)
    for _ in 0..2 {
        for (lhs, rhs) in &assignments {
            let rlow = rhs.to_ascii_lowercase();
            if rhs_mentions_any_var(rhs, &llm_resp_vars) {
                llm_text_vars.insert(lhs.clone());
                if is_json_parse_expr(&rlow) {
                    llm_parsed_vars.insert(lhs.clone());
                }
            }
            if rhs_mentions_any_var(rhs, &llm_text_vars) {
                llm_text_vars.insert(lhs.clone());
                if is_json_parse_expr(&rlow) {
                    llm_parsed_vars.insert(lhs.clone());
                }
            }
            if rhs_mentions_any_var(rhs, &llm_parsed_vars) {
                llm_parsed_vars.insert(lhs.clone());
                llm_text_vars.insert(lhs.clone());
            }
            if rhs_mentions_any_var(rhs, &req_tainted_vars) {
                req_tainted_vars.insert(lhs.clone());
            }
        }
    }

    let param_names: HashSet<String> = params
        .iter()
        .map(|p| p.name.clone())
        .filter(|n| !matches!(n.as_str(), "self" | "cls" | "this" | "req" | "res" | "ctx"))
        .collect();

    FunctionTaint {
        llm_text_vars,
        llm_parsed_vars,
        req_tainted_vars,
        static_url_vars,
        param_names,
    }
}

fn collect_assignments(
    node: Node<'_>,
    bytes: &[u8],
    lang: Language,
    out: &mut Vec<(String, String)>,
) {
    let kind = node.kind();
    match lang {
        Language::TypeScript | Language::Tsx | Language::JavaScript | Language::Jsx => {
            if kind == "variable_declarator" {
                if let (Some(name_n), Some(val_n)) = (
                    node.child_by_field_name("name"),
                    node.child_by_field_name("value"),
                ) {
                    let rhs = node_text(val_n, bytes).to_string();
                    for ident in extract_binding_idents(name_n, bytes) {
                        out.push((ident, rhs.clone()));
                    }
                }
            } else if kind == "assignment_expression" {
                if let (Some(left), Some(right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) {
                    let ltxt = node_text(left, bytes).trim();
                    if is_simple_ident(ltxt) {
                        out.push((ltxt.to_string(), node_text(right, bytes).to_string()));
                    }
                }
            }
        }
        Language::Python if kind == "assignment" => {
            if let (Some(left), Some(right)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) {
                let rhs = node_text(right, bytes).to_string();
                for ident in extract_binding_idents(left, bytes) {
                    out.push((ident, rhs.clone()));
                }
            }
        }
        Language::Go
            if kind == "short_var_declaration" || kind == "assignment_statement" =>
        {
            if let (Some(left), Some(right)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) {
                let rhs = node_text(right, bytes).to_string();
                for ident in extract_binding_idents(left, bytes) {
                    out.push((ident, rhs.clone()));
                }
            }
        }
        Language::Rust if kind == "let_declaration" => {
            if let (Some(pat), Some(val)) = (
                node.child_by_field_name("pattern"),
                node.child_by_field_name("value"),
            ) {
                let rhs = node_text(val, bytes).to_string();
                for ident in extract_binding_idents(pat, bytes) {
                    out.push((ident, rhs.clone()));
                }
            }
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_assignments(child, bytes, lang, out);
    }
}

fn extract_binding_idents(node: Node<'_>, bytes: &[u8]) -> Vec<String> {
    let mut idents = Vec::new();
    let kind = node.kind();
    if matches!(
        kind,
        "identifier" | "shorthand_property_identifier_pattern"
    ) {
        let t = node_text(node, bytes).trim();
        if is_simple_ident(t) {
            idents.push(t.to_string());
        }
        return idents;
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == "pair_pattern" {
            if let Some(val) = child.child_by_field_name("value") {
                idents.extend(extract_binding_idents(val, bytes));
            }
        } else {
            idents.extend(extract_binding_idents(child, bytes));
        }
    }
    idents
}

fn is_simple_ident(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
        && !s.as_bytes()[0].is_ascii_digit()
}

fn is_direct_llm_call_expr(rlow: &str) -> bool {
    rlow.contains("completions.create")
        || rlow.contains("messages.create")
        || rlow.contains("responses.create")
        || rlow.contains("generatetext(")
        || rlow.contains("streamtext(")
        || rlow.contains("generate_content(")
        || rlow.contains("api.openai.com")
        || rlow.contains("api.anthropic.com")
        || rlow.contains("generativelanguage.googleapis.com")
}

fn is_direct_llm_text_expr(rhs: &str, has_llm_context: bool) -> bool {
    if rhs.contains(".output_text")
        || rhs.contains(".outputText")
        || rhs.contains(".choices[")
        || rhs.contains("[\"choices\"]")
        || rhs.contains("['choices']")
        || rhs.contains(".content[0].text")
        || rhs.contains(".candidates[0]")
    {
        return true;
    }
    has_llm_context
        && (rhs.contains(".message.content")
            || rhs.contains("[\"content\"]")
            || rhs.contains(".text"))
}

fn is_json_parse_expr(rlow: &str) -> bool {
    rlow.contains("json.parse(") || rlow.contains("json.loads(") || rlow.contains("serde_json::from_str(")
}

fn is_direct_req_input_expr(rlow: &str) -> bool {
    rlow.contains("req.body")
        || rlow.contains("req.query")
        || rlow.contains("req.params")
        || rlow.contains("request.json")
        || rlow.contains("request.args")
        || rlow.contains("request.form")
        || rlow.contains("request.get_json")
        || rlow.contains("searchparams.get(")
        || rlow.contains("url.searchparams")
        || rlow.contains("r.url.query()")
        || rlow.contains("c.query(")
}

fn contains_ident(haystack: &str, ident: &str) -> bool {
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
        if before_ok && after_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn rhs_mentions_any_var(expr: &str, vars: &HashSet<String>) -> bool {
    vars.iter().any(|v| contains_ident(expr, v))
}

#[allow(clippy::too_many_arguments)]
fn check_llm_output_to_sink(
    fn_node: Node<'_>,
    fn_name: &str,
    body_text: &str,
    calls: &[CallSite],
    taint: &FunctionTaint,
    source: &str,
    rel_path: &str,
    lang: Language,
    bytes: &[u8],
    findings: &mut Vec<Finding>,
) {
    let has_inline_llm_marker = body_text.contains(".output_text")
        || body_text.contains(".outputText")
        || body_text.contains(".choices[")
        || body_text.contains(".content[0].text");
    if taint.llm_text_vars.is_empty() && !has_inline_llm_marker {
        return;
    }

    let mut emitted_lines: HashSet<usize> = HashSet::new();

    // Check dangerous call sinks receiving LLM-tainted output
    for call in calls {
        let clow = call.callee.to_ascii_lowercase();
        let is_shell = matches!(
            clow.as_str(),
            "exec"
                | "execsync"
                | "child_process.exec"
                | "child_process.execsync"
                | "spawn"
                | "spawnsync"
                | "child_process.spawn"
                | "os.system"
                | "os.popen"
                | "subprocess.run"
                | "subprocess.popen"
                | "subprocess.check_output"
                | "exec.command"
                | "command::new"
        );
        let is_eval = matches!(
            call.callee.as_str(),
            "eval"
                | "builtins.eval"
                | "builtins.exec"
                | "new Function"
                | "Function"
                | "vm.runInNewContext"
                | "vm.runInThisContext"
        );
        let is_sql = clow.ends_with(".query")
            || clow.ends_with(".execute")
            || clow.ends_with(".executemany")
            || clow.ends_with(".raw")
            || clow.ends_with("$queryrawunsafe")
            || clow.ends_with("$executerawunsafe")
            || clow == "db.exec";
        let is_file_write = matches!(
            clow.as_str(),
            "fs.writefile"
                | "fs.writefilesync"
                | "fs.rm"
                | "fs.rmsync"
                | "fs.unlink"
                | "fs.unlinksync"
                | "os.remove"
                | "shutil.rmtree"
        );

        let args_tainted_directly = is_direct_llm_text_expr(&call.args_text, false)
            || rhs_mentions_any_var(&call.args_text, &taint.llm_text_vars);

        if (is_shell || is_eval) && args_tainted_directly && emitted_lines.insert(call.line) {
            let sink_kind = if is_shell {
                "OS shell execution"
            } else {
                "dynamic code evaluation"
            };
            let (matched_code, snippet) = extract_snippet(source, call.line);
            findings.push(Finding {
                rule_id: "LLM_OUTPUT_TO_SINK".to_string(),
                title: format!(
                    "Unvalidated LLM output flows into {sink_kind} `{}` in `{fn_name}`",
                    call.callee
                ),
                severity: Severity::Critical,
                domain: DomainPack::AiMcpAgent,
                file: rel_path.to_string(),
                line: call.line,
                matched_code,
                snippet,
                attack_vector: format!(
                    "Prompt injection or model hallucination can emit arbitrary payloads that `{}` executes directly on the host (OWASP LLM02: Insecure Output Handling / RCE).",
                    call.callee
                ),
                rationale: format!(
                    "Model-generated text reaches `{}` inside `{fn_name}` without allowlist validation or sandboxed isolation.",
                    call.callee
                ),
                remediation: "Never pass LLM output to shell or eval sinks; map model output to an allowlisted enum of static operations or run inside a formally verified Forge airlock.".to_string(),
                call_chain: vec![format!("{fn_name} -> {} ({rel_path}:{})", call.callee, call.line)],
                sink_category: Some(SinkCategory::DynamicEscape),
                loopback_only: false,
            });
            continue;
        }

        // For SQL: ONLY flag if argument 0 (the query string itself) is LLM-tainted, NOT safe `$1`/`?` bind params!
        if is_sql && !call.is_first_arg_literal {
            if let Some(arg0) = first_arg_slice(&call.args_text) {
                let arg0_tainted = is_direct_llm_text_expr(arg0, false)
                    || rhs_mentions_any_var(arg0, &taint.llm_text_vars);
                if arg0_tainted && emitted_lines.insert(call.line) {
                    let (matched_code, snippet) = extract_snippet(source, call.line);
                    findings.push(Finding {
                        rule_id: "LLM_OUTPUT_TO_SINK".to_string(),
                        title: format!(
                            "Unvalidated LLM output flows into raw SQL statement `{}` in `{fn_name}`",
                            call.callee
                        ),
                        severity: Severity::Critical,
                        domain: DomainPack::AiMcpAgent,
                        file: rel_path.to_string(),
                        line: call.line,
                        matched_code,
                        snippet,
                        attack_vector: format!(
                            "Prompt injection can steer the model to emit destructive or cross-tenant SQL executed directly by `{}` (OWASP LLM02 / SQL Injection).",
                            call.callee
                        ),
                        rationale: format!(
                            "Argument 0 of `{}` executes model-generated SQL instead of binding model output strictly as a parameterized value.",
                            call.callee
                        ),
                        remediation: "Use fixed parameterized SQL queries with bind placeholders (`$1`, `?`) or constrain model output to a strict allowlist of typed query builders.".to_string(),
                        call_chain: vec![format!("{fn_name} -> {} ({rel_path}:{})", call.callee, call.line)],
                        sink_category: Some(SinkCategory::DbMutation),
                        loopback_only: false,
                    });
                    continue;
                }
            }
        }

        // For file writes/deletes: flag if path argument (arg 0) is LLM-tainted and no path guard exists
        if is_file_write && !call.is_first_arg_literal && !has_path_guard(body_text) {
            if let Some(arg0) = first_arg_slice(&call.args_text) {
                let arg0_tainted = is_direct_llm_text_expr(arg0, false)
                    || rhs_mentions_any_var(arg0, &taint.llm_text_vars);
                if arg0_tainted && emitted_lines.insert(call.line) {
                    let (matched_code, snippet) = extract_snippet(source, call.line);
                    findings.push(Finding {
                        rule_id: "LLM_OUTPUT_TO_SINK".to_string(),
                        title: format!(
                            "Unvalidated LLM output controls filesystem path in `{}` (`{fn_name}`)",
                            call.callee
                        ),
                        severity: Severity::Critical,
                        domain: DomainPack::AiMcpAgent,
                        file: rel_path.to_string(),
                        line: call.line,
                        matched_code,
                        snippet,
                        attack_vector: format!(
                            "Prompt injection can supply path-traversal targets (`../../.ssh/authorized_keys`, `.env`) directly to `{}`.",
                            call.callee
                        ),
                        rationale: format!(
                            "Model-generated path argument flows to `{}` with no allowlisted base-directory check.",
                            call.callee
                        ),
                        remediation: "Canonicalize the path, enforce a strict base-directory prefix check (`resolved.startsWith(allowedRoot)`), and reject `..` segments.".to_string(),
                        call_chain: vec![format!("{fn_name} -> {} ({rel_path}:{})", call.callee, call.line)],
                        sink_category: Some(SinkCategory::DynamicEscape),
                        loopback_only: false,
                    });
                }
            }
        }
    }

    // Check unsafe HTML / XSS sinks (`dangerouslySetInnerHTML`, `.innerHTML =`) fed by LLM output
    if matches!(
        lang,
        Language::TypeScript | Language::Tsx | Language::JavaScript | Language::Jsx
    ) && !has_html_sanitizer(body_text)
    {
        walk_unsafe_llm_html(
            fn_node,
            bytes,
            fn_name,
            taint,
            source,
            rel_path,
            &mut emitted_lines,
            findings,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_unsafe_llm_html(
    node: Node<'_>,
    bytes: &[u8],
    fn_name: &str,
    taint: &FunctionTaint,
    source: &str,
    rel_path: &str,
    emitted_lines: &mut HashSet<usize>,
    findings: &mut Vec<Finding>,
) {
    let kind = node.kind();
    let txt = node_text(node, bytes);
    let line = node.start_position().row + 1;

    let is_html_sink = (kind == "jsx_attribute" && txt.starts_with("dangerouslySetInnerHTML"))
        || (kind == "assignment_expression"
            && node
                .child_by_field_name("left")
                .is_some_and(|l| node_text(l, bytes).ends_with(".innerHTML")));

    if is_html_sink {
        let tainted = is_direct_llm_text_expr(txt, false)
            || rhs_mentions_any_var(txt, &taint.llm_text_vars);
        if tainted && emitted_lines.insert(line) {
            let (matched_code, snippet) = extract_snippet(source, line);
            findings.push(Finding {
                rule_id: "LLM_OUTPUT_TO_SINK".to_string(),
                title: format!(
                    "Unvalidated LLM output injected into raw HTML sink in `{fn_name}`"
                ),
                severity: Severity::High,
                domain: DomainPack::AiMcpAgent,
                file: rel_path.to_string(),
                line,
                matched_code,
                snippet,
                attack_vector: "Prompt injection can cause the model to emit `<script>` or event-handler markup, triggering stored/reflected XSS in user browsers (OWASP LLM02).".to_string(),
                rationale: "Model output is rendered via `dangerouslySetInnerHTML` or `.innerHTML` without HTML sanitization (`DOMPurify.sanitize`).".to_string(),
                remediation: "Render model output as plain text/safe Markdown or sanitize with `DOMPurify.sanitize(...)` before inserting HTML.".to_string(),
                call_chain: vec![format!("{fn_name} ({rel_path}:{line})")],
                sink_category: Some(SinkCategory::DynamicEscape),
                loopback_only: false,
            });
            return;
        }
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_unsafe_llm_html(
            child,
            bytes,
            fn_name,
            taint,
            source,
            rel_path,
            emitted_lines,
            findings,
        );
    }
}

fn check_unvalidated_structured_llm_output(
    fn_name: &str,
    body_text: &str,
    calls: &[CallSite],
    taint: &FunctionTaint,
    source: &str,
    rel_path: &str,
    findings: &mut Vec<Finding>,
) {
    if taint.llm_parsed_vars.is_empty() {
        return;
    }
    if has_structured_output_or_schema_guard(body_text) {
        return;
    }

    for call in calls {
        let Some(ref sm) = call.sink_match else {
            continue;
        };
        if !matches!(
            sm.category,
            SinkCategory::Payment
                | SinkCategory::DbMutation
                | SinkCategory::OutboundComms
                | SinkCategory::HardwareActuator
        ) {
            continue;
        }
        if rhs_mentions_any_var(&call.args_text, &taint.llm_parsed_vars) {
            let (matched_code, snippet) = extract_snippet(source, call.line);
            findings.push(Finding {
                rule_id: "LLM_UNVALIDATED_STRUCTURED_OUTPUT".to_string(),
                title: format!(
                    "Unvalidated parsed LLM JSON feeds {} sink `{}` in `{fn_name}`",
                    sm.category.label(),
                    call.callee
                ),
                severity: Severity::High,
                domain: DomainPack::AiMcpAgent,
                file: rel_path.to_string(),
                line: call.line,
                matched_code,
                snippet,
                attack_vector: format!(
                    "Free-form LLM JSON parsed via `JSON.parse`/`json.loads` without schema validation can supply unexpected types, negative amounts, or extra fields directly to `{}`.",
                    call.callee
                ),
                rationale: format!(
                    "Function `{fn_name}` parses raw LLM text into an object and passes it into `{}` with no strict `json_schema` output constraint or runtime Zod/Pydantic schema validation.",
                    call.callee
                ),
                remediation: "Use strict structured outputs (`type: \"json_schema\", strict: true` / `zodResponseFormat`) AND validate parsed fields with Zod/Pydantic bounds before mutating state.".to_string(),
                call_chain: vec![format!("{fn_name} -> {} ({rel_path}:{})", call.callee, call.line)],
                sink_category: Some(sm.category),
                loopback_only: false,
            });
            break;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_ssrf_unvalidated_url(
    fn_node: Node<'_>,
    fn_name: &str,
    body_text: &str,
    _params: &[ParamInfo],
    entrypoints: &[EntrypointKind],
    taint: &FunctionTaint,
    source: &str,
    rel_path: &str,
    lang: Language,
    bytes: &[u8],
    findings: &mut Vec<Finding>,
) {
    if has_ssrf_guard(body_text) {
        return;
    }

    let is_untrusted_entrypoint = entrypoints.iter().any(|k| {
        matches!(
            k,
            EntrypointKind::HttpRoute | EntrypointKind::Webhook | EntrypointKind::AiTool
        )
    });
    let is_ai_tool = entrypoints.contains(&EntrypointKind::AiTool);

    let mut emitted_lines: HashSet<usize> = HashSet::new();
    walk_ssrf_calls(
        fn_node,
        bytes,
        fn_name,
        lang,
        is_untrusted_entrypoint,
        is_ai_tool,
        taint,
        source,
        rel_path,
        &mut emitted_lines,
        findings,
    );
}

#[allow(clippy::too_many_arguments)]
fn walk_ssrf_calls(
    node: Node<'_>,
    bytes: &[u8],
    fn_name: &str,
    lang: Language,
    is_untrusted_entrypoint: bool,
    is_ai_tool: bool,
    taint: &FunctionTaint,
    source: &str,
    rel_path: &str,
    emitted_lines: &mut HashSet<usize>,
    findings: &mut Vec<Finding>,
) {
    let kind = node.kind();
    let is_call = match lang {
        Language::Python => kind == "call",
        Language::TypeScript
        | Language::Tsx
        | Language::JavaScript
        | Language::Jsx
        | Language::Go
        | Language::Rust => kind == "call_expression",
        _ => false,
    };

    if is_call {
        if let (Some(func), Some(args)) = (
            node.child_by_field_name("function"),
            node.child_by_field_name("arguments"),
        ) {
            let callee = node_text(func, bytes)
                .trim()
                .trim_start_matches("await ")
                .trim();
            if let Some(url_arg_idx) = outbound_http_url_arg_index(callee, lang) {
                if let Some(url_expr) = extract_url_arg_text(args, url_arg_idx, bytes, lang) {
                    if !is_static_safe_url_expr(&url_expr)
                        && !is_trusted_config_url_expr(&url_expr, &taint.static_url_vars)
                    {
                        let llm_tainted = is_direct_llm_text_expr(&url_expr, false)
                            || rhs_mentions_any_var(&url_expr, &taint.llm_text_vars);
                        let req_tainted = is_direct_req_input_expr(&url_expr.to_ascii_lowercase())
                            || rhs_mentions_any_var(&url_expr, &taint.req_tainted_vars);
                        let ep_param_tainted = is_untrusted_entrypoint
                            && rhs_mentions_any_var(&url_expr, &taint.param_names);

                        if llm_tainted || req_tainted || ep_param_tainted {
                            let line = node.start_position().row + 1;
                            if emitted_lines.insert(line) {
                                let source_desc = if llm_tainted {
                                    "LLM-generated URL"
                                } else if is_ai_tool {
                                    "AI/MCP tool URL parameter"
                                } else {
                                    "user-controlled request URL"
                                };
                                let domain = if llm_tainted || is_ai_tool {
                                    DomainPack::AiMcpAgent
                                } else {
                                    DomainPack::WebAuthSupabase
                                };
                                let (matched_code, snippet) = extract_snippet(source, line);
                                findings.push(Finding {
                                    rule_id: "SSRF_UNVALIDATED_URL".to_string(),
                                    title: format!(
                                        "Server-side `{callee}` fetches unvalidated {source_desc} in `{fn_name}`"
                                    ),
                                    severity: Severity::Critical,
                                    domain,
                                    file: rel_path.to_string(),
                                    line,
                                    matched_code,
                                    snippet,
                                    attack_vector: format!(
                                        "An attacker or prompt-injected model can supply internal URLs (`http://169.254.169.254/latest/meta-data/`, `http://127.0.0.1:...`) to `{callee}`, exfiltrating cloud credentials or pivoting into private VPC services (SSRF)."
                                    ),
                                    rationale: format!(
                                        "Dynamic URL expression `{}` reaches server-side HTTP client `{callee}` without host allowlisting or private/link-local IP blocking.",
                                        url_expr.trim()
                                    ),
                                    remediation: "Parse the URL, enforce `https:` and an explicit domain allowlist (`ALLOWED_HOSTS`), resolve DNS, and reject loopback/private/link-local IPs (`127.0.0.0/8`, `10.0.0.0/8`, `169.254.169.254`, `::1`).".to_string(),
                                    call_chain: vec![format!("{fn_name} -> {callee} ({rel_path}:{line})")],
                                    sink_category: Some(SinkCategory::OutboundComms),
                                    loopback_only: false,
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_ssrf_calls(
            child,
            bytes,
            fn_name,
            lang,
            is_untrusted_entrypoint,
            is_ai_tool,
            taint,
            source,
            rel_path,
            emitted_lines,
            findings,
        );
    }
}

fn outbound_http_url_arg_index(callee: &str, lang: Language) -> Option<usize> {
    let clow = callee.to_ascii_lowercase();
    match lang {
        Language::TypeScript | Language::Tsx | Language::JavaScript | Language::Jsx => {
            if matches!(
                clow.as_str(),
                "fetch"
                    | "axios"
                    | "axios.get"
                    | "axios.post"
                    | "axios.put"
                    | "axios.delete"
                    | "axios.patch"
                    | "got"
                    | "got.get"
                    | "got.post"
                    | "undici.request"
                    | "undici.fetch"
            ) {
                Some(0)
            } else {
                None
            }
        }
        Language::Python => {
            if matches!(
                clow.as_str(),
                "requests.get"
                    | "requests.post"
                    | "requests.put"
                    | "requests.delete"
                    | "requests.patch"
                    | "httpx.get"
                    | "httpx.post"
                    | "httpx.put"
                    | "httpx.delete"
                    | "httpx.patch"
                    | "urllib.request.urlopen"
                    | "urlopen"
            ) {
                Some(0)
            } else if matches!(clow.as_str(), "requests.request" | "httpx.request") {
                Some(1)
            } else {
                None
            }
        }
        Language::Go => {
            if matches!(callee, "http.Get" | "http.Post" | "http.PostForm" | "http.Head") {
                Some(0)
            } else if matches!(callee, "http.NewRequest" | "http.NewRequestWithContext") {
                if callee == "http.NewRequest" {
                    Some(1)
                } else {
                    Some(2)
                }
            } else {
                None
            }
        }
        Language::Rust => {
            if clow == "reqwest::get" || clow.ends_with("client.get") || clow.ends_with("client.post") {
                Some(0)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn extract_url_arg_text(
    args: Node<'_>,
    target_idx: usize,
    bytes: &[u8],
    lang: Language,
) -> Option<String> {
    let mut positional_idx = 0usize;
    let mut cursor = args.walk();
    for child in args.named_children(&mut cursor) {
        if lang == Language::Python && child.kind() == "keyword_argument" {
            let k = child
                .child_by_field_name("name")
                .map(|n| node_text(n, bytes))
                .unwrap_or("");
            if k == "url" {
                if let Some(v) = child.child_by_field_name("value") {
                    return Some(node_text(v, bytes).to_string());
                }
            }
            continue;
        }
        if positional_idx == target_idx {
            return Some(node_text(child, bytes).to_string());
        }
        positional_idx += 1;
    }
    None
}

/// Returns `true` for URLs whose scheme+host authority is completely static:
///   - Pure string literal `"https://api.openai.com/v1/responses"`
///   - Template / f-string with complete static origin before first interpolation:
///     `` `https://api.openai.com/v1/files/${id}` `` or `f"https://api.stripe.com/v1/{id}"`
fn is_static_safe_url_expr(expr: &str) -> bool {
    let t = expr.trim();
    if t.len() < 2 {
        return false;
    }
    // Pure single/double-quoted literal (not Python f-string)
    if let Some(inner) = t
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| t.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
    {
        if !inner.contains("${") {
            return true;
        }
    }
    // JS/TS template literal `` `...` ``
    if let Some(inner) = t.strip_prefix('`').and_then(|s| s.strip_suffix('`')) {
        if !inner.contains("${") {
            return true;
        }
        let prefix = inner.split("${").next().unwrap_or("");
        return has_complete_static_origin(prefix);
    }
    // Python f-string `f"..."` / `f'...'`
    if let Some(inner) = t
        .strip_prefix("f\"")
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| t.strip_prefix("f'").and_then(|s| s.strip_suffix('\'')))
    {
        if !inner.contains('{') {
            return true;
        }
        let prefix = inner.split('{').next().unwrap_or("");
        return has_complete_static_origin(prefix);
    }
    // Relative path concatenation `"/api/" + id` or `https://host/` + id
    if let Some((left, _)) = t.split_once('+') {
        let lt = left.trim();
        if let Some(inner) = lt
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| lt.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        {
            if inner.starts_with('/') || has_complete_static_origin(inner) {
                return true;
            }
        }
    }
    false
}

fn has_complete_static_origin(prefix: &str) -> bool {
    let low = prefix.to_ascii_lowercase();
    let rest = if let Some(r) = low.strip_prefix("https://") {
        r
    } else if let Some(r) = low.strip_prefix("http://") {
        r
    } else {
        return false;
    };
    // Must contain a literal host (no `@` credential injection) followed by `/` before any dynamic part
    if let Some((host, _path)) = rest.split_once('/') {
        !host.is_empty() && !host.contains('@') && !host.contains(' ')
    } else {
        false
    }
}

fn is_trusted_config_url_expr(expr: &str, static_url_vars: &HashSet<String>) -> bool {
    let t = expr.trim();
    if static_url_vars.contains(t) {
        return true;
    }
    let low = t.to_ascii_lowercase();
    if low.contains("process.env.")
        || low.contains("os.environ")
        || low.contains("os.getenv")
        || low.starts_with("env.")
        || low.starts_with("config.")
        || low.starts_with("settings.")
    {
        return true;
    }
    // ALL_CAPS constant identifier like `API_ENDPOINT` or `OPENAI_URL`
    t.len() >= 3
        && t.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && t.bytes().any(|b| b.is_ascii_uppercase())
}

fn has_ssrf_guard(body_text: &str) -> bool {
    let low = body_text.to_ascii_lowercase();
    let guards = [
        "allowed_hosts",
        "allowedhosts",
        "allowed_domains",
        "alloweddomains",
        "is_allowed_url",
        "isallowedurl",
        "validate_url",
        "validateurl",
        "check_ssrf",
        "checkssrf",
        "is_private",
        "isprivateip",
        "is_loopback",
        "isloopback",
        "169.254.169.254",
        "ipaddress.ip_address",
        "safe_fetch",
        "safefetch",
        "ssrf",
    ];
    guards.iter().any(|g| low.contains(g))
}

fn has_structured_output_or_schema_guard(body_text: &str) -> bool {
    let low = body_text.to_ascii_lowercase();
    let has_strict_json_schema =
        low.contains("json_schema") && (low.contains("strict: true") || low.contains("strict=true") || low.contains("\"strict\": true"));
    let guards = [
        "zodresponseformat",
        "generateobject",
        "with_structured_output",
        "response_schema",
        "output_schema",
        "completions.parse",
        ".safeparse(",
        "model_validate",
        "typeadapter",
        "validate_json",
        "jsonschema.validate",
        "ajv.compile",
        "z.object(",
    ];
    has_strict_json_schema || guards.iter().any(|g| low.contains(g))
}

fn has_path_guard(body_text: &str) -> bool {
    let low = body_text.to_ascii_lowercase();
    low.contains("validatepath")
        || low.contains("validate_path")
        || low.contains("alloweddir")
        || low.contains("allowed_dir")
        || low.contains("path.basename")
        || low.contains("os.path.basename")
        || low.contains("startswith(")
}

fn has_html_sanitizer(body_text: &str) -> bool {
    let low = body_text.to_ascii_lowercase();
    low.contains("dompurify")
        || low.contains("sanitizehtml")
        || low.contains("sanitize_html")
        || low.contains("escapehtml")
        || low.contains("escape_html")
        || low.contains("bleach.clean")
}

/// Extract argument 0 text from a parenthesized `args_text` slice `(arg0, arg1, ...)`.
fn first_arg_slice(args_text: &str) -> Option<&str> {
    let t = args_text.trim();
    let inner = t
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or(t)
        .trim();
    if inner.is_empty() {
        return None;
    }
    let bytes = inner.as_bytes();
    let mut depth = 0i32;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if (in_single || in_double || in_backtick) && b == b'\\' {
            escaped = true;
            continue;
        }
        if !in_double && !in_backtick && b == b'\'' {
            in_single = !in_single;
            continue;
        }
        if !in_single && !in_backtick && b == b'"' {
            in_double = !in_double;
            continue;
        }
        if !in_single && !in_double && b == b'`' {
            in_backtick = !in_backtick;
            continue;
        }
        if !in_single && !in_double && !in_backtick {
            match b {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth -= 1,
                b',' if depth == 0 => return Some(inner[..idx].trim()),
                _ => {}
            }
        }
    }
    Some(inner)
}
