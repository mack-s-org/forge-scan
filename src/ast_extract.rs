use crate::model::{
    extract_snippet, DomainPack, EntrypointKind, Finding, Language, Severity, SinkCatalog,
    SinkCategory,
};
use std::collections::{HashMap, HashSet};
use tree_sitter::{Node, Parser};

#[derive(Debug, Clone)]
pub struct ParamInfo {
    pub name: String,
    pub type_hint: String,
}

#[derive(Debug, Clone)]
pub struct CallSite {
    pub callee: String,
    pub line: usize,
    pub args_text: String,
    pub has_dynamic_arg: bool,
    pub is_first_arg_literal: bool,
    pub sink_match: Option<MatchedSink>,
    pub inside_silent_catch: bool,
}

#[derive(Debug, Clone)]
pub struct MatchedSink {
    pub rule_id: String,
    pub category: SinkCategory,
    pub domain: DomainPack,
    pub severity: Severity,
    pub is_upsert_only: bool,
}

#[derive(Debug, Clone)]
pub struct EnvAccess {
    pub var_name: String,
    pub line: usize,
}

#[derive(Debug, Clone)]
pub struct FunctionInfo {
    pub name: String,
    pub start_line: usize,
    pub end_line: usize,
    pub params: Vec<ParamInfo>,
    pub entrypoints: Vec<EntrypointKind>,
    pub entrypoint_label: String,
    pub ai_tool_framework: Option<String>,
    pub calls: Vec<CallSite>,
    pub env_accesses: Vec<EnvAccess>,
    pub has_auth_guard: bool,
    pub has_tx_lock: bool,
    pub has_idempotency_guard: bool,
    pub has_rollback_guard: bool,
    pub has_tenant_scope_guard: bool,
    pub has_rate_limit_guard: bool,
    pub has_forge_wrapper: bool,
    pub has_numeric_clamp: bool,
    pub has_llm_tool_binding: bool,
    pub has_external_untrusted_input: bool,
    pub is_read_only_http_get: bool,
    pub is_auth_or_health_route: bool,
    pub reliability: crate::reliability::FunctionReliabilityMeta,
}

#[derive(Debug, Clone)]
pub struct FileAnalysis {
    pub rel_path: String,
    pub lang: Language,
    pub line_count: usize,
    pub imports: Vec<String>,
    pub reexports: Vec<String>,
    pub is_client_component: bool,
    pub is_isolated_relay: bool,
    pub has_file_auth_guard: bool,
    pub has_file_rate_limit: bool,
    pub has_file_forge_wrapper: bool,
    pub has_file_rollback_guard: bool,
    pub loopback_bind_host: Option<String>,
    pub functions: Vec<FunctionInfo>,
    pub local_findings: Vec<Finding>,
}

fn new_parser(lang: Language) -> Option<Parser> {
    let mut parser = Parser::new();
    let ts_lang: tree_sitter::Language = match lang {
        Language::Python => tree_sitter_python::LANGUAGE.into(),
        Language::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        Language::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
        Language::JavaScript | Language::Jsx => tree_sitter_javascript::LANGUAGE.into(),
        Language::Rust => tree_sitter_rust::LANGUAGE.into(),
        Language::Go => tree_sitter_go::LANGUAGE.into(),
        _ => return None,
    };
    parser.set_language(&ts_lang).ok()?;
    Some(parser)
}

pub fn analyze_code_file(
    rel_path: &str,
    lang: Language,
    source: &str,
    catalog: &SinkCatalog,
) -> Option<FileAnalysis> {
    let mut parser = new_parser(lang)?;
    let tree = parser.parse(source, None)?;
    let root = tree.root_node();
    let bytes = source.as_bytes();
    let line_count = source.lines().count();

    let lower_path = rel_path.to_ascii_lowercase();
    let is_isolated_relay = lower_path.contains("forge-relay")
        || lower_path.contains("forge_relay")
        || lower_path.contains("airlock")
        || lower_path.contains("sidecar")
        || lower_path.starts_with("kernels/")
        || lower_path.starts_with("runtime/");

    let first_300: String = source.chars().take(300).collect();
    let is_client_component = first_300.contains("\"use client\"")
        || first_300.contains("'use client'")
        || ((lang == Language::Tsx || lang == Language::Jsx)
            && !lower_path.contains("/api/")
            && !lower_path.contains("route."));

    let is_server_action =
        first_300.contains("\"use server\"") || first_300.contains("'use server'");

    // Collect imports & barrel re-exports from AST
    let mut imports = Vec::new();
    let mut reexports = Vec::new();
    collect_imports(root, bytes, lang, &mut imports, &mut reexports);
    let imports_joined = imports.join("\n").to_ascii_lowercase();

    // Collect file-local compile-time string constants and private all-literal helper parameters
    let const_ctx = collect_file_const_context(root, bytes, lang);

    let has_file_auth_guard = contains_any_symbol(source, &catalog.auth_guards.symbols);
    let has_file_rate_limit = contains_any_symbol(source, &catalog.rate_limit_guards.symbols);
    let has_file_forge_wrapper = contains_any_symbol(source, &catalog.verified_wrappers.symbols);
    let has_file_rollback_guard = detect_rollback_guard(source);

    // Extract functions + module-level scope
    let mut functions = Vec::new();
    let mut local_findings = Vec::new();
    let mut covered_ranges: Vec<(usize, usize)> = Vec::new();

    extract_functions_recursive(
        root,
        bytes,
        source,
        rel_path,
        lang,
        &imports_joined,
        is_client_component,
        is_server_action,
        is_isolated_relay,
        has_file_forge_wrapper,
        catalog,
        &const_ctx,
        &mut functions,
        &mut local_findings,
        &mut covered_ranges,
    );

    // Module-level calls/env/findings not inside any named function
    let module_fn = extract_module_scope(
        root,
        bytes,
        source,
        rel_path,
        lang,
        &imports_joined,
        is_client_component,
        is_isolated_relay,
        has_file_forge_wrapper,
        catalog,
        &const_ctx,
        &covered_ranges,
        &mut local_findings,
    );
    if !module_fn.calls.is_empty()
        || !module_fn.env_accesses.is_empty()
        || !module_fn.entrypoints.is_empty()
    {
        functions.push(module_fn);
    }

    // File-level CORS wildcard + credentials check & reliability timeout checks
    check_cors_wildcard_credentials(root, bytes, source, rel_path, &mut local_findings);
    let loopback_bind_host = detect_file_loopback_binding(root, bytes, lang);
    crate::reliability::analyze_file_reliability(
        root,
        bytes,
        source,
        rel_path,
        lang,
        is_client_component,
        loopback_bind_host.as_deref(),
        &mut local_findings,
    );

    Some(FileAnalysis {
        rel_path: rel_path.to_string(),
        lang,
        line_count,
        imports,
        reexports,
        is_client_component,
        is_isolated_relay,
        has_file_auth_guard,
        has_file_rate_limit,
        has_file_forge_wrapper,
        has_file_rollback_guard,
        loopback_bind_host,
        functions,
        local_findings,
    })
}

fn node_text<'a>(node: Node<'_>, bytes: &'a [u8]) -> &'a str {
    node.utf8_text(bytes).unwrap_or("")
}

fn collect_imports(
    node: Node<'_>,
    bytes: &[u8],
    lang: Language,
    out: &mut Vec<String>,
    reexports: &mut Vec<String>,
) {
    let kind = node.kind();
    let is_js_ts = matches!(
        lang,
        Language::TypeScript | Language::Tsx | Language::JavaScript | Language::Jsx
    );
    let is_import = match lang {
        Language::Python => kind == "import_statement" || kind == "import_from_statement",
        Language::TypeScript | Language::Tsx | Language::JavaScript | Language::Jsx => {
            kind == "import_statement"
        }
        Language::Rust => kind == "use_declaration",
        Language::Go => kind == "import_declaration",
        _ => false,
    };
    if is_import {
        out.push(node_text(node, bytes).to_string());
        return;
    }
    // Collect JS/TS barrel re-exports (`export { x } from './y.js'`, `export * from './z.js'`)
    if is_js_ts && kind == "export_statement" && node.child_by_field_name("source").is_some() {
        let txt = node_text(node, bytes).to_string();
        reexports.push(txt.clone());
        out.push(txt);
        return;
    }
    // Collect JS/TS dynamic `import('@pkg/subpath')` calls
    if is_js_ts && kind == "call_expression" {
        if let Some(fn_node) = node.child_by_field_name("function") {
            if fn_node.kind() == "import" || node_text(fn_node, bytes).trim() == "import" {
                out.push(node_text(node, bytes).to_string());
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_imports(child, bytes, lang, out, reexports);
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_functions_recursive(
    node: Node<'_>,
    bytes: &[u8],
    source: &str,
    rel_path: &str,
    lang: Language,
    imports_joined: &str,
    is_client_component: bool,
    is_server_action: bool,
    is_isolated_relay: bool,
    has_file_forge_wrapper: bool,
    catalog: &SinkCatalog,
    const_ctx: &FileConstContext,
    functions: &mut Vec<FunctionInfo>,
    local_findings: &mut Vec<Finding>,
    covered_ranges: &mut Vec<(usize, usize)>,
) {
    let kind = node.kind();

    // Handle Python decorated_definition as a unit so decorators stay attached to the function
    if lang == Language::Python && kind == "decorated_definition" {
        let mut decorators = Vec::new();
        let mut inner_fn: Option<Node<'_>> = None;
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            if child.kind() == "decorator" {
                decorators.push(node_text(child, bytes).to_string());
            } else if child.kind() == "function_definition" {
                inner_fn = Some(child);
            }
        }
        if let Some(fn_node) = inner_fn {
            let start_byte = node.start_byte();
            let end_byte = node.end_byte();
            covered_ranges.push((start_byte, end_byte));
            let finfo = analyze_function_node(
                fn_node,
                &decorators,
                None,
                bytes,
                source,
                rel_path,
                lang,
                imports_joined,
                is_client_component,
                is_server_action,
                is_isolated_relay,
                has_file_forge_wrapper,
                catalog,
                const_ctx,
                local_findings,
            );
            functions.push(finfo);
            let mut c2 = fn_node.walk();
            for child in fn_node.children(&mut c2) {
                extract_functions_recursive(
                    child,
                    bytes,
                    source,
                    rel_path,
                    lang,
                    imports_joined,
                    is_client_component,
                    is_server_action,
                    is_isolated_relay,
                    has_file_forge_wrapper,
                    catalog,
                    const_ctx,
                    functions,
                    local_findings,
                    covered_ranges,
                );
            }
            return;
        }
    }

    // Handle JS/TS `server.tool("name", ..., async (...) => { ... })` and `app.post("/...", async (...) => { ... })`
    if matches!(
        lang,
        Language::TypeScript | Language::Tsx | Language::JavaScript | Language::Jsx
    ) && kind == "call_expression"
    {
        if let Some(callee_node) = node.child_by_field_name("function") {
            let callee = normalize_callee(node_text(callee_node, bytes));
            let reg_args_text = node
                .child_by_field_name("arguments")
                .map(|a| node_text(a, bytes))
                .unwrap_or("");
            if let Some(reg_kind) = classify_js_registration_call(&callee, reg_args_text) {
                if let Some(args_node) = node.child_by_field_name("arguments") {
                    let mut label = callee.clone();
                    let mut handler_fn: Option<Node<'_>> = None;
                    let mut cursor = args_node.walk();
                    for child in args_node.children(&mut cursor) {
                        if child.kind() == "string" && label == callee {
                            label = node_text(child, bytes)
                                .trim_matches(|c| c == '"' || c == '\'' || c == '`')
                                .to_string();
                        } else if matches!(
                            child.kind(),
                            "arrow_function" | "function_expression" | "function"
                        ) {
                            handler_fn = Some(child);
                        } else if child.kind() == "call_expression" {
                            // Support wrapped Express/Hono route handlers like `asyncRoute(async (req, res) => ...)`
                            if let Some(inner_args) = child.child_by_field_name("arguments") {
                                let mut inner_cur = inner_args.walk();
                                for inner_ch in inner_args.children(&mut inner_cur) {
                                    if matches!(
                                        inner_ch.kind(),
                                        "arrow_function" | "function_expression" | "function"
                                    ) {
                                        handler_fn = Some(inner_ch);
                                    }
                                }
                            }
                        } else if child.kind() == "object" && handler_fn.is_none() {
                            // Support `Bun.serve({ fetch(req) { ... } })` / `Deno.serve({ handler(req) { ... } })`
                            let mut obj_cur = child.walk();
                            for prop in child.children(&mut obj_cur) {
                                let pk = prop.kind();
                                if pk == "method_definition" {
                                    let mname = prop
                                        .child_by_field_name("name")
                                        .map(|n| node_text(n, bytes))
                                        .unwrap_or("");
                                    if matches!(mname, "fetch" | "handler" | "request") {
                                        handler_fn = Some(prop);
                                    }
                                } else if pk == "pair" {
                                    let ktxt = prop
                                        .child_by_field_name("key")
                                        .map(|n| node_text(n, bytes).trim_matches(|c| c == '"' || c == '\''))
                                        .unwrap_or("");
                                    if matches!(ktxt, "fetch" | "handler" | "request") {
                                        if let Some(v) = prop.child_by_field_name("value") {
                                            if matches!(
                                                v.kind(),
                                                "arrow_function" | "function_expression" | "function"
                                            ) {
                                                handler_fn = Some(v);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if let Some(fn_node) = handler_fn {
                        if label == callee {
                            if let Some(stem) = std::path::Path::new(rel_path)
                                .file_stem()
                                .and_then(|s| s.to_str())
                            {
                                label = stem.to_string();
                            }
                        }
                        covered_ranges.push((fn_node.start_byte(), fn_node.end_byte()));
                        let dec = vec![format!("{callee}({label})")];
                        let override_name = Some(format!("{callee}:{label}"));
                        let mut finfo = analyze_function_node(
                            fn_node,
                            &dec,
                            override_name,
                            bytes,
                            source,
                            rel_path,
                            lang,
                            imports_joined,
                            is_client_component,
                            is_server_action,
                            is_isolated_relay,
                            has_file_forge_wrapper,
                            catalog,
                            const_ctx,
                            local_findings,
                        );
                        if !finfo.entrypoints.contains(&reg_kind) {
                            finfo.entrypoints.push(reg_kind);
                        }
                        if reg_kind == EntrypointKind::AiTool && finfo.ai_tool_framework.is_none() {
                            finfo.ai_tool_framework = Some("MCP/TS Tool".to_string());
                        }
                        if reg_kind == EntrypointKind::HttpRoute
                            && (callee.ends_with(".get") || callee.ends_with(".head"))
                        {
                            finfo.is_read_only_http_get = true;
                        }
                        if !finfo.has_auth_guard
                            && contains_any_symbol(reg_args_text, &catalog.auth_guards.symbols)
                        {
                            finfo.has_auth_guard = true;
                        }
                        if !finfo.has_rate_limit_guard
                            && contains_any_symbol(reg_args_text, &catalog.rate_limit_guards.symbols)
                        {
                            finfo.has_rate_limit_guard = true;
                        }
                        finfo.entrypoint_label = format!("{callee} {label}");
                        functions.push(finfo);
                        return;
                    }
                }
            }
        }
    }

    // Named arrow/function expressions in JS/TS (`const handler = async (...) => {}`)
    if matches!(
        lang,
        Language::TypeScript | Language::Tsx | Language::JavaScript | Language::Jsx
    ) && kind == "variable_declarator"
    {
        if let (Some(name_node), Some(val_node)) = (
            node.child_by_field_name("name"),
            node.child_by_field_name("value"),
        ) {
            if matches!(
                val_node.kind(),
                "arrow_function" | "function_expression" | "function"
            ) {
                let name = node_text(name_node, bytes).to_string();
                covered_ranges.push((val_node.start_byte(), val_node.end_byte()));
                let finfo = analyze_function_node(
                    val_node,
                    &[],
                    Some(name),
                    bytes,
                    source,
                    rel_path,
                    lang,
                    imports_joined,
                    is_client_component,
                    is_server_action,
                    is_isolated_relay,
                    has_file_forge_wrapper,
                    catalog,
                    const_ctx,
                    local_findings,
                );
                functions.push(finfo);
                let mut c2 = val_node.walk();
                for child in val_node.children(&mut c2) {
                    extract_functions_recursive(
                        child,
                        bytes,
                        source,
                        rel_path,
                        lang,
                        imports_joined,
                        is_client_component,
                        is_server_action,
                        is_isolated_relay,
                        has_file_forge_wrapper,
                        catalog,
                        const_ctx,
                        functions,
                        local_findings,
                        covered_ranges,
                    );
                }
                return;
            }
        }
    }

    let is_fn = match lang {
        Language::Python => kind == "function_definition",
        Language::TypeScript | Language::Tsx | Language::JavaScript | Language::Jsx => {
            kind == "function_declaration" || kind == "method_definition"
        }
        Language::Rust => kind == "function_item",
        Language::Go => kind == "function_declaration" || kind == "method_declaration",
        _ => false,
    };

    if is_fn {
        // For Rust, gather preceding sibling attribute_item nodes
        let mut attrs = Vec::new();
        if lang == Language::Rust {
            let mut prev = node.prev_sibling();
            while let Some(sib) = prev {
                if sib.kind() == "attribute_item" {
                    attrs.push(node_text(sib, bytes).to_string());
                    prev = sib.prev_sibling();
                } else {
                    break;
                }
            }
        }
        covered_ranges.push((node.start_byte(), node.end_byte()));
        let finfo = analyze_function_node(
            node,
            &attrs,
            None,
            bytes,
            source,
            rel_path,
            lang,
            imports_joined,
            is_client_component,
            is_server_action,
            is_isolated_relay,
            has_file_forge_wrapper,
            catalog,
            const_ctx,
            local_findings,
        );
        functions.push(finfo);
        let mut c2 = node.walk();
        for child in node.children(&mut c2) {
            extract_functions_recursive(
                child,
                bytes,
                source,
                rel_path,
                lang,
                imports_joined,
                is_client_component,
                is_server_action,
                is_isolated_relay,
                has_file_forge_wrapper,
                catalog,
                const_ctx,
                functions,
                local_findings,
                covered_ranges,
            );
        }
        return;
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        extract_functions_recursive(
            child,
            bytes,
            source,
            rel_path,
            lang,
            imports_joined,
            is_client_component,
            is_server_action,
            is_isolated_relay,
            has_file_forge_wrapper,
            catalog,
            const_ctx,
            functions,
            local_findings,
            covered_ranges,
        );
    }
}

fn classify_js_registration_call(callee: &str, args_text: &str) -> Option<EntrypointKind> {
    let lower = callee.to_ascii_lowercase();
    if lower.ends_with(".tool")
        || lower.ends_with(".registertool")
        || lower == "tool"
        || lower.ends_with(".addtool")
    {
        return Some(EntrypointKind::AiTool);
    }
    if lower == "createserver"
        || lower.ends_with(".createserver")
        || lower == "bun.serve"
        || lower == "deno.serve"
        || lower.ends_with(".createsecureserver")
    {
        return Some(EntrypointKind::HttpRoute);
    }
    if lower.ends_with(".on") {
        let trimmed = args_text.trim_start_matches('(').trim_start();
        if trimmed.starts_with("\"request\"") || trimmed.starts_with("'request'") {
            return Some(EntrypointKind::HttpRoute);
        }
    }
    if let Some((recv, method)) = lower.rsplit_once('.') {
        if matches!(method, "post" | "put" | "patch" | "delete" | "get") {
            let trimmed_args = args_text.trim_start_matches('(').trim_start();
            let first_arg_is_route_path = trimmed_args.starts_with("\"/")
                || trimmed_args.starts_with("'/")
                || trimmed_args.starts_with("`/");
            let is_known_router = matches!(
                recv,
                "app" | "router" | "routes" | "server" | "fastify" | "hono" | "api"
            ) || ((recv.ends_with("router")
                || recv.ends_with("routes")
                || recv.ends_with("app"))
                && first_arg_is_route_path);
            if is_known_router {
                return Some(EntrypointKind::HttpRoute);
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn analyze_function_node(
    fn_node: Node<'_>,
    decorators: &[String],
    override_name: Option<String>,
    bytes: &[u8],
    source: &str,
    rel_path: &str,
    lang: Language,
    imports_joined: &str,
    is_client_component: bool,
    is_server_action: bool,
    is_isolated_relay: bool,
    has_file_forge_wrapper: bool,
    catalog: &SinkCatalog,
    const_ctx: &FileConstContext,
    local_findings: &mut Vec<Finding>,
) -> FunctionInfo {
    let name = override_name.unwrap_or_else(|| {
        fn_node
            .child_by_field_name("name")
            .map(|n| node_text(n, bytes).to_string())
            .unwrap_or_else(|| format!("<anon:{}>", fn_node.start_position().row + 1))
    });
    let start_line = fn_node.start_position().row + 1;
    let end_line = fn_node.end_position().row + 1;
    let body_text = node_text(fn_node, bytes);
    let params = extract_params(fn_node, bytes, lang);

    // Detect entrypoints from decorators, file path conventions, parameter types, and function name
    let (entrypoints, entrypoint_label, ai_tool_framework, is_read_only_http_get, is_auth_or_health_route) =
        detect_entrypoints(&name, decorators, &params, body_text, rel_path, lang, is_server_action);

    // Walk AST inside function for calls, env accesses, silent catches, float math, TOCTOU, injections
    let mut calls = Vec::new();
    let mut env_accesses = Vec::new();
    let mut device_accesses = Vec::new();

    walk_body_ast(
        fn_node,
        bytes,
        source,
        rel_path,
        lang,
        imports_joined,
        is_client_component,
        has_file_forge_wrapper,
        catalog,
        const_ctx,
        &name,
        false,
        true,
        &mut calls,
        &mut env_accesses,
        &mut device_accesses,
        local_findings,
    );

    let has_auth_guard = contains_any_symbol(body_text, &catalog.auth_guards.symbols)
        || decorators
            .iter()
            .any(|d| contains_any_symbol(d, &catalog.auth_guards.symbols));
    let has_tx_lock = contains_any_symbol(body_text, &catalog.transaction_locks.symbols);
    let has_idempotency_guard = contains_any_symbol(body_text, &catalog.idempotency_guards.symbols);
    let has_rollback_guard = detect_rollback_guard(body_text);
    let has_tenant_scope_guard = detect_tenant_scope_guard(body_text);
    let has_rate_limit_guard = contains_any_symbol(body_text, &catalog.rate_limit_guards.symbols)
        || decorators
            .iter()
            .any(|d| contains_any_symbol(d, &catalog.rate_limit_guards.symbols));
    let has_forge_wrapper =
        has_file_forge_wrapper || contains_any_symbol(body_text, &catalog.verified_wrappers.symbols);
    let has_numeric_clamp = detect_numeric_clamp(body_text);

    // Check indirect prompt-to-tool taint (SDK calls AND raw HTTP AI API calls)
    let has_inline_tools_schema = (body_text.contains("tools:")
        || body_text.contains("\"tools\"")
        || body_text.contains("tools="))
        && (body_text.contains("\"function\"")
            || body_text.contains("'function'")
            || body_text.contains("input_schema")
            || body_text.contains("function_declarations"));
    let has_llm_tool_binding = calls.iter().any(|c| {
        let low = c.callee.to_ascii_lowercase();
        let is_llm = low.contains("completions.create")
            || low.contains("messages.create")
            || low.contains("responses.create")
            || low.contains("generatetext")
            || low.contains("streamtext")
            || low.contains("bind_tools")
            || low.ends_with("agent")
            || c.sink_match
                .as_ref()
                .is_some_and(|m| m.category == SinkCategory::PaidLlmApi);
        is_llm
            && (c.args_text.contains("tools=")
                || c.args_text.contains("tools:")
                || c.args_text.contains("\"tools\"")
                || c.args_text.contains("functions=")
                || low.contains("bind_tools")
                || has_inline_tools_schema)
    });
    let has_external_untrusted_input = detect_external_untrusted_input(body_text, &params);

    if has_llm_tool_binding && has_external_untrusted_input && !has_forge_wrapper {
        let line = calls
            .iter()
            .find(|c| {
                c.args_text.contains("tools=")
                    || c.args_text.contains("tools:")
                    || c.callee.to_ascii_lowercase().contains("bind_tools")
            })
            .map(|c| c.line)
            .unwrap_or(start_line);
        let (matched_code, snippet) = extract_snippet(source, line);
        local_findings.push(Finding {
            rule_id: "AI_PROMPT_TO_TOOL_TAINT".to_string(),
            title: format!(
                "Untrusted external input reaches tool-enabled LLM call in `{name}`"
            ),
            severity: Severity::Critical,
            domain: DomainPack::AiMcpAgent,
            file: rel_path.to_string(),
            line,
            matched_code,
            snippet,
            attack_vector: "Indirect prompt injection embedded in untrusted external data (HTTP body, email, webpage, issue, or scraped content) can hijack the model into invoking attached tools with attacker-controlled arguments.".to_string(),
            rationale: format!(
                "Function `{name}` ingests external/user content and passes `tools` to an LLM API without Forge airlock mediation."
            ),
            remediation: "Separate untrusted data retrieval from privileged tool execution, validate tool intents through a Forge airlock kernel, and enforce hard numeric/resource bounds outside the LLM.".to_string(),
            call_chain: vec![format!("{name} ({rel_path}:{line})")],
            sink_category: Some(SinkCategory::PaidLlmApi),
            loopback_only: false,
        });
    }

    // Check TOCTOU Read-Modify-Write race inside function
    check_toctou_race(
        fn_node,
        &name,
        body_text,
        &calls,
        has_tx_lock,
        has_forge_wrapper,
        source,
        rel_path,
        local_findings,
    );

    // Check Float math on money / dosages inside non-UI backend code
    if !is_client_component {
        check_float_money_dosage(fn_node, bytes, source, rel_path, lang, local_findings);
    }

    // Key & Process Isolation audit: untrusted route/AI surface directly reading high-privilege secrets or /dev/tty*
    let is_untrusted_surface = !is_isolated_relay
        && (!entrypoints.is_empty()
            || is_client_component
            || rel_path.to_ascii_lowercase().contains("/api/")
            || rel_path.to_ascii_lowercase().contains("route.")
            || rel_path.to_ascii_lowercase().contains("agent")
            || rel_path.to_ascii_lowercase().contains("mcp"));

    if is_untrusted_surface && !has_forge_wrapper {
        for env_acc in &env_accesses {
            if catalog
                .secrets
                .high_privilege_env
                .iter()
                .any(|s| s == &env_acc.var_name)
            {
                let (matched_code, snippet) = extract_snippet(source, env_acc.line);
                local_findings.push(Finding {
                    rule_id: "KEY_ISOLATION_VIOLATION".to_string(),
                    title: format!(
                        "Untrusted surface `{name}` directly reads `{}` in-process",
                        env_acc.var_name
                    ),
                    severity: Severity::High,
                    domain: if env_acc.var_name.contains("STRIPE")
                        || env_acc.var_name.contains("TWILIO")
                        || env_acc.var_name.contains("PLAID")
                    {
                        DomainPack::CommerceLedger
                    } else {
                        DomainPack::WebAuthSupabase
                    },
                    file: rel_path.to_string(),
                    line: env_acc.line,
                    matched_code,
                    snippet,
                    attack_vector: format!(
                        "Holding `{}` in the same process memory as web routes or AI agents allows any SSRF, template injection, prompt injection, or dependency compromise to exfiltrate the secret and bypass all business-logic invariants.",
                        env_acc.var_name
                    ),
                    rationale: format!(
                        "Function `{name}` on an untrusted application/AI surface reads `{}` directly instead of delegating to an isolated forge-relay sidecar.",
                        env_acc.var_name
                    ),
                    remediation: format!(
                        "Remove `{}` from the web/AI process environment; keep the secret exclusively inside `forge-relay` and require signed Forge batons before executing privileged actions.",
                        env_acc.var_name
                    ),
                    call_chain: vec![format!("{name} ({rel_path}:{})", env_acc.line)],
                    sink_category: None,
                    loopback_only: false,
                });
            }
        }
    }

    if !is_isolated_relay && !has_forge_wrapper {
        for (line, dev_path) in &device_accesses {
            let (matched_code, snippet) = extract_snippet(source, *line);
            local_findings.push(Finding {
                rule_id: "KEY_ISOLATION_HARDWARE_DEV".to_string(),
                title: format!(
                    "Direct raw hardware device access `{dev_path}` in `{name}` without Forge airlock"
                ),
                severity: Severity::High,
                domain: DomainPack::CyberPhysicalHardware,
                file: rel_path.to_string(),
                line: *line,
                matched_code,
                snippet,
                attack_vector: format!(
                    "Opening `{dev_path}` directly from application/agent code lets buggy logic or compromised prompts issue unverified physical actuator commands without hardware-enforced safety envelopes."
                ),
                rationale: format!(
                    "Code references raw device path `{dev_path}` outside an isolated forge-relay/actuator sidecar."
                ),
                remediation: "Isolate serial/CAN/GPIO device ownership inside a verified forge-relay process gated by a formally verified safety kernel.".to_string(),
                call_chain: vec![format!("{name} ({rel_path}:{line})")],
                sink_category: Some(SinkCategory::HardwareActuator),
                loopback_only: false,
            });
        }
    }

    // Check AI/LLM output-to-sink taint, unvalidated structured output, and SSRF
    crate::ai_ssrf::analyze_ai_and_ssrf(
        fn_node,
        &name,
        body_text,
        &params,
        &entrypoints,
        &calls,
        has_forge_wrapper,
        is_client_component,
        source,
        rel_path,
        lang,
        bytes,
        local_findings,
    );

    // Check reliability patterns (Check -> Slow-Await -> Write, ON CONFLICT blind dup, unbounded LLM prompt, verify throws)
    let reliability = crate::reliability::analyze_function_reliability(
        fn_node,
        &name,
        body_text,
        &calls,
        has_tx_lock,
        has_forge_wrapper,
        source,
        rel_path,
        lang,
        bytes,
        local_findings,
    );

    // Check missing HTTP timeout inside function (server-side only)
    if !is_client_component {
        check_missing_http_timeouts(&calls, body_text, source, rel_path, lang, local_findings);
    }

    FunctionInfo {
        name,
        start_line,
        end_line,
        params,
        entrypoints,
        entrypoint_label,
        ai_tool_framework,
        calls,
        env_accesses,
        has_auth_guard,
        has_tx_lock,
        has_idempotency_guard,
        has_rollback_guard,
        has_tenant_scope_guard,
        has_rate_limit_guard,
        has_forge_wrapper,
        has_numeric_clamp,
        has_llm_tool_binding,
        has_external_untrusted_input,
        is_read_only_http_get,
        is_auth_or_health_route,
        reliability,
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_module_scope(
    root: Node<'_>,
    bytes: &[u8],
    source: &str,
    rel_path: &str,
    lang: Language,
    imports_joined: &str,
    is_client_component: bool,
    is_isolated_relay: bool,
    has_file_forge_wrapper: bool,
    catalog: &SinkCatalog,
    const_ctx: &FileConstContext,
    covered_ranges: &[(usize, usize)],
    local_findings: &mut Vec<Finding>,
) -> FunctionInfo {
    let mut calls = Vec::new();
    let mut env_accesses = Vec::new();
    let mut device_accesses = Vec::new();

    walk_module_outside_functions(
        root,
        bytes,
        source,
        rel_path,
        lang,
        imports_joined,
        is_client_component,
        has_file_forge_wrapper,
        catalog,
        const_ctx,
        covered_ranges,
        &mut calls,
        &mut env_accesses,
        &mut device_accesses,
        local_findings,
    );

    if !is_isolated_relay && !has_file_forge_wrapper {
        let lower_path = rel_path.to_ascii_lowercase();
        let is_route_or_ai = lower_path.contains("/api/")
            || lower_path.contains("route.")
            || lower_path.contains("agent")
            || lower_path.contains("mcp");
        if is_route_or_ai {
            for env_acc in &env_accesses {
                if catalog
                    .secrets
                    .high_privilege_env
                    .iter()
                    .any(|s| s == &env_acc.var_name)
                {
                    let (matched_code, snippet) = extract_snippet(source, env_acc.line);
                    local_findings.push(Finding {
                        rule_id: "KEY_ISOLATION_VIOLATION".to_string(),
                        title: format!(
                            "Untrusted module `{rel_path}` directly reads `{}` at module scope",
                            env_acc.var_name
                        ),
                        severity: Severity::High,
                        domain: if env_acc.var_name.contains("STRIPE")
                            || env_acc.var_name.contains("TWILIO")
                        {
                            DomainPack::CommerceLedger
                        } else {
                            DomainPack::WebAuthSupabase
                        },
                        file: rel_path.to_string(),
                        line: env_acc.line,
                        matched_code,
                        snippet,
                        attack_vector: format!(
                            "Loading `{}` directly in a web/API/AI module exposes live credentials to in-process memory compromise and bypasses airlock mediation.",
                            env_acc.var_name
                        ),
                        rationale: format!(
                            "Module-level code on an untrusted web/AI surface accesses `{}`.",
                            env_acc.var_name
                        ),
                        remediation: format!(
                            "Move `{}` into an isolated `forge-relay` sidecar and invoke privileged actions via signed Forge batons.",
                            env_acc.var_name
                        ),
                        call_chain: vec![format!("<module> ({rel_path}:{})", env_acc.line)],
                        sink_category: None,
                        loopback_only: false,
                    });
                }
            }
        }
    }

    if !is_client_component {
        check_missing_http_timeouts(&calls, source, source, rel_path, lang, local_findings);
    }

    FunctionInfo {
        name: "<module>".to_string(),
        start_line: 1,
        end_line: source.lines().count().max(1),
        params: Vec::new(),
        entrypoints: Vec::new(),
        entrypoint_label: String::new(),
        ai_tool_framework: None,
        calls,
        env_accesses,
        has_auth_guard: contains_any_symbol(source, &catalog.auth_guards.symbols),
        has_tx_lock: contains_any_symbol(source, &catalog.transaction_locks.symbols),
        has_idempotency_guard: contains_any_symbol(source, &catalog.idempotency_guards.symbols),
        has_rollback_guard: detect_rollback_guard(source),
        has_tenant_scope_guard: detect_tenant_scope_guard(source),
        has_rate_limit_guard: contains_any_symbol(source, &catalog.rate_limit_guards.symbols),
        has_forge_wrapper: has_file_forge_wrapper,
        has_numeric_clamp: false,
        has_llm_tool_binding: false,
        has_external_untrusted_input: false,
        is_read_only_http_get: false,
        is_auth_or_health_route: false,
        reliability: Default::default(),
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_module_outside_functions(
    node: Node<'_>,
    bytes: &[u8],
    source: &str,
    rel_path: &str,
    lang: Language,
    imports_joined: &str,
    is_client_component: bool,
    has_file_forge_wrapper: bool,
    catalog: &SinkCatalog,
    const_ctx: &FileConstContext,
    covered_ranges: &[(usize, usize)],
    calls: &mut Vec<CallSite>,
    env_accesses: &mut Vec<EnvAccess>,
    device_accesses: &mut Vec<(usize, String)>,
    local_findings: &mut Vec<Finding>,
) {
    let sb = node.start_byte();
    let eb = node.end_byte();
    if covered_ranges
        .iter()
        .any(|&(cs, ce)| sb >= cs && eb <= ce)
    {
        return;
    }

    inspect_ast_node(
        node,
        bytes,
        source,
        rel_path,
        lang,
        imports_joined,
        is_client_component,
        has_file_forge_wrapper,
        catalog,
        const_ctx,
        "<module>",
        false,
        calls,
        env_accesses,
        device_accesses,
        local_findings,
    );

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_module_outside_functions(
            child,
            bytes,
            source,
            rel_path,
            lang,
            imports_joined,
            is_client_component,
            has_file_forge_wrapper,
            catalog,
            const_ctx,
            covered_ranges,
            calls,
            env_accesses,
            device_accesses,
            local_findings,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_body_ast(
    node: Node<'_>,
    bytes: &[u8],
    source: &str,
    rel_path: &str,
    lang: Language,
    imports_joined: &str,
    is_client_component: bool,
    has_file_forge_wrapper: bool,
    catalog: &SinkCatalog,
    const_ctx: &FileConstContext,
    current_fn_name: &str,
    in_silent_try: bool,
    is_root: bool,
    calls: &mut Vec<CallSite>,
    env_accesses: &mut Vec<EnvAccess>,
    device_accesses: &mut Vec<(usize, String)>,
    local_findings: &mut Vec<Finding>,
) {
    let kind = node.kind();

    // Stop at nested function boundaries so inner tools/routes are owned exclusively by their own FunctionInfo
    if !is_root {
        let is_nested_fn = match lang {
            Language::Python => kind == "function_definition" || kind == "decorated_definition",
            Language::TypeScript | Language::Tsx | Language::JavaScript | Language::Jsx => {
                kind == "function_declaration" || kind == "method_definition"
            }
            Language::Rust => kind == "function_item",
            Language::Go => kind == "function_declaration" || kind == "method_declaration",
            _ => false,
        };
        if is_nested_fn {
            return;
        }
        if matches!(
            lang,
            Language::TypeScript | Language::Tsx | Language::JavaScript | Language::Jsx
        ) && kind == "call_expression"
        {
            if let Some(callee_node) = node.child_by_field_name("function") {
                let callee = normalize_callee(node_text(callee_node, bytes));
                let reg_args = node
                    .child_by_field_name("arguments")
                    .map(|a| node_text(a, bytes))
                    .unwrap_or("");
                if classify_js_registration_call(&callee, reg_args).is_some() {
                    return;
                }
            }
        }
    }

    // Detect `try ... except/catch` with silent handler so we only flag swallowing when a real sink runs inside!
    if kind == "try_statement" {
        let silent_catch_line = find_silent_catch_line(node, bytes, lang);
        let try_child_silent = in_silent_try || silent_catch_line.is_some();
        let before_calls = calls.len();

        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            let ck = child.kind();
            let is_handler = ck == "except_clause" || ck == "catch_clause";
            walk_body_ast(
                child,
                bytes,
                source,
                rel_path,
                lang,
                imports_joined,
                is_client_component,
                has_file_forge_wrapper,
                catalog,
                const_ctx,
                current_fn_name,
                if is_handler { in_silent_try } else { try_child_silent },
                false,
                calls,
                env_accesses,
                device_accesses,
                local_findings,
            );
        }

        if let Some(catch_line) = silent_catch_line {
            let swallowed_sink = calls[before_calls..].iter().find(|c| {
                !is_cleanup_or_rollback_call(&c.callee, &c.args_text)
                    && c.sink_match.as_ref().is_some_and(|s| {
                        matches!(
                            s.category,
                            SinkCategory::Payment
                                | SinkCategory::DbMutation
                                | SinkCategory::OutboundComms
                                | SinkCategory::HardwareActuator
                        )
                    })
            });
            if let Some(sink_call) = swallowed_sink {
                let (matched_code, snippet) = extract_snippet(source, catch_line);
                local_findings.push(Finding {
                    rule_id: "SILENT_ERROR_SWALLOW".to_string(),
                    title: format!(
                        "Silent exception swallowing around critical sink `{}`",
                        sink_call.callee
                    ),
                    severity: Severity::High,
                    domain: sink_call
                        .sink_match
                        .as_ref()
                        .map(|m| m.domain)
                        .unwrap_or(DomainPack::WebAuthSupabase),
                    file: rel_path.to_string(),
                    line: catch_line,
                    matched_code,
                    snippet,
                    attack_vector: format!(
                        "Swallowing exceptions after invoking `{}` silently hides failed charges, partial DB writes, or rejected actuator commands, causing ledger drift or orphaned holds.",
                        sink_call.callee
                    ),
                    rationale: format!(
                        "Empty/pass error handler at line {catch_line} wraps critical sink `{}` (line {}).",
                        sink_call.callee, sink_call.line
                    ),
                    remediation: "Propagate the error, trigger compensating rollback/saga abort, or emit a structured failure with retry/dead-letter handling.".to_string(),
                    call_chain: vec![format!("{} ({rel_path}:{})", sink_call.callee, sink_call.line)],
                    sink_category: sink_call.sink_match.as_ref().map(|m| m.category),
                    loopback_only: false,
                });
            }
        }
        return;
    }

    inspect_ast_node(
        node,
        bytes,
        source,
        rel_path,
        lang,
        imports_joined,
        is_client_component,
        has_file_forge_wrapper,
        catalog,
        const_ctx,
        current_fn_name,
        in_silent_try,
        calls,
        env_accesses,
        device_accesses,
        local_findings,
    );

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_body_ast(
            child,
            bytes,
            source,
            rel_path,
            lang,
            imports_joined,
            is_client_component,
            has_file_forge_wrapper,
            catalog,
            const_ctx,
            current_fn_name,
            in_silent_try,
            false,
            calls,
            env_accesses,
            device_accesses,
            local_findings,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn inspect_ast_node(
    node: Node<'_>,
    bytes: &[u8],
    source: &str,
    rel_path: &str,
    lang: Language,
    imports_joined: &str,
    is_client_component: bool,
    _has_file_forge_wrapper: bool,
    catalog: &SinkCatalog,
    const_ctx: &FileConstContext,
    current_fn_name: &str,
    in_silent_try: bool,
    calls: &mut Vec<CallSite>,
    env_accesses: &mut Vec<EnvAccess>,
    device_accesses: &mut Vec<(usize, String)>,
    local_findings: &mut Vec<Finding>,
) {
    let kind = node.kind();

    // 1. Env var reads (`process.env.X`, `os.environ["X"]`, `os.getenv("X")`, `env::var("X")`, `os.Getenv("X")`)
    if let Some(env_acc) = extract_env_access(node, bytes, lang) {
        env_accesses.push(env_acc);
    }

    // 2. Call expressions (`call`, `call_expression`, `new_expression`, Rust `macro_invocation`)
    let is_call = match lang {
        Language::Python => kind == "call",
        Language::TypeScript | Language::Tsx | Language::JavaScript | Language::Jsx => {
            kind == "call_expression" || kind == "new_expression"
        }
        Language::Rust => kind == "call_expression" || kind == "macro_invocation",
        Language::Go => kind == "call_expression",
        _ => false,
    };

    if !is_call {
        return;
    }

    let line = node.start_position().row + 1;
    let raw_callee = if kind == "new_expression" {
        node.child_by_field_name("constructor")
            .map(|n| format!("new {}", normalize_callee(node_text(n, bytes))))
            .unwrap_or_default()
    } else if kind == "macro_invocation" {
        node.child_by_field_name("macro")
            .map(|n| format!("{}!", normalize_callee(node_text(n, bytes))))
            .unwrap_or_default()
    } else {
        node.child_by_field_name("function")
            .map(|n| normalize_callee(node_text(n, bytes)))
            .unwrap_or_default()
    };

    if raw_callee.is_empty() {
        return;
    }

    let args_node = node.child_by_field_name("arguments");
    let args_text = args_node
        .map(|a| node_text(a, bytes).to_string())
        .unwrap_or_else(|| node_text(node, bytes).to_string());

    let (has_dynamic_arg, is_first_arg_literal) = inspect_call_args(args_node, bytes, lang);

    // Detect JS promise `.catch(() => {})` around a critical sink chain (exempting rollback/cleanup)
    if matches!(
        lang,
        Language::TypeScript | Language::Tsx | Language::JavaScript | Language::Jsx
    ) && raw_callee.ends_with(".catch")
        && is_noop_js_catch(&args_text)
    {
        let full_text = node_text(node, bytes);
        if !is_cleanup_or_rollback_call(&raw_callee, full_text)
            && classify_sink_call(
                full_text,
                full_text,
                full_text,
                false,
                true,
                lang,
                imports_joined,
                source,
                catalog,
                const_ctx,
                current_fn_name,
            )
            .is_some()
        {
            let (matched_code, snippet) = extract_snippet(source, line);
            local_findings.push(Finding {
                rule_id: "SILENT_ERROR_SWALLOW".to_string(),
                title: "Silent `.catch(() => {})` swallows failure on critical sink promise".to_string(),
                severity: Severity::High,
                domain: DomainPack::WebAuthSupabase,
                file: rel_path.to_string(),
                line,
                matched_code,
                snippet,
                attack_vector: "Ignoring rejected promises on payment, database, or comms calls hides partial failures and breaks transactional invariants.".to_string(),
                rationale: "Promise chain terminates in a no-op `.catch(() => {})` handler.".to_string(),
                remediation: "Handle the rejection explicitly, log with correlation ID, and execute rollback/compensation.".to_string(),
                call_chain: vec![format!(".catch ({rel_path}:{line})")],
                sink_category: None,
                loopback_only: false,
            });
        }
    }

    // Detect JS Supabase `createBucket(..., { public: true })`
    if raw_callee.ends_with("createBucket") && args_text.contains("public") && args_text.contains("true")
    {
        let (matched_code, snippet) = extract_snippet(source, line);
        local_findings.push(Finding {
            rule_id: "PUBLIC_STORAGE_BUCKET".to_string(),
            title: "Supabase storage bucket created with `public: true`".to_string(),
            severity: Severity::High,
            domain: DomainPack::WebAuthSupabase,
            file: rel_path.to_string(),
            line,
            matched_code,
            snippet,
            attack_vector: "Public storage buckets expose uploaded files to unauthenticated direct URL downloads.".to_string(),
            rationale: "`createBucket` sets `public: true`.".to_string(),
            remediation: "Create private buckets (`public: false`) and serve authorized files with short-lived signed URLs.".to_string(),
            call_chain: vec![format!("{raw_callee} ({rel_path}:{line})")],
            sink_category: Some(SinkCategory::DbMutation),
            loopback_only: false,
        });
    }

    // High-precision raw hardware device opening check (only on actual open/connect/serial/CAN calls, never `--help` or `glob`!)
    let clow_dev = raw_callee.to_ascii_lowercase();
    let is_dev_open = clow_dev == "open"
        || clow_dev == "os.open"
        || clow_dev.ends_with(".serial")
        || clow_dev == "serial"
        || clow_dev.ends_with("mavlink_connection")
        || clow_dev.ends_with("can.bus")
        || clow_dev.ends_with("file::open")
        || clow_dev.ends_with("serialport");
    if is_dev_open {
        for dev in &catalog.secrets.device_paths {
            if args_text.contains(dev) {
                device_accesses.push((line, dev.clone()));
                break;
            }
        }
    }

    let first_arg_node = extract_first_arg_node(args_node);
    let first_arg_text = first_arg_node
        .map(|n| node_text(n, bytes))
        .unwrap_or(&args_text);

    // Classify critical sink
    let sink_match = classify_sink_call(
        &raw_callee,
        &args_text,
        first_arg_text,
        is_first_arg_literal,
        has_dynamic_arg,
        lang,
        imports_joined,
        source,
        catalog,
        const_ctx,
        current_fn_name,
    );

    // Classic injections & dynamic escape checks (AST-verified, zero comment noise)
    check_injection_call(
        &raw_callee,
        &args_text,
        args_node,
        first_arg_node,
        bytes,
        has_dynamic_arg,
        is_first_arg_literal,
        line,
        source,
        rel_path,
        lang,
        is_client_component,
        const_ctx,
        current_fn_name,
        local_findings,
    );

    calls.push(CallSite {
        callee: raw_callee,
        line,
        args_text,
        has_dynamic_arg,
        is_first_arg_literal,
        sink_match,
        inside_silent_catch: in_silent_try,
    });
}

fn normalize_callee(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_await = trimmed
        .strip_prefix("await ")
        .or_else(|| trimmed.strip_prefix("await\t"))
        .or_else(|| trimmed.strip_prefix("await\n"))
        .unwrap_or(trimmed);
    // Also strip TypeScript generic type arguments `<VersionRow>` from callee names
    let no_ws: String = without_await.split_whitespace().collect::<Vec<_>>().join("");
    if let Some(lt) = no_ws.find('<') {
        if no_ws.ends_with('>') {
            return no_ws[..lt].to_string();
        }
    }
    no_ws
}

fn extract_params(fn_node: Node<'_>, bytes: &[u8], lang: Language) -> Vec<ParamInfo> {
    let mut out = Vec::new();
    let params_node = fn_node
        .child_by_field_name("parameters")
        .or_else(|| fn_node.child_by_field_name("parameter"));
    let Some(pnode) = params_node else {
        return out;
    };
    let mut cursor = pnode.walk();
    for child in pnode.children(&mut cursor) {
        let kind = child.kind();
        let text = node_text(child, bytes).trim();
        if text.is_empty()
            || text == "("
            || text == ")"
            || text == ","
            || text == "self"
            || text == "cls"
            || text == "&self"
            || text == "&mut self"
        {
            continue;
        }
        let (name, type_hint) = match lang {
            Language::Python => {
                if kind == "typed_parameter" || kind == "typed_default_parameter" {
                    let parts: Vec<&str> = text.splitn(2, ':').collect();
                    let pname = parts[0].trim().trim_start_matches('*').to_string();
                    let ptype = parts
                        .get(1)
                        .map(|s| s.split('=').next().unwrap_or("").trim().to_string())
                        .unwrap_or_default();
                    (pname, ptype)
                } else {
                    let pname = text
                        .split('=')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .trim_start_matches('*')
                        .to_string();
                    (pname, String::new())
                }
            }
            Language::TypeScript | Language::Tsx | Language::JavaScript | Language::Jsx => {
                let parts: Vec<&str> = text.splitn(2, ':').collect();
                let pname = parts[0]
                    .split('=')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .trim_end_matches('?')
                    .to_string();
                let ptype = parts
                    .get(1)
                    .map(|s| s.split('=').next().unwrap_or("").trim().to_string())
                    .unwrap_or_default();
                (pname, ptype)
            }
            Language::Rust => {
                let parts: Vec<&str> = text.splitn(2, ':').collect();
                (
                    parts[0].trim().trim_start_matches("mut ").to_string(),
                    parts.get(1).map(|s| s.trim().to_string()).unwrap_or_default(),
                )
            }
            Language::Go => {
                let parts: Vec<&str> = text.split_whitespace().collect();
                if parts.len() >= 2 {
                    (parts[0].to_string(), parts[1..].join(" "))
                } else {
                    (text.to_string(), String::new())
                }
            }
            _ => (text.to_string(), String::new()),
        };
        if !name.is_empty() && name != "self" && name != "cls" && !name.starts_with('{') {
            out.push(ParamInfo { name, type_hint });
        }
    }
    out
}

fn detect_entrypoints(
    name: &str,
    decorators: &[String],
    params: &[ParamInfo],
    body_text: &str,
    rel_path: &str,
    lang: Language,
    is_server_action: bool,
) -> (Vec<EntrypointKind>, String, Option<String>, bool, bool) {
    let mut kinds = Vec::new();
    let mut label = String::new();
    let mut ai_framework: Option<String> = None;
    let mut is_read_only_get = false;

    let lower_path = rel_path.to_ascii_lowercase();
    let lower_name = name.to_ascii_lowercase();

    let is_auth_or_health = lower_path.contains("/auth/")
        || lower_path.contains("login")
        || lower_path.contains("signup")
        || lower_path.contains("sign-in")
        || lower_path.contains("sign-up")
        || lower_path.contains("signin")
        || lower_path.contains("callback")
        || lower_path.contains("health")
        || lower_name.contains("login")
        || lower_name.contains("signup")
        || lower_name.contains("signin")
        || lower_name.contains("register")
        || lower_name.contains("health")
        || lower_name.contains("ping")
        || lower_name.contains("oauth");

    // Decorator-based detection (Python & Rust)
    for dec in decorators {
        let dlow = dec.to_ascii_lowercase();
        if dlow.contains(".tool")
            || dlow == "@tool"
            || dlow.starts_with("@tool(")
            || dlow.contains("function_tool")
            || dlow.contains("beta_tool")
            || dlow.contains("#[tool")
        {
            if !kinds.contains(&EntrypointKind::AiTool) {
                kinds.push(EntrypointKind::AiTool);
            }
            label = dec.trim().to_string();
            ai_framework = Some(if dlow.contains("mcp") {
                "FastMCP / MCP".to_string()
            } else if dlow.contains("function_tool") {
                "OpenAI Agents SDK".to_string()
            } else {
                "LangChain / AI Tool".to_string()
            });
        }
        if dlow.contains(".post(")
            || dlow.contains(".put(")
            || dlow.contains(".patch(")
            || dlow.contains(".delete(")
            || dlow.contains(".route(")
            || dlow.contains("#[post(")
            || dlow.contains("#[put(")
            || dlow.contains("#[delete(")
        {
            if !kinds.contains(&EntrypointKind::HttpRoute) {
                kinds.push(EntrypointKind::HttpRoute);
            }
            if label.is_empty() {
                label = dec.trim().to_string();
            }
        } else if dlow.contains(".get(") || dlow.contains("#[get(") {
            if !kinds.contains(&EntrypointKind::HttpRoute) {
                kinds.push(EntrypointKind::HttpRoute);
            }
            is_read_only_get = true;
            if label.is_empty() {
                label = dec.trim().to_string();
            }
        }
        if dlow.contains("celery")
            || dlow.contains("shared_task")
            || dlow.contains(".task")
            || dlow.contains("cron")
            || dlow.contains("scheduled")
        {
            if !kinds.contains(&EntrypointKind::CronWorker) {
                kinds.push(EntrypointKind::CronWorker);
            }
            if label.is_empty() {
                label = dec.trim().to_string();
            }
        }
    }

    // Next.js App Router / Pages API Router / Server Actions
    if matches!(
        lang,
        Language::TypeScript | Language::Tsx | Language::JavaScript | Language::Jsx
    ) {
        if lower_path.contains("/api/") && lower_path.contains("route.") {
            if matches!(name, "POST" | "PUT" | "PATCH" | "DELETE") {
                if !kinds.contains(&EntrypointKind::HttpRoute) {
                    kinds.push(EntrypointKind::HttpRoute);
                }
                label = format!("{name} {rel_path}");
            } else if name == "GET" {
                if !kinds.contains(&EntrypointKind::HttpRoute) {
                    kinds.push(EntrypointKind::HttpRoute);
                }
                is_read_only_get = true;
                label = format!("GET {rel_path}");
            }
        } else if lower_path.contains("pages/api/") && (lower_name == "handler" || lower_name == "default") {
            if !kinds.contains(&EntrypointKind::HttpRoute) {
                kinds.push(EntrypointKind::HttpRoute);
            }
            label = format!("API {rel_path}");
        } else if is_server_action && !lower_name.starts_with('_') {
            if !kinds.contains(&EntrypointKind::HttpRoute) {
                kinds.push(EntrypointKind::HttpRoute);
            }
            label = format!("ServerAction {name}");
        } else {
            // Raw node:http / Bun / Deno / custom router handlers:
            // (req: IncomingMessage, res: ServerResponse) OR req.url / pathname.startsWith("/v1/...") dispatch
            let has_http_param_types = params.iter().any(|p| {
                let th = p.type_hint.to_ascii_lowercase();
                th.contains("incomingmessage")
                    || th.contains("serverresponse")
                    || th.contains("http2serverrequest")
                    || th.contains("nextrequest")
            });
            let has_req_res_names = params
                .iter()
                .any(|p| matches!(p.name.as_str(), "req" | "request"))
                && params
                    .iter()
                    .any(|p| matches!(p.name.as_str(), "res" | "response" | "reply"));
            let dispatches_http_routes = body_text.contains("req.url")
                || body_text.contains("request.url")
                || body_text.contains("url.pathname")
                || body_text.contains("pathname.startsWith")
                || (body_text.contains("req.method") && body_text.contains("/v1/"));
            let returns_http_handler = (body_text.contains("IncomingMessage")
                && body_text.contains("ServerResponse"))
                && dispatches_http_routes;
            if has_http_param_types || (has_req_res_names && dispatches_http_routes) || returns_http_handler {
                if !kinds.contains(&EntrypointKind::HttpRoute) {
                    kinds.push(EntrypointKind::HttpRoute);
                }
                if label.is_empty() {
                    label = format!("HTTP {name} ({rel_path})");
                }
            }
        }
    }

    // Raw OpenAI / Anthropic / Gemini tool-call dispatchers (no LangChain/MCP decorator required)
    let is_named_tool_dispatcher = matches!(
        lower_name.as_str(),
        "executetool"
            | "execute_tool"
            | "runtool"
            | "run_tool"
            | "dispatchtool"
            | "dispatch_tool"
            | "handletoolcall"
            | "handle_tool_call"
            | "handletooluse"
            | "handle_tool_use"
            | "invoketool"
            | "invoke_tool"
            | "calltool"
            | "call_tool"
            | "runtoolcall"
            | "run_tool_call"
    ) && !params.is_empty();
    let dispatches_raw_llm_tool_payload = (body_text.contains("tool_use")
        || body_text.contains("tool_calls")
        || body_text.contains("toolCalls")
        || body_text.contains("function_call")
        || body_text.contains("functionCall"))
        && (body_text.contains(".name") || body_text.contains("[\"name\"]") || body_text.contains("['name']"))
        && (body_text.contains("switch")
            || body_text.contains("case ")
            || body_text.contains("match ")
            || body_text.contains("=== \"")
            || body_text.contains("== \"")
            || body_text.contains("=== '")
            || body_text.contains("== '"));
    if (is_named_tool_dispatcher || dispatches_raw_llm_tool_payload)
        && !kinds.contains(&EntrypointKind::AiTool)
    {
        kinds.push(EntrypointKind::AiTool);
        if ai_framework.is_none() {
            ai_framework = Some("Raw LLM Tool Dispatch".to_string());
        }
        if label.is_empty() {
            label = format!("LLM Tool Dispatch {name}");
        }
    }

    // Webhook / Queue consumer detection
    if lower_path.contains("webhook")
        || lower_name.contains("webhook")
        || lower_name.contains("stripe_hook")
        || lower_name.contains("twilio_hook")
        || lower_name.contains("handle_sqs")
        || lower_name.contains("consume_kafka")
        || lower_name.contains("process_event")
    {
        if !kinds.contains(&EntrypointKind::Webhook) {
            kinds.push(EntrypointKind::Webhook);
        }
        if label.is_empty() {
            label = format!("Webhook {name}");
        }
    }

    (kinds, label, ai_framework, is_read_only_get, is_auth_or_health)
}

fn extract_env_access(node: Node<'_>, bytes: &[u8], lang: Language) -> Option<EnvAccess> {
    let kind = node.kind();
    let line = node.start_position().row + 1;
    match lang {
        Language::TypeScript | Language::Tsx | Language::JavaScript | Language::Jsx
            if kind == "member_expression" =>
        {
            let txt = node_text(node, bytes);
            if let Some(rest) = txt.strip_prefix("process.env.") {
                if rest.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && !rest.is_empty() {
                    return Some(EnvAccess {
                        var_name: rest.to_string(),
                        line,
                    });
                }
            }
        }
        Language::Python => {
            if kind == "subscript" {
                let txt = node_text(node, bytes);
                if txt.starts_with("os.environ[") {
                    if let Some(var) = extract_quoted_inner(txt) {
                        return Some(EnvAccess {
                            var_name: var,
                            line,
                        });
                    }
                }
            } else if kind == "call" {
                if let Some(fnode) = node.child_by_field_name("function") {
                    let ftxt = node_text(fnode, bytes);
                    if ftxt == "os.getenv" || ftxt == "os.environ.get" {
                        if let Some(anode) = node.child_by_field_name("arguments") {
                            if let Some(var) = extract_quoted_inner(node_text(anode, bytes)) {
                                return Some(EnvAccess {
                                    var_name: var,
                                    line,
                                });
                            }
                        }
                    }
                }
            }
        }
        Language::Rust if kind == "call_expression" => {
            if let Some(fnode) = node.child_by_field_name("function") {
                let ftxt = node_text(fnode, bytes);
                if ftxt == "env::var" || ftxt == "std::env::var" {
                    if let Some(anode) = node.child_by_field_name("arguments") {
                        if let Some(var) = extract_quoted_inner(node_text(anode, bytes)) {
                            return Some(EnvAccess {
                                var_name: var,
                                line,
                            });
                        }
                    }
                }
            }
        }
        Language::Go if kind == "call_expression" => {
            if let Some(fnode) = node.child_by_field_name("function") {
                let ftxt = node_text(fnode, bytes);
                if ftxt == "os.Getenv" || ftxt == "os.LookupEnv" {
                    if let Some(anode) = node.child_by_field_name("arguments") {
                        if let Some(var) = extract_quoted_inner(node_text(anode, bytes)) {
                            return Some(EnvAccess {
                                var_name: var,
                                line,
                            });
                        }
                    }
                }
            }
        }
        _ => {}
    }
    None
}

fn extract_quoted_inner(s: &str) -> Option<String> {
    for quote in ['"', '\''] {
        if let Some(start) = s.find(quote) {
            let rest = &s[start + 1..];
            if let Some(end) = rest.find(quote) {
                let candidate = &rest[..end];
                if !candidate.is_empty()
                    && candidate
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    return Some(candidate.to_string());
                }
            }
        }
    }
    None
}

fn extract_first_arg_node(args_node: Option<Node<'_>>) -> Option<Node<'_>> {
    let anode = args_node?;
    if anode.kind() == "template_string" {
        return Some(anode);
    }
    let mut cursor = anode.walk();
    for child in anode.children(&mut cursor) {
        let k = child.kind();
        if k == "(" || k == ")" || k == "," {
            continue;
        }
        return Some(child);
    }
    None
}

fn is_static_string_literal_node(node: Node<'_>, bytes: &[u8], lang: Language) -> bool {
    let k = node.kind();
    let txt = node_text(node, bytes);
    match lang {
        Language::Python => {
            if k == "string" && !txt.starts_with("f\"") && !txt.starts_with("f'") && !txt.starts_with("rf") {
                return true;
            }
            if k == "list" || k == "tuple" {
                let mut cur = node.walk();
                let mut count = 0;
                for ch in node.children(&mut cur) {
                    let ck = ch.kind();
                    if matches!(ck, "[" | "]" | "(" | ")" | ",") {
                        continue;
                    }
                    count += 1;
                    if !is_static_string_literal_node(ch, bytes, lang) {
                        return false;
                    }
                }
                return count > 0;
            }
            false
        }
        Language::TypeScript | Language::Tsx | Language::JavaScript | Language::Jsx => {
            if k == "string" || (k == "template_string" && !txt.contains("${")) {
                return true;
            }
            if k == "array" {
                let mut cur = node.walk();
                let mut count = 0;
                for ch in node.children(&mut cur) {
                    let ck = ch.kind();
                    if matches!(ck, "[" | "]" | ",") {
                        continue;
                    }
                    count += 1;
                    if !is_static_string_literal_node(ch, bytes, lang) {
                        return false;
                    }
                }
                return count > 0;
            }
            false
        }
        Language::Rust => k == "string_literal",
        Language::Go => k == "interpreted_string_literal" || k == "raw_string_literal",
        _ => false,
    }
}

fn inspect_call_args(args_node: Option<Node<'_>>, bytes: &[u8], lang: Language) -> (bool, bool) {
    let Some(anode) = args_node else {
        return (false, false);
    };
    let mut has_dynamic = false;
    let mut first_arg_literal = false;
    let mut seen_first = false;

    let mut cursor = anode.walk();
    for child in anode.children(&mut cursor) {
        let k = child.kind();
        if k == "(" || k == ")" || k == "," {
            continue;
        }
        let is_lit = is_static_string_literal_node(child, bytes, lang);
        if !seen_first {
            seen_first = true;
            first_arg_literal = is_lit;
        }
        if !is_lit && contains_dynamic_string_or_var(child, bytes, lang) {
            has_dynamic = true;
        }
    }
    (has_dynamic, first_arg_literal)
}

fn contains_dynamic_string_or_var(node: Node<'_>, bytes: &[u8], lang: Language) -> bool {
    let k = node.kind();
    let txt = node_text(node, bytes);
    match lang {
        Language::Python => {
            if k == "interpolation"
                || k == "binary_operator"
                || k == "identifier"
                || k == "attribute"
                || k == "subscript"
            {
                return true;
            }
            if k == "string" && (txt.starts_with("f\"") || txt.starts_with("f'") || txt.starts_with("rf")) {
                return true;
            }
            if k == "call" && txt.contains(".format(") {
                return true;
            }
        }
        Language::TypeScript | Language::Tsx | Language::JavaScript | Language::Jsx
            if (k == "template_string" && txt.contains("${"))
                || k == "binary_expression"
                || k == "identifier"
                || k == "member_expression" =>
        {
            return true;
        }
        Language::Rust
            if (k == "macro_invocation" && txt.starts_with("format!"))
                || k == "identifier"
                || k == "field_expression" =>
        {
            return true;
        }
        Language::Go
            if (k == "call_expression" && txt.starts_with("fmt.Sprintf"))
                || k == "binary_expression"
                || k == "identifier"
                || k == "selector_expression" =>
        {
            return true;
        }
        _ => {}
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if contains_dynamic_string_or_var(child, bytes, lang) {
            return true;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn classify_sink_call(
    callee: &str,
    args_text: &str,
    first_arg_text: &str,
    is_first_arg_literal: bool,
    _has_dynamic_arg: bool,
    lang: Language,
    imports_joined: &str,
    source: &str,
    catalog: &SinkCatalog,
    const_ctx: &FileConstContext,
    current_fn_name: &str,
) -> Option<MatchedSink> {
    let clow = callee.to_ascii_lowercase();

    // Exclude harmless Stripe webhook signature verification from money-movement sinks
    if clow.contains("webhooks.construct") || clow.contains("webhook.construct") {
        return None;
    }

    // Ignore 100% static compile-time literal shell commands (e.g. `execSync("git rev-parse --short HEAD")`)
    let is_shell_call = clow == "execsync"
        || clow == "child_process.exec"
        || clow == "child_process.execsync"
        || clow == "os.system"
        || clow == "os.popen"
        || clow.starts_with("subprocess.");
    if is_shell_call && is_first_arg_literal {
        return None;
    }

    // Postgres / SQL client sinks (`tx.query`, `client.query`, `pool.query`, `db.query`, `this.#sql.query`, `sql` tagged templates)
    let is_pg_query = clow == "tx.query"
        || clow == "client.query"
        || clow == "pool.query"
        || clow == "db.query"
        || clow == "sql.query"
        || clow.ends_with(".#sql.query")
        || clow.ends_with(".sql.query")
        || clow.ends_with("pool.query")
        || clow.ends_with("client.query")
        || clow.ends_with("tx.query");
    if is_pg_query {
        let arg_trimmed = first_arg_text.trim();
        let resolved_const_sql = if !is_first_arg_literal && is_simple_ident(arg_trimmed) {
            const_ctx.const_string_values.get(arg_trimmed).map(String::as_str)
        } else {
            None
        };
        let effective_sql = resolved_const_sql.unwrap_or(arg_trimmed);
        let unquoted_sql = unquote_js_string_literal(effective_sql);
        let has_known_sql_text = is_first_arg_literal || resolved_const_sql.is_some();
        let up = unquoted_sql.to_ascii_uppercase();

        if has_known_sql_text {
            if is_read_only_sql_text(&unquoted_sql) {
                return None;
            }
            let is_mutation_sql = contains_sql_write_keyword(&up)
                || has_mutating_sql_rpc_call(&unquoted_sql.to_ascii_lowercase());
            if is_mutation_sql {
                return Some(MatchedSink {
                    rule_id: "SINK_DB_ORM_MUTATION".to_string(),
                    category: SinkCategory::DbMutation,
                    domain: DomainPack::WebAuthSupabase,
                    severity: Severity::High,
                    is_upsert_only: up.contains("ON CONFLICT"),
                });
            }
            return None;
        }

        // Opaque SQL variable/imported constant: exclude clearly read-only queries (`load*`, `read*`, `list*`, `find*` without `ForUpdate`)
        if is_read_only_sql_ident_and_fn(arg_trimmed, current_fn_name) {
            return None;
        }
        return Some(MatchedSink {
            rule_id: "SINK_DB_ORM_MUTATION".to_string(),
            category: SinkCategory::DbMutation,
            domain: DomainPack::WebAuthSupabase,
            severity: Severity::High,
            is_upsert_only: up.contains("ON CONFLICT"),
        });
    }

    // S3 / SigV4 object storage mutations (`putObject`, `deleteObject`, `s3-sigv4` PUT/DELETE)
    let is_s3_mutation = clow.ends_with("putobject")
        || clow.ends_with("deleteobject")
        || clow.ends_with("deleteobjects")
        || clow == "new putobjectcommand"
        || clow == "new deleteobjectcommand"
        || (clow.contains("sigv4")
            && (args_text.to_ascii_uppercase().contains("\"PUT\"")
                || args_text.to_ascii_uppercase().contains("'PUT'")
                || args_text.to_ascii_uppercase().contains("\"DELETE\"")
                || args_text.to_ascii_uppercase().contains("'DELETE'")));
    if is_s3_mutation {
        return Some(MatchedSink {
            rule_id: "SINK_STORAGE_MUTATION".to_string(),
            category: SinkCategory::DbMutation,
            domain: DomainPack::WebAuthSupabase,
            severity: Severity::High,
            is_upsert_only: false,
        });
    }

    // Raw HTTP AI API calls (`fetch`/`axios`/`httpx`/`requests` to OpenAI/Anthropic/Gemini endpoints)
    let is_raw_http_client = matches!(
        clow.as_str(),
        "fetch"
            | "globalthis.fetch"
            | "window.fetch"
            | "fetchimpl"
            | "axios"
            | "axios.post"
            | "httpx.post"
            | "requests.post"
            | "undici.request"
    ) || clow.ends_with(".fetch");
    if is_raw_http_client {
        let alow = args_text.to_ascii_lowercase();
        let direct_ai_url = alow.contains("api.openai.com")
            || alow.contains("/v1/responses")
            || alow.contains("/v1/chat/completions")
            || alow.contains("api.anthropic.com")
            || alow.contains("/v1/messages")
            || alow.contains("generativelanguage.googleapis.com");
        let file_ai_provider = (source.contains("api.openai.com")
            || source.contains("/v1/responses")
            || source.contains("api.anthropic.com")
            || source.contains("generativelanguage.googleapis.com"))
            && (alow.contains("url")
                || alow.contains("endpoint")
                || alow.contains("openai")
                || alow.contains("anthropic")
                || alow.contains("responses")
                || alow.contains("messages")
                || alow.contains("x-api-key")
                || alow.contains("authorization"));
        if direct_ai_url || file_ai_provider {
            return Some(MatchedSink {
                rule_id: "SINK_PAID_LLM_API".to_string(),
                category: SinkCategory::PaidLlmApi,
                domain: DomainPack::AiMcpAgent,
                severity: Severity::High,
                is_upsert_only: false,
            });
        }
    }

    // Precision guard for Prisma / Supabase / SQL ORM calls: ONLY mutations, NEVER read-only SELECT/find!
    if clow.contains("prisma.") || clow.contains("supabase") {
        let is_mutation = clow.ends_with(".create")
            || clow.ends_with(".createmany")
            || clow.ends_with(".update")
            || clow.ends_with(".updatemany")
            || clow.ends_with(".upsert")
            || clow.ends_with(".delete")
            || clow.ends_with(".deletemany")
            || clow.ends_with(".insert")
            || clow.ends_with(".rpc")
            || clow.contains("$executeraw")
            || clow.contains("$queryrawunsafe");
        if !is_mutation {
            return None;
        }
        return Some(MatchedSink {
            rule_id: "SINK_DB_ORM_MUTATION".to_string(),
            category: SinkCategory::DbMutation,
            domain: DomainPack::WebAuthSupabase,
            severity: Severity::High,
            is_upsert_only: clow.ends_with(".upsert"),
        });
    }

    // Disambiguate `messages.create`: Anthropic vs Twilio
    if clow.ends_with("messages.create") {
        if clow.contains("twilio") || (imports_joined.contains("twilio") && !imports_joined.contains("anthropic")) {
            return Some(MatchedSink {
                rule_id: "SINK_OUTBOUND_COMMS".to_string(),
                category: SinkCategory::OutboundComms,
                domain: DomainPack::CommerceLedger,
                severity: Severity::High,
                is_upsert_only: false,
            });
        }
        if clow.contains("anthropic") || imports_joined.contains("anthropic") {
            return Some(MatchedSink {
                rule_id: "SINK_PAID_LLM_API".to_string(),
                category: SinkCategory::PaidLlmApi,
                domain: DomainPack::AiMcpAgent,
                severity: Severity::High,
                is_upsert_only: false,
            });
        }
        return None;
    }

    // Precision guard for `eval`/`exec`/`Function`: exact standalone call, never `model.eval()` or `regex.exec()`!
    if matches!(
        callee,
        "eval" | "builtins.eval" | "exec" | "builtins.exec" | "new Function" | "Function"
    ) {
        return Some(MatchedSink {
            rule_id: "SINK_DYNAMIC_ESCAPE".to_string(),
            category: SinkCategory::DynamicEscape,
            domain: DomainPack::WebAuthSupabase,
            severity: Severity::Critical,
            is_upsert_only: false,
        });
    }

    // Precision guard for `subprocess.*`: only a dynamic escape sink when `shell=True`!
    if clow.starts_with("subprocess.") {
        if args_text.contains("shell=True") || args_text.contains("shell = True") {
            return Some(MatchedSink {
                rule_id: "SINK_DYNAMIC_ESCAPE".to_string(),
                category: SinkCategory::DynamicEscape,
                domain: DomainPack::WebAuthSupabase,
                severity: Severity::Critical,
                is_upsert_only: false,
            });
        }
        return None;
    }

    // Precision guard for `mavlink_connection`: only a live hardware actuator sink when opening a real serial/UDP/TCP link (not `.tlog` log replay!)
    if clow.ends_with("mavlink_connection") {
        let alow = args_text.to_ascii_lowercase();
        let is_live_link = alow.contains("/dev/")
            || alow.contains("udp")
            || alow.contains("tcp")
            || alow.contains("serial")
            || alow.contains("baud")
            || alow.contains("com");
        if is_live_link {
            return Some(MatchedSink {
                rule_id: "SINK_HARDWARE_ACTUATOR".to_string(),
                category: SinkCategory::HardwareActuator,
                domain: DomainPack::CyberPhysicalHardware,
                severity: Severity::Critical,
                is_upsert_only: false,
            });
        }
        return None;
    }

    // Precision guard for MCP/AI filesystem or repo mutation sinks (only in MCP/AI contexts!)
    if (imports_joined.contains("mcp") || imports_joined.contains("modelcontextprotocol"))
        && (clow.ends_with("writefile")
            || clow.ends_with("writefilecontent")
            || clow.ends_with("fs.unlink")
            || clow.ends_with("fs.rm")
            || clow == "shutil.rmtree"
            || clow.ends_with("index.commit")
            || clow.ends_with("index.reset")
            || clow.ends_with("git.reset")
            || clow.ends_with("git.clean"))
    {
        return Some(MatchedSink {
            rule_id: "SINK_MCP_STATE_MUTATION".to_string(),
            category: SinkCategory::DbMutation,
            domain: DomainPack::AiMcpAgent,
            severity: Severity::High,
            is_upsert_only: false,
        });
    }

    // Precision guard for `cursor.execute` / `cur.execute` / `sqlx::query`: skip pure SELECT reads
    if clow.ends_with(".execute") || clow.starts_with("sqlx::query") {
        let up = args_text.to_ascii_uppercase();
        if (up.contains("SELECT ") && !up.contains("INSERT ") && !up.contains("UPDATE ") && !up.contains("DELETE "))
            && !clow.contains("unsafe")
        {
            return None;
        }
    }

    for rule in &catalog.sinks {
        let cat = SinkCategory::from_tag(&rule.category);
        if cat == SinkCategory::DynamicEscape {
            // Handled cleanly for exact patterns below
            for pat in &rule.patterns {
                if matches!(pat.as_str(), "eval" | "exec" | "Function") || pat.starts_with("subprocess.") {
                    continue;
                }
                if callee_matches_pattern(callee, pat, lang) {
                    return Some(MatchedSink {
                        rule_id: rule.id.clone(),
                        category: cat,
                        domain: DomainPack::from_tag(&rule.domain),
                        severity: Severity::from_tag(&rule.severity),
                        is_upsert_only: false,
                    });
                }
            }
            continue;
        }

        for pat in &rule.patterns {
            if pat == "prisma." || pat.starts_with("supabase") || pat == "messages.create" {
                continue;
            }
            if callee_matches_pattern(callee, pat, lang) {
                return Some(MatchedSink {
                    rule_id: rule.id.clone(),
                    category: cat,
                    domain: DomainPack::from_tag(&rule.domain),
                    severity: Severity::from_tag(&rule.severity),
                    is_upsert_only: clow.ends_with(".upsert"),
                });
            }
        }
    }

    None
}

fn callee_matches_pattern(callee: &str, pattern: &str, _lang: Language) -> bool {
    if callee == pattern {
        return true;
    }
    if callee.ends_with(pattern) {
        let prefix_len = callee.len() - pattern.len();
        if prefix_len == 0 {
            return true;
        }
        let prev = callee.as_bytes()[prefix_len - 1];
        return prev == b'.' || prev == b':' || prev == b' ' || prev == b')';
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn check_injection_call(
    callee: &str,
    args_text: &str,
    args_node: Option<Node<'_>>,
    first_arg_node: Option<Node<'_>>,
    bytes: &[u8],
    has_dynamic_arg: bool,
    is_first_arg_literal: bool,
    line: usize,
    source: &str,
    rel_path: &str,
    lang: Language,
    is_client_component: bool,
    const_ctx: &FileConstContext,
    current_fn_name: &str,
    findings: &mut Vec<Finding>,
) {
    let clow = callee.to_ascii_lowercase();

    // 1. Command injection (`subprocess(..., shell=True)`, `os.system`, `os.popen`, `child_process.exec`/`execSync`)
    let is_shell_exec = (clow.starts_with("subprocess.")
        && (args_text.contains("shell=True") || args_text.contains("shell = True")))
        || clow == "os.system"
        || clow == "os.popen"
        || clow == "child_process.exec"
        || clow == "child_process.execsync"
        || clow == "execsync";

    if is_shell_exec && !is_first_arg_literal && has_dynamic_arg {
        let (matched_code, snippet) = extract_snippet(source, line);
        findings.push(Finding {
            rule_id: "COMMAND_INJECTION".to_string(),
            title: format!("Shell execution `{callee}` with dynamic command input"),
            severity: Severity::Critical,
            domain: DomainPack::WebAuthSupabase,
            file: rel_path.to_string(),
            line,
            matched_code,
            snippet,
            attack_vector: format!(
                "Passing dynamic or interpolated arguments to `{callee}` allows shell metacharacter injection (`;`, `|`, `$(...)`) and arbitrary OS command execution."
            ),
            rationale: format!(
                "`{callee}` invokes a shell with a non-literal command expression."
            ),
            remediation: "Pass an explicit argument array without `shell=True` (`subprocess.run([cmd, arg], shell=False)` / `execFileSync`) and allowlist command arguments.".to_string(),
            call_chain: vec![format!("{callee} ({rel_path}:{line})")],
            sink_category: Some(SinkCategory::DynamicEscape),
            loopback_only: false,
        });
    }

    // 2. Unsafe deserialization (`pickle.loads`/`load`, `yaml.load` without SafeLoader)
    let is_pickle = clow == "pickle.loads" || clow == "pickle.load" || clow == "marshal.loads";
    let is_unsafe_yaml = clow == "yaml.load"
        && !args_text.contains("SafeLoader")
        && !args_text.contains("CSafeLoader")
        && !args_text.contains("BaseLoader");
    if is_pickle || is_unsafe_yaml {
        let (matched_code, snippet) = extract_snippet(source, line);
        findings.push(Finding {
            rule_id: "UNSAFE_DESERIALIZATION".to_string(),
            title: format!("Unsafe deserialization via `{callee}`"),
            severity: Severity::Critical,
            domain: DomainPack::WebAuthSupabase,
            file: rel_path.to_string(),
            line,
            matched_code,
            snippet,
            attack_vector: format!(
                "Deserializing untrusted bytes with `{callee}` executes arbitrary Python objects/code during parsing (RCE)."
            ),
            rationale: if is_pickle {
                format!("Call to `{callee}` executes arbitrary `__reduce__` payloads.")
            } else {
                "`yaml.load` invoked without `Loader=yaml.SafeLoader`.".to_string()
            },
            remediation: if is_pickle {
                "Replace pickle with JSON, MessagePack, or schema-validated binary frames.".to_string()
            } else {
                "Use `yaml.safe_load(...)` or pass `Loader=yaml.SafeLoader`.".to_string()
            },
            call_chain: vec![format!("{callee} ({rel_path}:{line})")],
            sink_category: Some(SinkCategory::DynamicEscape),
            loopback_only: false,
        });
    }

    // 3. Dynamic code execution (`eval`, Python `exec`, JS `new Function`/`vm.runInNewContext`)
    let is_dynamic_exec = matches!(
        callee,
        "eval"
            | "builtins.eval"
            | "new Function"
            | "Function"
            | "vm.runInNewContext"
            | "vm.runInThisContext"
    ) || (lang == Language::Python && matches!(callee, "exec" | "builtins.exec"));
    if is_dynamic_exec && !is_first_arg_literal {
        let (matched_code, snippet) = extract_snippet(source, line);
        findings.push(Finding {
            rule_id: "DYNAMIC_CODE_EXEC".to_string(),
            title: format!("Dynamic code execution escape hatch `{callee}`"),
            severity: Severity::Critical,
            domain: DomainPack::WebAuthSupabase,
            file: rel_path.to_string(),
            line,
            matched_code,
            snippet,
            attack_vector: format!(
                "Evaluating dynamic strings with `{callee}` bypasses static guarantees and enables arbitrary code execution in the host process."
            ),
            rationale: format!("Non-literal expression passed to `{callee}`."),
            remediation: "Replace dynamic evaluation with a declarative lookup table, safe expression parser (`ast.literal_eval`), or verified state machine.".to_string(),
            call_chain: vec![format!("{callee} ({rel_path}:{line})")],
            sink_category: Some(SinkCategory::DynamicEscape),
            loopback_only: false,
        });
    }

    // 4. Raw SQL string interpolation (strictly inspects argument 0 — the SQL query string itself!)
    let is_sql_exec = clow.ends_with(".execute")
        || clow.ends_with(".executemany")
        || clow.ends_with("$queryrawunsafe")
        || clow.ends_with("$executerawunsafe")
        || clow.ends_with(".raw")
        || clow.ends_with(".query")
        || clow == "db.exec"
        || clow == "db.query"
        || clow == "tx.exec"
        || clow == "tx.query"
        || clow == "pool.query"
        || clow == "client.query"
        || clow == "conn.execute";

    if is_sql_exec
        && !is_client_component
        && has_dynamic_sql_interpolation(
            args_node,
            first_arg_node,
            bytes,
            lang,
            const_ctx,
            current_fn_name,
        )
    {
        let (matched_code, snippet) = extract_snippet(source, line);
        findings.push(Finding {
            rule_id: "RAW_SQL_INTERPOLATION".to_string(),
            title: format!("Raw interpolated SQL string passed to `{callee}`"),
            severity: Severity::Critical,
            domain: DomainPack::WebAuthSupabase,
            file: rel_path.to_string(),
            line,
            matched_code,
            snippet,
            attack_vector: "Interpolating variables directly into a SQL statement allows SQL injection to read/modify arbitrary tenant rows or drop tables.".to_string(),
            rationale: format!("SQL statement in argument 0 of `{callee}` uses dynamic string interpolation/concatenation instead of bind parameters."),
            remediation: "Use parameterized prepared statements (`$1`, `?`, `:param`, or Prisma `$queryRaw` tagged templates) for all dynamic values.".to_string(),
            call_chain: vec![format!("{callee} ({rel_path}:{line})")],
            sink_category: Some(SinkCategory::DbMutation),
            loopback_only: false,
        });
    }
}

#[derive(Default)]
struct FileConstContext {
    /// File-local `const` identifiers initialized strictly to string literals or string-literal arrays.
    const_string_idents: HashSet<String>,
    /// File-local `const` string literal values (unquoted) for resolving `client.query(MY_SQL)`.
    const_string_values: HashMap<String, String>,
    /// Private (non-exported, non-escaped) file-local helper parameters whose EVERY call site passes a compile-time string literal.
    const_helper_params: HashMap<String, HashSet<String>>,
}

fn unwrap_ts_const_expr(mut node: Node<'_>) -> Node<'_> {
    while matches!(
        node.kind(),
        "as_expression" | "satisfies_expression" | "parenthesized_expression"
    ) {
        if let Some(ch) = node.named_child(0) {
            node = ch;
        } else {
            break;
        }
    }
    node
}

fn is_static_string_node(node: Node<'_>, bytes: &[u8]) -> bool {
    let n = unwrap_ts_const_expr(node);
    match n.kind() {
        "string" => true,
        "template_string" => {
            let mut cur = n.walk();
            for ch in n.children(&mut cur) {
                if ch.kind() == "template_substitution" {
                    return false;
                }
            }
            let _ = bytes;
            true
        }
        _ => false,
    }
}

fn is_static_string_array_node(node: Node<'_>, bytes: &[u8]) -> bool {
    let n = unwrap_ts_const_expr(node);
    if n.kind() != "array" {
        return false;
    }
    let mut cur = n.walk();
    let mut count = 0usize;
    for ch in n.named_children(&mut cur) {
        if !is_static_string_node(ch, bytes) {
            return false;
        }
        count += 1;
    }
    count > 0
}

fn collect_file_const_context(root: Node<'_>, bytes: &[u8], lang: Language) -> FileConstContext {
    let mut ctx = FileConstContext::default();
    if !matches!(
        lang,
        Language::TypeScript | Language::Tsx | Language::JavaScript | Language::Jsx
    ) {
        return ctx;
    }

    // Pass 1: Collect `const` string literals & static string-literal arrays (`const cols = ['a', 'b'] as const`)
    collect_const_string_idents(
        root,
        bytes,
        &mut ctx.const_string_idents,
        &mut ctx.const_string_values,
    );

    // Pass 2: Collect private (non-exported) file-local function declarations
    let mut helper_params: HashMap<String, Vec<String>> = HashMap::new();
    let mut ambiguous_helpers: HashSet<String> = HashSet::new();
    collect_private_helper_decls(root, bytes, lang, &mut helper_params, &mut ambiguous_helpers);
    for dup in &ambiguous_helpers {
        helper_params.remove(dup);
    }
    if helper_params.is_empty() {
        return ctx;
    }

    // Pass 3: Verify every reference & call site to each private helper
    let mut escaped: HashSet<String> = HashSet::new();
    let mut call_counts: HashMap<String, usize> = HashMap::new();
    let mut all_const_arg: HashMap<String, Vec<bool>> = helper_params
        .iter()
        .map(|(k, ps)| (k.clone(), vec![true; ps.len()]))
        .collect();

    inspect_private_helper_uses(
        root,
        bytes,
        &ctx.const_string_idents,
        &helper_params,
        &mut escaped,
        &mut call_counts,
        &mut all_const_arg,
    );

    for (fn_name, param_names) in helper_params {
        if escaped.contains(&fn_name) {
            continue;
        }
        if call_counts.get(&fn_name).copied().unwrap_or(0) == 0 {
            continue;
        }
        if let Some(flags) = all_const_arg.get(&fn_name) {
            let mut safe_set = HashSet::new();
            for (idx, pname) in param_names.into_iter().enumerate() {
                if flags.get(idx).copied().unwrap_or(false) {
                    safe_set.insert(pname);
                }
            }
            if !safe_set.is_empty() {
                ctx.const_helper_params.insert(fn_name, safe_set);
            }
        }
    }

    ctx
}

fn unquote_js_string_literal(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2
        && ((t.starts_with('\'') && t.ends_with('\''))
            || (t.starts_with('"') && t.ends_with('"'))
            || (t.starts_with('`') && t.ends_with('`')))
    {
        return t[1..t.len() - 1].to_string();
    }
    t.to_string()
}

fn collect_const_string_idents(
    node: Node<'_>,
    bytes: &[u8],
    out: &mut HashSet<String>,
    values: &mut HashMap<String, String>,
) {
    if node.kind() == "lexical_declaration" && node_text(node, bytes).trim_start().starts_with("const") {
        let mut cur = node.walk();
        for ch in node.named_children(&mut cur) {
            if ch.kind() == "variable_declarator" {
                if let (Some(name_n), Some(val_n)) =
                    (ch.child_by_field_name("name"), ch.child_by_field_name("value"))
                {
                    if name_n.kind() == "identifier" {
                        let ident = node_text(name_n, bytes).to_string();
                        if is_static_string_node(val_n, bytes) {
                            let unwrapped = unwrap_ts_const_expr(val_n);
                            values.insert(
                                ident.clone(),
                                unquote_js_string_literal(node_text(unwrapped, bytes)),
                            );
                            out.insert(ident);
                        } else if is_static_string_array_node(val_n, bytes) {
                            out.insert(ident);
                        }
                    }
                }
            }
        }
    }
    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        collect_const_string_idents(ch, bytes, out, values);
    }
}

fn contains_sql_write_keyword(sql_upper: &str) -> bool {
    let normalized: String = sql_upper
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                ' '
            }
        })
        .collect();
    let padded = format!(" {normalized} ");
    padded.contains(" INSERT ")
        || padded.contains(" UPDATE ")
        || padded.contains(" DELETE ")
        || padded.contains(" DROP ")
        || padded.contains(" ALTER ")
        || padded.contains(" TRUNCATE ")
        || padded.contains(" CREATE ")
        || padded.contains(" MERGE ")
        || padded.contains(" COPY ")
        || padded.contains(" GRANT ")
        || padded.contains(" REVOKE ")
        || padded.contains(" FOR UPDATE ")
        || padded.contains(" FOR NO KEY UPDATE ")
        || padded.contains(" CALL ")
}

fn has_mutating_sql_rpc_call(sql_lower: &str) -> bool {
    const MUTATING_RPC_HINTS: &[&str] = &[
        "record_",
        "insert_",
        "update_",
        "delete_",
        "create_",
        "save_",
        "write_",
        "append_",
        "upsert",
        "admit",
        "revoke",
        "archive",
        "mutate",
        "mutation",
        "consume",
        "claim",
        "enqueue",
        "reconcile",
        "complete",
        "finalize",
        "commit",
        "set_",
        "grant",
        "rotate",
        "expire",
        "cancel",
        "refund",
        "charge",
        "debit",
        "credit",
        "transfer",
        "hold",
        "release",
        "accept",
        "reject",
        "suspend",
        "reactivate",
        "mark_",
        "apply_",
        "purge",
        "cleanup",
        "reset",
        "destroy",
        "remove",
        "lock",
        "unlock",
        "acquire",
        "issue",
        "redeem",
        "register",
        "provision",
        "open_",
        "close_",
        "start_",
        "finish_",
        "fail_",
        "retry_",
    ];
    let bytes = sql_lower.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'(' && i > 0 {
            let mut start = i;
            while start > 0 {
                let b = bytes[start - 1];
                if b.is_ascii_alphanumeric() || b == b'_' || b == b'.' {
                    start -= 1;
                } else {
                    break;
                }
            }
            if start < i {
                let fn_ident = &sql_lower[start..i];
                let short = fn_ident.rsplit('.').next().unwrap_or(fn_ident);
                // Ignore PostgreSQL built-in catalog/lock/stat helpers (`pg_advisory_unlock`, `pg_stat_*`, etc.)
                if !short.starts_with("pg_")
                    && MUTATING_RPC_HINTS.iter().any(|h| short.contains(h))
                {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn is_read_only_sql_text(raw_sql: &str) -> bool {
    let unquoted = unquote_js_string_literal(raw_sql);
    let collapsed: String = unquoted
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let up = collapsed.to_ascii_uppercase();
    let low = collapsed.to_ascii_lowercase();
    let starts_with_read = up.starts_with("SELECT ")
        || up == "SELECT"
        || up.starts_with("WITH ")
        || up.starts_with("EXPLAIN ")
        || up.starts_with("SHOW ");
    if !starts_with_read {
        return false;
    }
    !contains_sql_write_keyword(&up) && !has_mutating_sql_rpc_call(&low)
}

fn split_ident_words(ident: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    for ch in ident.chars() {
        if !ch.is_ascii_alphanumeric() {
            if !cur.is_empty() {
                words.push(cur.to_ascii_lowercase());
                cur.clear();
            }
            continue;
        }
        if ch.is_ascii_uppercase() && !cur.is_empty() && cur.chars().last().is_some_and(|p| p.is_ascii_lowercase()) {
            words.push(cur.to_ascii_lowercase());
            cur.clear();
        }
        cur.push(ch);
    }
    if !cur.is_empty() {
        words.push(cur.to_ascii_lowercase());
    }
    words
}

fn is_read_only_sql_ident_and_fn(sql_ident: &str, fn_name: &str) -> bool {
    let trimmed = sql_ident.trim();
    if !is_simple_ident(trimmed) {
        return false;
    }
    let mut all_words = split_ident_words(trimmed);
    all_words.extend(split_ident_words(fn_name));

    const WRITE_OR_LOCK_WORDS: &[&str] = &[
        "insert",
        "update",
        "delete",
        "upsert",
        "create",
        "save",
        "write",
        "append",
        "commit",
        "begin",
        "rollback",
        "set",
        "lock",
        "admit",
        "revoke",
        "archive",
        "move",
        "mutate",
        "mutation",
        "consume",
        "claim",
        "record",
        "enqueue",
        "grant",
        "drop",
        "alter",
        "migrate",
        "seed",
        "bootstrap",
        "cleanup",
        "purge",
        "expire",
        "cancel",
        "refund",
        "charge",
        "transfer",
        "debit",
        "credit",
        "hold",
        "release",
        "rotate",
        "reset",
        "destroy",
        "remove",
        "clear",
        "reconcile",
        "suspend",
        "reactivate",
        "accept",
        "reject",
        "issue",
        "redeem",
        "register",
        "provision",
        "open",
        "close",
        "finish",
        "complete",
        "mark",
        "apply",
        "exec",
        "run",
    ];
    if all_words
        .iter()
        .any(|w| WRITE_OR_LOCK_WORDS.iter().any(|&ww| w == ww))
    {
        return false;
    }

    const READ_WORDS: &[&str] = &[
        "read",
        "load",
        "list",
        "get",
        "find",
        "fetch",
        "lookup",
        "select",
        "probe",
        "inspect",
        "count",
        "exists",
        "resolve",
        "search",
        "describe",
        "show",
        "snapshot",
        "facts",
        "check",
        "verify",
        "discover",
    ];
    all_words
        .iter()
        .any(|w| READ_WORDS.iter().any(|&rw| w == rw))
}

fn collect_private_helper_decls(
    node: Node<'_>,
    bytes: &[u8],
    lang: Language,
    out: &mut HashMap<String, Vec<String>>,
    ambiguous: &mut HashSet<String>,
) {
    if node.kind() == "function_declaration" {
        let is_exported = node
            .parent()
            .is_some_and(|p| p.kind() == "export_statement");
        if !is_exported {
            if let Some(name_n) = node.child_by_field_name("name") {
                let name = node_text(name_n, bytes).to_string();
                let params: Vec<String> = extract_params(node, bytes, lang)
                    .into_iter()
                    .map(|p| p.name)
                    .collect();
                if !name.is_empty() && !params.is_empty() {
                    use std::collections::hash_map::Entry;
                    match out.entry(name) {
                        Entry::Occupied(e) => {
                            ambiguous.insert(e.key().clone());
                        }
                        Entry::Vacant(v) => {
                            v.insert(params);
                        }
                    }
                }
            }
        }
    }
    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        collect_private_helper_decls(ch, bytes, lang, out, ambiguous);
    }
}

fn inspect_private_helper_uses(
    node: Node<'_>,
    bytes: &[u8],
    const_idents: &HashSet<String>,
    helpers: &HashMap<String, Vec<String>>,
    escaped: &mut HashSet<String>,
    call_counts: &mut HashMap<String, usize>,
    all_const_arg: &mut HashMap<String, Vec<bool>>,
) {
    let kind = node.kind();
    if kind == "call_expression" {
        if let Some(fn_node) = node.child_by_field_name("function") {
            if fn_node.kind() == "identifier" {
                let name = node_text(fn_node, bytes);
                if let Some(param_flags) = all_const_arg.get_mut(name) {
                    *call_counts.entry(name.to_string()).or_insert(0) += 1;
                    let mut arg_nodes = Vec::new();
                    if let Some(args_n) = node.child_by_field_name("arguments") {
                        let mut acur = args_n.walk();
                        for ch in args_n.named_children(&mut acur) {
                            arg_nodes.push(ch);
                        }
                    }
                    for (idx, flag) in param_flags.iter_mut().enumerate() {
                        if !*flag {
                            continue;
                        }
                        let is_const = arg_nodes.get(idx).is_some_and(|arg| {
                            if arg.kind() == "spread_element" {
                                return false;
                            }
                            if is_static_string_node(*arg, bytes) {
                                return true;
                            }
                            let unwrapped = unwrap_ts_const_expr(*arg);
                            if unwrapped.kind() == "identifier" {
                                let id = node_text(unwrapped, bytes);
                                return const_idents.contains(id) || is_all_caps_const_ident(id);
                            }
                            false
                        });
                        if !is_const {
                            *flag = false;
                        }
                    }
                }
            }
        }
    } else if kind == "identifier" || kind == "shorthand_property_identifier" {
        let name = node_text(node, bytes);
        if helpers.contains_key(name) {
            if let Some(parent) = node.parent() {
                let pk = parent.kind();
                let is_decl_name = pk == "function_declaration"
                    && parent
                        .child_by_field_name("name")
                        .is_some_and(|n| n.id() == node.id());
                let is_direct_callee = pk == "call_expression"
                    && parent
                        .child_by_field_name("function")
                        .is_some_and(|n| n.id() == node.id());
                if !is_decl_name && !is_direct_callee {
                    escaped.insert(name.to_string());
                }
            }
        }
    }

    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        inspect_private_helper_uses(
            ch,
            bytes,
            const_idents,
            helpers,
            escaped,
            call_counts,
            all_const_arg,
        );
    }
}

fn is_cleanup_or_rollback_call(callee: &str, args_text: &str) -> bool {
    let clow = callee.to_ascii_lowercase();
    let alow = args_text.to_ascii_lowercase();
    if clow == "rollback"
        || clow.ends_with(".rollback")
        || clow.ends_with(".release")
        || clow.ends_with(".close")
        || clow.ends_with(".end")
        || clow.ends_with(".abort")
        || clow.ends_with(".destroy")
        || clow.ends_with(".disconnect")
        || clow.ends_with(".cleanup")
    {
        return true;
    }
    alow.contains("rollback")
        || alow.contains("savepoint")
        || alow.contains("advisory_unlock")
}

fn is_all_caps_const_ident(expr: &str) -> bool {
    let t = expr.trim();
    t.len() >= 3
        && t.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && t.bytes().any(|b| b.is_ascii_uppercase())
}

fn is_quoted_literal(s: &str) -> bool {
    let t = s.trim();
    t.len() >= 2
        && ((t.starts_with('\'') && t.ends_with('\''))
            || (t.starts_with('"') && t.ends_with('"')))
}

fn is_simple_ident(s: &str) -> bool {
    let t = s.trim();
    !t.is_empty()
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
        && !t.as_bytes()[0].is_ascii_digit()
}

/// Returns true when a JS/TS template interpolation `${inner}` is strictly a compile-time
/// constant identifier/array join/map, a safe positional SQL bind-placeholder generator
/// (`$1,$2,...` or `?,?...`), or a private helper parameter proven all-literal at every call site.
fn is_safe_sql_template_expr(
    inner: &str,
    const_ctx: &FileConstContext,
    current_fn_name: &str,
) -> bool {
    let trimmed = inner.trim();
    if is_all_caps_const_ident(trimmed) {
        return true;
    }
    if const_ctx.const_string_idents.contains(trimmed) {
        return true;
    }
    if const_ctx
        .const_helper_params
        .get(current_fn_name)
        .is_some_and(|params| params.contains(trimmed))
    {
        return true;
    }
    if is_safe_const_array_expr(trimmed, &const_ctx.const_string_idents) {
        return true;
    }
    if is_safe_placeholder_generator(trimmed) {
        return true;
    }
    false
}

/// Matches `<CONST_ARRAY>.join(',')` and `<CONST_ARRAY>.map((x) => `s.${x}`).join(', ')`.
fn is_safe_const_array_expr(expr: &str, const_idents: &HashSet<String>) -> bool {
    let Some((lhs, join_rest)) = expr.rsplit_once(".join(") else {
        return false;
    };
    let Some(join_arg) = join_rest.trim().strip_suffix(')') else {
        return false;
    };
    if !is_quoted_literal(join_arg) {
        return false;
    }
    let lhs_t = lhs.trim();
    if is_all_caps_const_ident(lhs_t) || const_idents.contains(lhs_t) {
        return true;
    }
    // Check `<CONST_ARRAY>.map((x) => `prefix.${x}`)`
    if let Some((arr_ident, map_rest)) = lhs_t.split_once(".map(") {
        let arr_t = arr_ident.trim();
        if (is_all_caps_const_ident(arr_t) || const_idents.contains(arr_t))
            && map_rest.trim().ends_with(')')
        {
            let map_inner = map_rest.trim().strip_suffix(')').unwrap_or("");
            if let Some((params_raw, body_raw)) = map_inner.split_once("=>") {
                let param = params_raw
                    .trim()
                    .trim_start_matches('(')
                    .trim_end_matches(')')
                    .split(',')
                    .next()
                    .unwrap_or("")
                    .split(':')
                    .next()
                    .unwrap_or("")
                    .trim();
                let body = body_raw.trim();
                if is_simple_ident(param) && body.starts_with('`') && body.ends_with('`') {
                    // Verify every `${...}` inside the map template is strictly `${param}`
                    let inner_tpl = &body[1..body.len() - 1];
                    let mut rest = inner_tpl;
                    while let Some(pos) = rest.find("${") {
                        let after = &rest[pos + 2..];
                        let Some(end) = after.find('}') else {
                            return false;
                        };
                        if after[..end].trim() != param {
                            return false;
                        }
                        rest = &after[end + 1..];
                    }
                    return true;
                }
            }
        }
    }
    false
}

/// Matches pure SQL positional bind-placeholder builders such as:
/// - `args.map((_, i) => `$${i + 1}`).join(',')`
/// - `args.map((_, i) => '$' + (i + 1)).join(', ')`
/// - `args.map(() => '?').join(',')`
/// - `Array(n).fill('?').join(',')`
///
/// Rejects element-value interpolations like `args.map((v) => `'${v}'`).join(',')`!
fn is_safe_placeholder_generator(expr: &str) -> bool {
    let Some((lhs, join_rest)) = expr.rsplit_once(".join(") else {
        return false;
    };
    let Some(join_arg) = join_rest.trim().strip_suffix(')') else {
        return false;
    };
    if !is_quoted_literal(join_arg) {
        return false;
    }
    let compact: String = lhs.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.ends_with(".fill('?')") || compact.ends_with(".fill(\"?\")") {
        return true;
    }
    let Some((_, map_rest)) = compact.split_once(".map(") else {
        return false;
    };
    let Some(map_inner) = map_rest.strip_suffix(')') else {
        return false;
    };
    let Some((params_raw, body_raw)) = map_inner.split_once("=>") else {
        return false;
    };
    if body_raw == "'?'" || body_raw == "\"?\"" || body_raw == "`?`" {
        return true;
    }
    // Extract 2nd arrow parameter (the 0-based numeric index `i` in `(_, i) => ...`)
    let params_clean = params_raw.trim_start_matches('(').trim_end_matches(')');
    let mut parts = params_clean.split(',');
    let _elem_param = parts.next();
    let Some(idx_param_raw) = parts.next() else {
        return false;
    };
    let idx_param = idx_param_raw.split(':').next().unwrap_or("").trim();
    if !is_simple_ident(idx_param) {
        return false;
    }
    // Template form: `` `$${<idx_arith>}` ``
    let arith = if let Some(inner) = body_raw
        .strip_prefix("`$${")
        .and_then(|s| s.strip_suffix("}`"))
    {
        inner
    } else if let Some(inner) = body_raw
        .strip_prefix("'$'+")
        .or_else(|| body_raw.strip_prefix("\"$\"+"))
    {
        inner
    } else {
        return false;
    };
    // Verify arithmetic expression contains ONLY `idx_param`, digits, `+`, `-`, `(`, `)`
    if !arith.contains(idx_param) {
        return false;
    }
    let remainder = arith.replace(idx_param, "");
    remainder
        .bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b'+' | b'-' | b'(' | b')'))
}

fn has_non_const_template_substitution(
    node: Node<'_>,
    bytes: &[u8],
    const_ctx: &FileConstContext,
    current_fn_name: &str,
) -> bool {
    if node.kind() == "template_substitution" {
        let raw = node_text(node, bytes);
        let inner = raw
            .strip_prefix("${")
            .and_then(|s| s.strip_suffix('}'))
            .unwrap_or(raw)
            .trim();
        return !is_safe_sql_template_expr(inner, const_ctx, current_fn_name);
    }
    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        if has_non_const_template_substitution(ch, bytes, const_ctx, current_fn_name) {
            return true;
        }
    }
    false
}

fn has_dynamic_sql_interpolation(
    args_node: Option<Node<'_>>,
    first_arg_node: Option<Node<'_>>,
    bytes: &[u8],
    lang: Language,
    const_ctx: &FileConstContext,
    current_fn_name: &str,
) -> bool {
    // Exclude Prisma/Postgres tagged template literals (`$queryRaw` / `sql\`...\``) which bind `${...}` safely!
    if let Some(anode) = args_node {
        if anode.kind() == "template_string" {
            return false;
        }
    }
    let Some(arg0) = first_arg_node else {
        return false;
    };
    let arg0_text = node_text(arg0, bytes);
    let up = arg0_text.to_ascii_uppercase();
    let has_sql_verb = up.contains("SELECT ")
        || up.contains("INSERT INTO ")
        || up.contains("UPDATE ")
        || up.contains("DELETE FROM ")
        || up.contains("DROP TABLE ");
    if !has_sql_verb {
        return false;
    }

    // Check strictly argument 0 (never bind-parameter arrays in argument 1, and never compile-time constant SQL fragments!)
    match lang {
        Language::Python => {
            arg0_text.contains("f\"")
                || arg0_text.contains("f'")
                || arg0_text.contains(".format(")
                || arg0_text.contains("\" % ")
                || arg0_text.contains("' % ")
                || arg0_text.contains("\" + ")
                || arg0_text.contains("' + ")
        }
        Language::TypeScript | Language::Tsx | Language::JavaScript | Language::Jsx => {
            has_non_const_template_substitution(arg0, bytes, const_ctx, current_fn_name)
                || arg0_text.contains("\" + ")
                || arg0_text.contains("' + ")
                || arg0_text.contains("` + ")
        }
        Language::Rust => arg0_text.contains("format!("),
        Language::Go => arg0_text.contains("fmt.Sprintf(") || arg0_text.contains("\" + "),
        _ => false,
    }
}

fn find_silent_catch_line(try_node: Node<'_>, bytes: &[u8], lang: Language) -> Option<usize> {
    let mut cursor = try_node.walk();
    for child in try_node.children(&mut cursor) {
        let k = child.kind();
        if lang == Language::Python && k == "except_clause" {
            // Find the block child of except_clause
            let mut c2 = child.walk();
            for sub in child.children(&mut c2) {
                if sub.kind() == "block" {
                    let body = sub
                        .utf8_text(bytes)
                        .unwrap_or("")
                        .lines()
                        .map(str::trim)
                        .filter(|l| !l.is_empty() && !l.starts_with('#'))
                        .collect::<Vec<_>>();
                    if body.is_empty()
                        || (body.len() == 1 && matches!(body[0], "pass" | "..." | "continue"))
                    {
                        return Some(child.start_position().row + 1);
                    }
                }
            }
        } else if matches!(
            lang,
            Language::TypeScript | Language::Tsx | Language::JavaScript | Language::Jsx
        ) && k == "catch_clause"
        {
            if let Some(body_node) = child.child_by_field_name("body") {
                let inner = node_text(body_node, bytes)
                    .trim()
                    .trim_start_matches('{')
                    .trim_end_matches('}')
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with("//"))
                    .collect::<Vec<_>>();
                if inner.is_empty() {
                    return Some(child.start_position().row + 1);
                }
            }
        }
    }
    None
}

fn is_noop_js_catch(args_text: &str) -> bool {
    let compact: String = args_text.chars().filter(|c| !c.is_whitespace()).collect();
    compact == "(()=>{})"
        || compact == "((e)=>{})"
        || compact == "((err)=>{})"
        || compact == "((_)=>{})"
        || compact == "(e=>{})"
        || compact == "(err=>{})"
        || compact == "(_=>{})"
        || compact == "(()=>null)"
        || compact == "(()=>undefined)"
}

fn check_missing_http_timeouts(
    calls: &[CallSite],
    fn_body: &str,
    source: &str,
    rel_path: &str,
    lang: Language,
    findings: &mut Vec<Finding>,
) {
    let has_fn_abort = fn_body.contains("AbortController") || fn_body.contains("AbortSignal.timeout");

    for call in calls {
        let clow = call.callee.to_ascii_lowercase();
        let is_outbound_http = match lang {
            Language::Python => matches!(
                clow.as_str(),
                "requests.get"
                    | "requests.post"
                    | "requests.put"
                    | "requests.delete"
                    | "requests.patch"
                    | "requests.request"
                    | "httpx.get"
                    | "httpx.post"
                    | "httpx.put"
                    | "httpx.delete"
                    | "httpx.patch"
                    | "urllib.request.urlopen"
            ),
            Language::TypeScript | Language::Tsx | Language::JavaScript | Language::Jsx => {
                let is_axios = matches!(
                    clow.as_str(),
                    "axios.get" | "axios.post" | "axios.put" | "axios.delete" | "axios.patch"
                );
                let is_server_fetch = clow == "fetch"
                    && !call.args_text.contains("\"/")
                    && !call.args_text.contains("'/")
                    && !call.args_text.contains("`/");
                is_axios || is_server_fetch
            }
            Language::Go => matches!(
                call.callee.as_str(),
                "http.Get" | "http.Post" | "http.PostForm" | "http.Head"
            ),
            Language::Rust => clow == "reqwest::get",
            _ => false,
        };

        if !is_outbound_http {
            continue;
        }

        let has_timeout = call.args_text.contains("timeout")
            || call.args_text.contains("signal")
            || (clow == "fetch" && has_fn_abort);

        if !has_timeout {
            let (matched_code, snippet) = extract_snippet(source, call.line);
            findings.push(Finding {
                rule_id: "MISSING_HTTP_TIMEOUT".to_string(),
                title: format!("Outbound HTTP call `{}` has no timeout", call.callee),
                severity: Severity::Medium,
                domain: DomainPack::WebAuthSupabase,
                file: rel_path.to_string(),
                line: call.line,
                matched_code,
                snippet,
                attack_vector: format!(
                    "A hung or slow upstream endpoint causes `{}` to block worker threads/connections indefinitely, exhausting server capacity (slowloris/cascading outage).",
                    call.callee
                ),
                rationale: format!(
                    "Server-side HTTP request `{}` does not specify `timeout` or an `AbortSignal`.",
                    call.callee
                ),
                remediation: "Set an explicit bounded timeout (e.g. `timeout=10`, `AbortSignal.timeout(10_000)`, or `http.Client{Timeout: 10 * time.Second}`).".to_string(),
                call_chain: vec![format!("{} ({rel_path}:{})", call.callee, call.line)],
                sink_category: None,
                loopback_only: false,
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_toctou_race(
    fn_node: Node<'_>,
    fn_name: &str,
    body_text: &str,
    calls: &[CallSite],
    has_tx_lock: bool,
    has_forge_wrapper: bool,
    source: &str,
    rel_path: &str,
    findings: &mut Vec<Finding>,
) {
    if has_tx_lock || has_forge_wrapper {
        return;
    }
    let lower = body_text.to_ascii_lowercase();

    // Must involve a scarce-resource read pattern AND a conditional branch (`if`)
    let resource_read_tokens = [
        "get_balance",
        "getbalance",
        "get_stock",
        "getstock",
        "get_inventory",
        "get_credits",
        "get_quota",
        "available_balance",
        "account.balance",
        "user.balance",
        "wallet.balance",
        "product.stock",
        "item.stock",
        "item.quantity",
        "available_seats",
    ];
    let has_resource_read = resource_read_tokens.iter().any(|t| lower.contains(t));
    if !has_resource_read {
        return;
    }

    // Confirm an AST `if_statement` exists in the function
    if !has_ast_kind(fn_node, "if_statement") {
        return;
    }

    // Confirm a state-mutating sink or write call exists in the same function
    let write_call = calls.iter().find(|c| {
        let cl = c.callee.to_ascii_lowercase();
        c.sink_match.as_ref().is_some_and(|s| {
            matches!(s.category, SinkCategory::Payment | SinkCategory::DbMutation)
        }) || cl.contains("set_balance")
            || cl.contains("setbalance")
            || cl.contains("update_balance")
            || cl.contains("update_stock")
            || cl.contains("updatestock")
            || cl.contains("deduct")
            || cl.contains("debit")
    });

    let Some(wcall) = write_call else {
        return;
    };

    // Guard against atomic conditional SQL (`WHERE balance >= ...`)
    if lower.contains("where ") && (lower.contains("balance >=") || lower.contains("stock >=")) {
        return;
    }

    let (matched_code, snippet) = extract_snippet(source, wcall.line);
    findings.push(Finding {
        rule_id: "TOCTOU_RACE".to_string(),
        title: format!(
            "TOCTOU read-modify-write race before `{}` in `{fn_name}`",
            wcall.callee
        ),
        severity: Severity::Critical,
        domain: DomainPack::CommerceLedger,
        file: rel_path.to_string(),
        line: wcall.line,
        matched_code,
        snippet,
        attack_vector: "Two concurrent requests both pass the balance/stock check before either write commits, allowing double-spend, negative inventory, or overdraft.".to_string(),
        rationale: format!(
            "Function `{fn_name}` reads balance/stock, branches conditionally, and mutates state via `{}` without `SELECT FOR UPDATE`, `$transaction`, `atomic()`, or a Forge hold.",
            wcall.callee
        ),
        remediation: "Acquire an atomic row lock (`SELECT ... FOR UPDATE`), execute a conditional atomic `UPDATE ... WHERE balance >= $amount`, or reserve capacity through a Forge `OpHold` cell.".to_string(),
        call_chain: vec![format!("{fn_name} -> {} ({rel_path}:{})", wcall.callee, wcall.line)],
        sink_category: Some(SinkCategory::DbMutation),
        loopback_only: false,
    });
}

fn is_non_prod_eval_or_test_path(rel_path: &str) -> bool {
    let p = rel_path.replace('\\', "/").to_ascii_lowercase();
    p.starts_with("evals/")
        || p.contains("/evals/")
        || p.starts_with("training/")
        || p.contains("/training/")
        || p.starts_with("benchmarks/")
        || p.contains("/benchmarks/")
        || p.starts_with("tests/")
        || p.contains("/tests/")
        || p.contains("/__tests__/")
        || p.contains(".test.")
        || p.contains(".spec.")
}

fn check_float_money_dosage(
    fn_node: Node<'_>,
    bytes: &[u8],
    source: &str,
    rel_path: &str,
    lang: Language,
    findings: &mut Vec<Finding>,
) {
    if is_non_prod_eval_or_test_path(rel_path) {
        return;
    }
    let mut flagged_lines: HashSet<usize> = HashSet::new();
    walk_float_ops(fn_node, bytes, source, rel_path, lang, &mut flagged_lines, findings);
}

fn walk_float_ops(
    node: Node<'_>,
    bytes: &[u8],
    source: &str,
    rel_path: &str,
    lang: Language,
    flagged_lines: &mut HashSet<usize>,
    findings: &mut Vec<Finding>,
) {
    let kind = node.kind();
    let line = node.start_position().row + 1;

    if !flagged_lines.contains(&line) {
        let is_arith = kind == "binary_operator" || kind == "binary_expression";
        let is_float_cast = (lang == Language::Python && kind == "call" && node_text(node, bytes).starts_with("float("))
            || (matches!(lang, Language::TypeScript | Language::Tsx | Language::JavaScript | Language::Jsx)
                && kind == "call_expression"
                && node_text(node, bytes).starts_with("parseFloat("))
            || (lang == Language::Rust
                && kind == "type_cast_expression"
                && (node_text(node, bytes).ends_with("as f64")
                    || node_text(node, bytes).ends_with("as f32")));

        if is_arith || is_float_cast {
            let expr = node_text(node, bytes);
            let line_text = source.lines().nth(line.saturating_sub(1)).unwrap_or("");
            if is_risky_float_money_expr(expr, line_text, lang, is_float_cast) {
                flagged_lines.insert(line);
                let is_dosage = contains_dosage_ident(&expr.to_ascii_lowercase());
                let (matched_code, snippet) = extract_snippet(source, line);
                findings.push(Finding {
                    rule_id: "FLOAT_MONEY_DOSAGE".to_string(),
                    title: if is_dosage {
                        "Floating-point arithmetic on medical/physical dosage value".to_string()
                    } else {
                        "Floating-point arithmetic on monetary value".to_string()
                    },
                    severity: if is_dosage {
                        Severity::Critical
                    } else {
                        Severity::High
                    },
                    domain: if is_dosage {
                        DomainPack::CyberPhysicalHardware
                    } else {
                        DomainPack::CommerceLedger
                    },
                    file: rel_path.to_string(),
                    line,
                    matched_code,
                    snippet,
                    attack_vector: if is_dosage {
                        "IEEE-754 binary floating-point rounding drift in dosage/infusion calculations can cause cumulative under- or over-dosing.".to_string()
                    } else {
                        "IEEE-754 binary floating-point arithmetic (`0.1 + 0.2 != 0.3`) causes penny/cent drift, failed conservation checks, and fee/refund rounding exploits.".to_string()
                    },
                    rationale: format!(
                        "Floating-point operation `{}` operates on a money or dosage variable without fixed-point integer cents or Decimal arithmetic.",
                        expr.trim()
                    ),
                    remediation: "Represent money in integer minor units (cents/u64) or `Decimal`/`BigInt`, and dosages in integer micrograms/microliters.".to_string(),
                    call_chain: Vec::new(),
                    sink_category: None,
                    loopback_only: false,
                });
            }
        }
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_float_ops(child, bytes, source, rel_path, lang, flagged_lines, findings);
    }
}

fn is_risky_float_money_expr(expr: &str, line_text: &str, lang: Language, is_float_cast: bool) -> bool {
    if expr.len() > 140 {
        return false;
    }
    let low = expr.to_ascii_lowercase();
    let line_low = line_text.to_ascii_lowercase();

    // Exclude safe fixed-point / display-only formatting / CSS / UI strings / LLM token-cost estimators
    if line_low.contains("decimal(")
        || line_low.contains("bigint(")
        || line_low.contains("dinero(")
        || line_low.contains("numberformat")
        || line_low.contains("tolocalestring")
        || line_low.contains("tofixed(")
        || line_low.contains("formatcurrency")
        || line_low.contains("formatprice")
        || line_low.contains("console.log")
        || line_low.contains("print(")
        || line_low.contains("logger.")
        || line_low.contains("math.round(")
        || line_low.contains("math.floor(")
        || line_low.contains("math.trunc(")
        || line_low.contains("classname")
        || line_low.contains("px")
        || line_low.contains("cents")
        || line_low.contains("token")
        || line_low.contains("input_tokens")
        || line_low.contains("output_tokens")
        || line_low.contains("cost_per_1m")
        || line_low.contains("price.in")
        || line_low.contains("price.out")
        || line_low.contains("/ 1e6")
        || line_low.contains("/1e6")
        || line_low.contains("/ 1_000_000")
        || line_low.contains("/1_000_000")
        || line_low.contains("/ 1000000")
        || line_low.contains("per_million")
    {
        return false;
    }

    let has_money = contains_money_ident(&low) || contains_money_ident(&line_low);
    let has_dosage = contains_dosage_ident(&low) || contains_dosage_ident(&line_low);
    if !has_money && !has_dosage {
        return false;
    }

    if is_float_cast {
        return true;
    }

    // Must be actual arithmetic (*, /, +, -) — exclude string concat and boolean comparisons
    let has_arith_op = expr.contains(" * ")
        || expr.contains(" / ")
        || expr.contains(" + ")
        || expr.contains(" - ");
    if !has_arith_op || expr.contains('"') || expr.contains('\'') || expr.contains('`') {
        return false;
    }

    // In Python/Rust/Go, only flag arithmetic if a float literal (`0.`, `1.`, `.0`, `/ 100`) is clearly present
    // In JS/TS, every `number` is IEEE-754 float64, so `* 0.`, `/ 100`, or decimal fee/tax math is genuine float drift
    expr.contains("0.")
        || expr.contains("1.")
        || expr.contains(".0")
        || expr.contains("/ 100")
        || expr.contains("/100")
        || (matches!(lang, Language::TypeScript | Language::JavaScript)
            && (expr.contains(" * ") || expr.contains(" / ")))
}

fn contains_money_ident(lower: &str) -> bool {
    let tokens = [
        "price",
        "amount",
        "unit_amount",
        "subtotal",
        "balance",
        "fee",
        "refund_amount",
        "payout_amount",
        "fee_amount",
        "tax_amount",
        "total_amount",
        "net_amount",
        "gross_amount",
        "charge_amount",
    ];
    tokens.iter().any(|t| has_ident_word(lower, t))
}

fn contains_dosage_ident(lower: &str) -> bool {
    let tokens = [
        "dose",
        "dosage",
        "dose_mg",
        "dose_ul",
        "bolus_ml",
        "infusion_rate",
        "mg_per_kg",
        "ml_per_hr",
    ];
    tokens.iter().any(|t| has_ident_word(lower, t))
}

fn has_ident_word(haystack: &str, word: &str) -> bool {
    let hb = haystack.as_bytes();
    let wb = word.as_bytes();
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(word) {
        let abs = start + pos;
        let left_ok = abs == 0 || (!hb[abs - 1].is_ascii_alphanumeric() && hb[abs - 1] != b'_');
        let right = abs + wb.len();
        let right_ok = right == hb.len() || (!hb[right].is_ascii_alphanumeric() && hb[right] != b'_');
        if left_ok && right_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn check_cors_wildcard_credentials(
    _root: Node<'_>,
    _bytes: &[u8],
    source: &str,
    rel_path: &str,
    findings: &mut Vec<Finding>,
) {
    let lines: Vec<&str> = source.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        let low = line.to_ascii_lowercase();
        let has_wildcard_origin = (low.contains("allow_origins")
            || low.contains("access-control-allow-origin")
            || low.contains("origin:"))
            && (low.contains("\"*\"") || low.contains("'*'"));
        if !has_wildcard_origin {
            continue;
        }
        // Check a 12-line window around this line for credentials: true
        let start = idx.saturating_sub(6);
        let end = (idx + 7).min(lines.len());
        let window = lines[start..end].join("\n").to_ascii_lowercase();
        if window.contains("allow_credentials=true")
            || window.contains("allow_credentials: true")
            || window.contains("credentials: true")
            || window.contains("credentials:true")
            || window.contains("access-control-allow-credentials")
        {
            let line_no = idx + 1;
            let (matched_code, snippet) = extract_snippet(source, line_no);
            findings.push(Finding {
                rule_id: "CORS_WILDCARD_CREDENTIALS".to_string(),
                title: "Wildcard CORS origin `*` paired with credentials enabled".to_string(),
                severity: Severity::High,
                domain: DomainPack::WebAuthSupabase,
                file: rel_path.to_string(),
                line: line_no,
                matched_code,
                snippet,
                attack_vector: "Allowing wildcard origins alongside credentials permits cross-origin malicious sites to make authenticated requests or reflects arbitrary origins when middleware echoes Origin.".to_string(),
                rationale: "CORS configuration specifies wildcard `*` origin together with `credentials: true` / `allow_credentials=True`.".to_string(),
                remediation: "Replace `*` with an explicit allowlist of trusted production origins.".to_string(),
                call_chain: Vec::new(),
                sink_category: None,
                loopback_only: false,
            });
            break;
        }
    }
}

fn detect_numeric_clamp(body_text: &str) -> bool {
    body_text.contains("min(")
        || body_text.contains("max(")
        || body_text.contains("Math.min")
        || body_text.contains("Math.max")
        || body_text.contains(".clamp(")
        || body_text.contains("Field(")
        || body_text.contains("ge=")
        || body_text.contains("le=")
        || body_text.contains(".max(")
        || body_text.contains(".lte(")
        || body_text.contains("validatePath")
        || body_text.contains("validate_path")
        || body_text.contains("validate_repo_path")
        || body_text.contains("refuse_unlisted_destination")
        || body_text.contains("allowedDirectories")
        || body_text.contains(" > ")
        || body_text.contains(" < ")
        || body_text.contains(" >= ")
        || body_text.contains(" <= ")
}

fn detect_rollback_guard(body_text: &str) -> bool {
    const ROLLBACK_MARKERS: &[&str] = &[
        "ROLLBACK",
        "SAVEPOINT",
        "rollback(",
        ".rollback",
        "rollbackTransaction",
        "rollback_transaction",
        "rollbackSql",
        "rollback_sql",
        "BEGIN TRANSACTION",
        "beginTransaction",
        "begin_transaction",
        "start_transaction",
        "$transaction",
        "db.transaction",
        "conn.transaction",
        "session.begin",
        "withTransaction",
        "with_transaction",
        "withTx",
        "runInTransaction",
        "run_in_transaction",
        "inTransaction",
        "in_transaction",
        "executeTransaction",
        "execute_transaction",
        "atomic(",
        "compensate(",
        "forge_hold",
        "OpHold",
    ];
    ROLLBACK_MARKERS.iter().any(|m| body_text.contains(m))
}

fn detect_tenant_scope_guard(body_text: &str) -> bool {
    const TENANT_MARKERS: &[&str] = &[
        "establishTenantContext",
        "setTenantContext",
        "withTenantContext",
        "withTenant",
        "with_tenant",
        "tenantScope",
        "tenant_scope",
        "requireTenant",
        "require_tenant",
        "assertTenant",
        "assert_tenant",
        "checkTenant",
        "check_tenant",
        "app.tenant",
        "app.org_id",
        "app.household",
        "current_setting('app.",
        "set_config('app.",
        "tenant_id =",
        "tenant_id=$",
        "org_id =",
        "org_id=$",
        "organization_id =",
        "organization_id=$",
        "household_id =",
        "household_id=$",
        "workspace_id =",
        "workspace_id=$",
    ];
    TENANT_MARKERS.iter().any(|m| body_text.contains(m))
}

fn detect_external_untrusted_input(body_text: &str, params: &[ParamInfo]) -> bool {
    let low = body_text.to_ascii_lowercase();
    let untrusted_sources = [
        "request.json",
        "request.body",
        "req.body",
        "req.query",
        "requests.get(",
        "httpx.get(",
        "fetch(",
        "scrape",
        "webpage",
        "email_body",
        "issue_body",
        "pr_body",
        "webhook",
        "untrusted",
        "user_message",
        "user_prompt",
    ];
    if untrusted_sources.iter().any(|s| low.contains(s)) {
        return true;
    }
    params.iter().any(|p| {
        let pn = p.name.to_ascii_lowercase();
        pn.contains("html")
            || pn.contains("email")
            || pn.contains("webpage")
            || pn.contains("document")
            || pn.contains("webhook")
            || pn.contains("user_input")
            || pn.contains("untrusted")
    })
}

fn has_ast_kind(node: Node<'_>, target: &str) -> bool {
    if node.kind() == target {
        return true;
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if has_ast_kind(child, target) {
            return true;
        }
    }
    false
}

pub fn contains_any_symbol(haystack: &str, symbols: &[String]) -> bool {
    symbols.iter().any(|sym| haystack.contains(sym.as_str()))
}

#[derive(Default)]
struct LoopbackScanState {
    loopback_host: Option<String>,
    has_exposed_bind: bool,
}

/// Detect whether every server listener/bind call in a file binds explicitly to loopback
/// (`127.0.0.1`, `localhost`, or `::1`). Fail-closed: if any bind omits a host, uses a
/// dynamic host variable, or binds `0.0.0.0`/`::`, returns `None`.
fn detect_file_loopback_binding(root: Node<'_>, bytes: &[u8], lang: Language) -> Option<String> {
    let mut state = LoopbackScanState::default();
    walk_loopback_bindings(root, bytes, lang, &mut state);
    if !state.has_exposed_bind {
        state.loopback_host
    } else {
        None
    }
}

fn walk_loopback_bindings(
    node: Node<'_>,
    bytes: &[u8],
    lang: Language,
    state: &mut LoopbackScanState,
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
        if let Some(func) = node.child_by_field_name("function") {
            if let Some(args) = node.child_by_field_name("arguments") {
                inspect_listener_bind_call(func, args, bytes, lang, state);
            }
        }
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_loopback_bindings(child, bytes, lang, state);
    }
}

fn inspect_listener_bind_call(
    func: Node<'_>,
    args: Node<'_>,
    bytes: &[u8],
    lang: Language,
    state: &mut LoopbackScanState,
) {
    match lang {
        Language::TypeScript | Language::Tsx | Language::JavaScript | Language::Jsx => {
            let prop_name = if func.kind() == "member_expression" {
                func.child_by_field_name("property")
                    .map(|p| node_text(p, bytes))
                    .unwrap_or("")
            } else {
                ""
            };
            let full_callee = normalize_callee(node_text(func, bytes));
            let is_listen = prop_name == "listen";
            let is_serve = full_callee == "Bun.serve" || full_callee == "Deno.serve";
            if !is_listen && !is_serve {
                return;
            }
            // Ignore non-server `.listen("pg_channel")` where only 1 non-numeric string arg exists
            // unless it looks like a host/path bind or serve call.
            let mut found_host: Option<String> = None;
            let mut cursor = args.walk();
            for child in args.named_children(&mut cursor) {
                if matches!(
                    child.kind(),
                    "arrow_function" | "function_expression" | "function"
                ) {
                    continue;
                }
                if let Some(h) = extract_js_loopback_arg(child, bytes) {
                    found_host = Some(h);
                    break;
                }
            }
            if let Some(h) = found_host {
                if state.loopback_host.is_none() {
                    state.loopback_host = Some(h);
                }
            } else {
                state.has_exposed_bind = true;
            }
        }
        Language::Python => {
            let full_callee = normalize_callee(node_text(func, bytes));
            let tail = full_callee.rsplit('.').next().unwrap_or(&full_callee);
            let is_py_bind = matches!(
                full_callee.as_str(),
                "uvicorn.run"
                    | "hypercorn.run"
                    | "waitress.serve"
                    | "app.run"
                    | "socketio.run"
                    | "socketserver.TCPServer"
                    | "socketserver.ThreadingTCPServer"
            ) || matches!(tail, "HTTPServer" | "ThreadingHTTPServer");
            if !is_py_bind {
                return;
            }
            let mut found_host: Option<String> = None;
            let mut cursor = args.walk();
            for child in args.named_children(&mut cursor) {
                if child.kind() == "keyword_argument" {
                    let k = child
                        .child_by_field_name("name")
                        .map(|n| node_text(n, bytes))
                        .unwrap_or("");
                    if matches!(k, "host" | "hostname" | "listen" | "bind") {
                        if let Some(v) = child.child_by_field_name("value") {
                            if let Some(h) = classify_loopback_host_literal(node_text(v, bytes)) {
                                found_host = Some(h);
                                break;
                            }
                        }
                    }
                } else if child.kind() == "tuple" {
                    if let Some(first) = child.named_child(0) {
                        if let Some(h) = classify_loopback_host_literal(node_text(first, bytes)) {
                            found_host = Some(h);
                            break;
                        }
                    }
                }
            }
            if let Some(h) = found_host {
                if state.loopback_host.is_none() {
                    state.loopback_host = Some(h);
                }
            } else {
                state.has_exposed_bind = true;
            }
        }
        Language::Go => {
            let full_callee = normalize_callee(node_text(func, bytes));
            let tail = full_callee.rsplit('.').next().unwrap_or(&full_callee);
            let is_go_bind = matches!(
                tail,
                "ListenAndServe" | "ListenAndServeTLS" | "Listen"
            ) && (full_callee.contains("http.")
                || full_callee.contains("net.")
                || full_callee.contains("app.")
                || full_callee.contains("server."));
            if !is_go_bind {
                return;
            }
            let mut found_host: Option<String> = None;
            let mut cursor = args.walk();
            for child in args.named_children(&mut cursor) {
                if let Some(h) = classify_loopback_host_literal(node_text(child, bytes)) {
                    found_host = Some(h);
                    break;
                }
            }
            if let Some(h) = found_host {
                if state.loopback_host.is_none() {
                    state.loopback_host = Some(h);
                }
            } else {
                state.has_exposed_bind = true;
            }
        }
        Language::Rust => {
            let full_callee = normalize_callee(node_text(func, bytes));
            let is_rust_bind = full_callee.contains("TcpListener::bind")
                || full_callee.contains("HttpServer::bind")
                || full_callee.ends_with(".bind");
            if !is_rust_bind {
                return;
            }
            let args_raw = node_text(args, bytes);
            // Ignore SQL `.bind(param)` calls that aren't network socket binds
            if full_callee.ends_with(".bind")
                && !full_callee.contains("HttpServer")
                && !full_callee.contains("Server")
                && !args_raw.contains("127.0.0.1")
                && !args_raw.contains("0.0.0.0")
                && !args_raw.contains("localhost")
                && !args_raw.contains("LOCALHOST")
                && !args_raw.contains("UNSPECIFIED")
                && !args_raw.contains("::1")
            {
                return;
            }
            if args_raw.contains("Ipv4Addr::LOCALHOST")
                || args_raw.contains("Ipv6Addr::LOCALHOST")
                || args_raw.contains("[127, 0, 0, 1]")
            {
                if state.loopback_host.is_none() {
                    state.loopback_host = Some("127.0.0.1".to_string());
                }
                return;
            }
            let mut found_host: Option<String> = None;
            let mut cursor = args.walk();
            for child in args.named_children(&mut cursor) {
                if let Some(h) = classify_loopback_host_literal(node_text(child, bytes)) {
                    found_host = Some(h);
                    break;
                }
                if child.kind() == "tuple_expression" {
                    if let Some(first) = child.named_child(0) {
                        if let Some(h) = classify_loopback_host_literal(node_text(first, bytes)) {
                            found_host = Some(h);
                            break;
                        }
                    }
                }
            }
            if let Some(h) = found_host {
                if state.loopback_host.is_none() {
                    state.loopback_host = Some(h);
                }
            } else {
                state.has_exposed_bind = true;
            }
        }
        _ => {}
    }
}

fn extract_js_loopback_arg(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    match node.kind() {
        "string" | "template_string" => classify_loopback_host_literal(node_text(node, bytes)),
        "object" => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if child.kind() == "pair" {
                    let key = child
                        .child_by_field_name("key")
                        .map(|k| {
                            node_text(k, bytes)
                                .trim()
                                .trim_matches('"')
                                .trim_matches('\'')
                        })
                        .unwrap_or("");
                    if matches!(key, "host" | "hostname" | "addr" | "address") {
                        if let Some(val) = child.child_by_field_name("value") {
                            if let Some(h) = classify_loopback_host_literal(node_text(val, bytes)) {
                                return Some(h);
                            }
                        }
                    }
                }
            }
            None
        }
        _ => None,
    }
}

fn classify_loopback_host_literal(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() < 3 {
        return None;
    }
    let quoted = (trimmed.starts_with('"') && trimmed.ends_with('"'))
        || (trimmed.starts_with('\'') && trimmed.ends_with('\''))
        || (trimmed.starts_with('`') && trimmed.ends_with('`'));
    if !quoted {
        return None;
    }
    let inner = trimmed[1..trimmed.len() - 1].trim().to_ascii_lowercase();
    if inner == "127.0.0.1" || inner.starts_with("127.0.0.1:") {
        Some("127.0.0.1".to_string())
    } else if inner == "localhost" || inner.starts_with("localhost:") {
        Some("localhost".to_string())
    } else if inner == "::1" || inner == "[::1]" || inner.starts_with("[::1]:") {
        Some("::1".to_string())
    } else {
        None
    }
}
