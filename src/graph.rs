use crate::ast_extract::FileAnalysis;
use crate::model::{
    extract_snippet, AiToolBlast, CoverageMetrics, DomainPack, EntrypointKind, Finding,
    ObservedGuards, Severity, SinkCategory, SinkRecord,
};
use std::collections::{HashMap, HashSet, VecDeque};

#[derive(Debug, Clone)]
struct FnNodeRef {
    file_idx: usize,
    fn_idx: usize,
    file_path: String,
    fn_name: String,
    start_line: usize,
}

#[derive(Debug, Clone, Default)]
pub struct WorkspacePackage {
    pub dir: String,
    pub exports: HashMap<String, String>,
    pub main_entry: Option<String>,
}

pub struct GraphOutput {
    pub coverage: CoverageMetrics,
    pub sinks: Vec<SinkRecord>,
    pub ai_tools: Vec<AiToolBlast>,
    pub graph_findings: Vec<Finding>,
}

pub fn build_and_analyze_graph(
    analyses: &[FileAnalysis],
    sources_by_path: &HashMap<String, String>,
    extra_sinks: Vec<SinkRecord>,
    workspace_pkgs: &HashMap<String, WorkspacePackage>,
) -> GraphOutput {
    let mut nodes: Vec<FnNodeRef> = Vec::new();
    let mut by_file_and_name: HashMap<(usize, String), usize> = HashMap::new();
    let mut by_short_name: HashMap<String, Vec<usize>> = HashMap::new();

    for (file_idx, fa) in analyses.iter().enumerate() {
        for (fn_idx, f) in fa.functions.iter().enumerate() {
            let id = nodes.len();
            nodes.push(FnNodeRef {
                file_idx,
                fn_idx,
                file_path: fa.rel_path.clone(),
                fn_name: f.name.clone(),
                start_line: f.start_line,
            });
            by_file_and_name.insert((file_idx, f.name.clone()), id);
            if f.name != "<module>"
                && !f.name.starts_with("<anon")
                && !matches!(
                    f.name.as_str(),
                    "get" | "set" | "run" | "main" | "init" | "new" | "handler" | "GET" | "POST"
                )
            {
                by_short_name.entry(f.name.clone()).or_default().push(id);
            }
        }
    }

    // Resolve relative + workspace package imports and barrel re-exports per file
    // so cross-file links stay exact across large monorepos (`apps/*` -> `packages/*`).
    let imported_files = build_imported_files_map(analyses, workspace_pkgs);

    // Build forward and reverse edges
    let mut fwd: Vec<Vec<usize>> = vec![Vec::new(); nodes.len()];
    let mut rev: Vec<Vec<usize>> = vec![Vec::new(); nodes.len()];

    for (src_id, nref) in nodes.iter().enumerate() {
        let f = &analyses[nref.file_idx].functions[nref.fn_idx];
        let mut linked: HashSet<usize> = HashSet::new();
        for call in &f.calls {
            let tail = call
                .callee
                .rsplit(['.', ':'])
                .next()
                .unwrap_or(&call.callee);
            let is_method_on_other_receiver = call.callee.contains('.')
                && !call.callee.starts_with("self.")
                && !call.callee.starts_with("this.");
            if is_method_on_other_receiver {
                // Allow high-specificity domain method dispatch (`companion.turn`, `deps.log.append`, `claims.assert`)
                // prioritizing direct imports and same-package/same-monorepo-root definitions BEFORE checking cardinality.
                let is_generic_stdlib = tail.len() < 4
                    || matches!(
                        tail,
                        "push" | "pop" | "map" | "filter" | "slice" | "join" | "split" | "trim"
                            | "keys" | "values" | "entries" | "find" | "some" | "every" | "includes"
                            | "indexOf" | "forEach" | "then" | "catch" | "finally" | "write" | "end"
                            | "close" | "send" | "json" | "text" | "stringify" | "parse" | "test"
                            | "exec" | "match" | "replace" | "startsWith" | "endsWith" | "toString"
                            | "valueOf" | "toLowerCase" | "toUpperCase" | "sort" | "reverse"
                            | "concat" | "assign" | "create" | "from" | "warn" | "error" | "info"
                            | "debug" | "delete" | "clear" | "next" | "resolve" | "reject" | "format"
                            | "query" | "execute" | "fetch" | "listen" | "emit" | "once" | "status"
                    );
                if is_generic_stdlib {
                    continue;
                }
                if let Some(cands) = by_short_name.get(tail) {
                    let resolved = resolve_scoped_candidates(
                        src_id,
                        cands,
                        &nodes,
                        analyses,
                        &imported_files,
                        2,
                    );
                    for dst_id in resolved {
                        if linked.insert(dst_id) {
                            fwd[src_id].push(dst_id);
                            rev[dst_id].push(src_id);
                        }
                    }
                }
                continue;
            }

            // Prefer same-file match first for high call-graph precision
            if let Some(&dst_id) = by_file_and_name.get(&(nref.file_idx, tail.to_string())) {
                if dst_id != src_id && linked.insert(dst_id) {
                    fwd[src_id].push(dst_id);
                    rev[dst_id].push(src_id);
                }
                continue;
            }

            // Cross-file resolution: prioritize direct imports and same-package/monorepo-root candidates
            // BEFORE applying the <= 3 cardinality cap so sibling evals/packages never drown out production edges.
            if let Some(cands) = by_short_name.get(tail) {
                let resolved = resolve_scoped_candidates(
                    src_id,
                    cands,
                    &nodes,
                    analyses,
                    &imported_files,
                    3,
                );
                for dst_id in resolved {
                    if linked.insert(dst_id) {
                        fwd[src_id].push(dst_id);
                        rev[dst_id].push(src_id);
                    }
                }
            }
        }
    }

    let mut sinks: Vec<SinkRecord> = extra_sinks;
    let mut graph_findings: Vec<Finding> = Vec::new();
    let mut seen_rule_keys: HashSet<(String, String, usize)> = HashSet::new();

    // 1. Sink-First Reverse Trace from every critical sink
    for (node_id, nref) in nodes.iter().enumerate() {
        let fa = &analyses[nref.file_idx];
        let f = &fa.functions[nref.fn_idx];
        let source = sources_by_path
            .get(&fa.rel_path)
            .map(String::as_str)
            .unwrap_or("");

        for call in &f.calls {
            let Some(ref sm) = call.sink_match else {
                continue;
            };

            let (rev_eps, any_path_forge) = trace_back_to_entrypoints(node_id, &rev, &nodes, analyses);
            let verified = f.has_forge_wrapper || fa.is_isolated_relay || any_path_forge;
            let (matched_code, snippet) = extract_snippet(source, call.line);

            let ep_labels: Vec<String> = rev_eps
                .iter()
                .map(|(ep_id, _chain)| {
                    let ep_ref = &nodes[*ep_id];
                    let ep_fn = &analyses[ep_ref.file_idx].functions[ep_ref.fn_idx];
                    format!(
                        "{} ({}:{})",
                        if ep_fn.entrypoint_label.is_empty() {
                            &ep_fn.name
                        } else {
                            &ep_fn.entrypoint_label
                        },
                        ep_ref.file_path,
                        ep_ref.start_line
                    )
                })
                .collect();

            let is_parameterized_sql = sm.category == SinkCategory::DbMutation
                && (!call.has_dynamic_arg
                    || call.args_text.contains("$1")
                    || call.args_text.contains(", ["));
            let observed_guards = compute_sink_observed_guards(
                node_id,
                verified,
                sm.is_upsert_only,
                is_parameterized_sql,
                &rev_eps,
                &rev,
                &nodes,
                analyses,
            );

            sinks.push(SinkRecord {
                rule_id: sm.rule_id.clone(),
                category: sm.category,
                domain: sm.domain,
                file: fa.rel_path.clone(),
                line: call.line,
                function_name: f.name.clone(),
                callee: call.callee.clone(),
                verified_by_forge: verified,
                matched_code: matched_code.clone(),
                snippet: snippet.clone(),
                reachable_entrypoints: ep_labels,
                observed_guards,
            });

            // Flag unverified Payment or Hardware Actuator bypasses (highest-value Forge airlock targets!)
            if !verified
                && matches!(
                    sm.category,
                    SinkCategory::Payment | SinkCategory::HardwareActuator
                )
            {
                let key = (
                    format!("SINK_BYPASS_{:?}", sm.category),
                    fa.rel_path.clone(),
                    call.line,
                );
                if seen_rule_keys.insert(key) {
                    let mut chain = rev_eps
                        .first()
                        .map(|(_, c)| format_chain(c, &nodes))
                        .unwrap_or_else(|| {
                            vec![format!("{} ({}:{})", f.name, fa.rel_path, f.start_line)]
                        });
                    chain.push(format!("{} ({}:{})", call.callee, fa.rel_path, call.line));

                    let (rule_id, title, attack) = match sm.category {
                        SinkCategory::Payment => (
                            "SINK_BYPASS_PAYMENT",
                            format!(
                                "Unverified direct payment sink `{}` bypasses Forge airlock",
                                call.callee
                            ),
                            "Application code invokes a real money-movement API directly without a formally verified conservation/idempotency kernel or signed Forge baton; logic bugs or retries can double-charge or drain funds.",
                        ),
                        _ => (
                            "SINK_BYPASS_ACTUATOR",
                            format!(
                                "Direct physical actuator sink `{}` without verified safety envelope",
                                call.callee
                            ),
                            "Application/agent code sends raw physical actuator or flight-control commands directly without a formally verified bounds-clamping kernel.",
                        ),
                    };

                    let all_eps_loopback = !rev_eps.is_empty()
                        && rev_eps
                            .iter()
                            .all(|(ep_id, _)| analyses[nodes[*ep_id].file_idx].loopback_bind_host.is_some());
                    let loopback_note = if all_eps_loopback {
                        let host = analyses[nodes[rev_eps[0].0].file_idx]
                            .loopback_bind_host
                            .as_deref()
                            .unwrap_or("127.0.0.1");
                        format!(" All reachable listeners bind explicitly to loopback ({host}); downgraded from CRITICAL to HIGH.")
                    } else {
                        String::new()
                    };

                    graph_findings.push(Finding {
                        rule_id: rule_id.to_string(),
                        title,
                        severity: if !rev_eps.is_empty() && !all_eps_loopback {
                            Severity::Critical
                        } else {
                            Severity::High
                        },
                        domain: sm.domain,
                        file: fa.rel_path.clone(),
                        line: call.line,
                        matched_code,
                        snippet,
                        attack_vector: attack.to_string(),
                        rationale: if rev_eps.is_empty() {
                            format!(
                                "Critical {} sink `{}` has no Forge airlock/relay mediation on its call path.",
                                sm.category.label(),
                                call.callee
                            )
                        } else {
                            format!(
                                "Critical {} sink `{}` is reachable from {} entrypoint(s) with zero Forge airlock mediation.{loopback_note}",
                                sm.category.label(),
                                call.callee,
                                rev_eps.len()
                            )
                        },
                        remediation: "Route this sink through an isolated `forge-relay` sidecar gated by a verified Forge kernel (`forge-scan init` generates the starter `forge.yaml`).".to_string(),
                        call_chain: chain,
                        sink_category: Some(sm.category),
                        loopback_only: all_eps_loopback,
                    });
                }
            }
        }
    }

    // 2. Entrypoint-Driven Forward Checks: Auth/IDOR, Webhook Idempotency, Paid-API Drain, AI Tool Blast Radius
    let mut ai_tools: Vec<AiToolBlast> = Vec::new();
    let mut ep_findings: Vec<EntrypointFinding> = Vec::new();

    for (ep_id, ep_ref) in nodes.iter().enumerate() {
        let fa = &analyses[ep_ref.file_idx];
        let f = &fa.functions[ep_ref.fn_idx];
        if f.entrypoints.is_empty() {
            continue;
        }
        let source = sources_by_path
            .get(&fa.rel_path)
            .map(String::as_str)
            .unwrap_or("");

        let reachable = trace_forward_sinks(ep_id, &fwd, &nodes, analyses);

        // 2a. Auth / IDOR Waypoint on mutating HTTP routes
        if f.entrypoints.contains(&EntrypointKind::HttpRoute)
            && !f.entrypoints.contains(&EntrypointKind::Webhook)
            && !f.is_read_only_http_get
            && !f.is_auth_or_health_route
        {
            if let Some(hit) = reachable.iter().find(|r| {
                matches!(
                    r.category,
                    SinkCategory::Payment
                        | SinkCategory::DbMutation
                        | SinkCategory::OutboundComms
                        | SinkCategory::HardwareActuator
                ) && !r.any_auth_on_path
                    && !fa.has_file_auth_guard
                    && !r.any_forge_on_path
            }) {
                let key = (
                    "AUTH_IDOR_WAYPOINT".to_string(),
                    fa.rel_path.clone(),
                    f.start_line,
                );
                if seen_rule_keys.insert(key) {
                    let (matched_code, snippet) = extract_snippet(source, f.start_line);
                    let mut chain = format_chain(&hit.chain, &nodes);
                    chain.push(format!("{} ({}:{})", hit.callee, hit.sink_file, hit.sink_line));
                    let ep_label = if f.entrypoint_label.is_empty() {
                        &f.name
                    } else {
                        &f.entrypoint_label
                    };
                    let (severity, loopback_only, title, rationale) =
                        if let Some(host) = fa.loopback_bind_host.as_deref() {
                            (
                                Severity::Medium,
                                true,
                                format!(
                                    "Mutating route `{ep_label}` reaches `{}` with no auth/tenant guard [loopback: {host}]",
                                    hit.callee
                                ),
                                format!(
                                    "Route handler `{}` reaches {} sink `{}` without any detected session/JWT/auth dependency or tenant ownership check. Listener binds explicitly to loopback ({host}); downgraded from CRITICAL to MEDIUM because remote network callers cannot reach it directly.",
                                    f.name,
                                    hit.category.label(),
                                    hit.callee
                                ),
                            )
                        } else {
                            (
                                Severity::Critical,
                                false,
                                format!(
                                    "Mutating route `{ep_label}` reaches `{}` with no auth/tenant guard",
                                    hit.callee
                                ),
                                format!(
                                    "Route handler `{}` reaches {} sink `{}` without any detected session/JWT/auth dependency or tenant ownership check.",
                                    f.name,
                                    hit.category.label(),
                                    hit.callee
                                ),
                            )
                        };
                    ep_findings.push(EntrypointFinding {
                        ep_node: ep_id,
                        chain_nodes: hit.chain.clone(),
                        finding: Finding {
                            rule_id: "AUTH_IDOR_WAYPOINT".to_string(),
                            title,
                            severity,
                            domain: hit.domain,
                            file: fa.rel_path.clone(),
                            line: f.start_line,
                            matched_code,
                            snippet,
                            attack_vector: format!(
                                "An unauthenticated or cross-tenant caller can hit this mutating endpoint and directly trigger `{}` (IDOR / unauthorized state mutation).",
                                hit.callee
                            ),
                            rationale,
                            remediation: "Enforce authentication (`getUser`/`getSession`/`Depends(get_current_user)`) and explicit tenant ownership verification before reaching state-mutating sinks.".to_string(),
                            call_chain: chain,
                            sink_category: Some(hit.category),
                            loopback_only,
                        },
                    });
                }
            }
        }

        // 2b. Webhook / Queue Idempotency check
        if f.entrypoints.contains(&EntrypointKind::Webhook)
            || f.entrypoints.contains(&EntrypointKind::CronWorker)
        {
            if let Some(hit) = reachable.iter().find(|r| {
                matches!(
                    r.category,
                    SinkCategory::Payment | SinkCategory::DbMutation | SinkCategory::OutboundComms
                ) && !r.is_upsert_only
                    && !r.any_idempotency_on_path
                    && !r.any_forge_on_path
            }) {
                let key = (
                    "WEBHOOK_MISSING_IDEMPOTENCY".to_string(),
                    fa.rel_path.clone(),
                    f.start_line,
                );
                if seen_rule_keys.insert(key) {
                    let (matched_code, snippet) = extract_snippet(source, f.start_line);
                    let mut chain = format_chain(&hit.chain, &nodes);
                    chain.push(format!("{} ({}:{})", hit.callee, hit.sink_file, hit.sink_line));
                    ep_findings.push(EntrypointFinding {
                        ep_node: ep_id,
                        chain_nodes: hit.chain.clone(),
                        finding: Finding {
                            rule_id: "WEBHOOK_MISSING_IDEMPOTENCY".to_string(),
                            title: format!(
                                "Webhook/worker `{}` mutates state via `{}` without event_id dedup",
                                f.name, hit.callee
                            ),
                            severity: Severity::High,
                            domain: DomainPack::CommerceLedger,
                            file: fa.rel_path.clone(),
                            line: f.start_line,
                            matched_code,
                            snippet,
                            attack_vector: "Stripe, Twilio, SQS, and Kafka guarantee at-least-once delivery; duplicate webhook retries will re-execute this mutation (double credit, duplicate refund, or spam messages).".to_string(),
                            rationale: format!(
                                "Handler `{}` triggers non-upsert sink `{}` with no `event_id`/`tx_id`/`idempotency_key` deduplication guard on the call path.",
                                f.name, hit.callee
                            ),
                            remediation: "Persist and atomically check `event.id` / `tx_id` (`INSERT ... ON CONFLICT DO NOTHING`) or route through a Forge idempotent finality cell (`TxFresh`).".to_string(),
                            call_chain: chain,
                            sink_category: Some(hit.category),
                            loopback_only: false,
                        },
                    });
                }
            }
        }

        // 2c. Paid-API / LLM Drain check
        if f.entrypoints.contains(&EntrypointKind::HttpRoute) {
            if let Some(hit) = reachable.iter().find(|r| {
                matches!(
                    r.category,
                    SinkCategory::PaidLlmApi | SinkCategory::OutboundComms
                ) && !r.any_rate_limit_on_path
                    && !fa.has_file_rate_limit
                    && !r.any_forge_on_path
            }) {
                let key = (
                    "PAID_API_UNBOUNDED_DRAIN".to_string(),
                    fa.rel_path.clone(),
                    f.start_line,
                );
                if seen_rule_keys.insert(key) {
                    let (matched_code, snippet) = extract_snippet(source, f.start_line);
                    let mut chain = format_chain(&hit.chain, &nodes);
                    chain.push(format!("{} ({}:{})", hit.callee, hit.sink_file, hit.sink_line));
                    let (severity, loopback_only, title, rationale) =
                        if let Some(host) = fa.loopback_bind_host.as_deref() {
                            (
                                Severity::Low,
                                true,
                                format!(
                                    "Route `{}` reaches metered API `{}` with no rate limit or token cap [loopback: {host}]",
                                    f.name, hit.callee
                                ),
                                format!(
                                    "Endpoint `{}` invokes metered sink `{}` without any detected rate limiter, quota check, or `max_tokens` ceiling. Listener binds explicitly to loopback ({host}); downgraded from HIGH to LOW.",
                                    f.name, hit.callee
                                ),
                            )
                        } else {
                            (
                                Severity::High,
                                false,
                                format!(
                                    "Route `{}` reaches metered API `{}` with no rate limit or token cap",
                                    f.name, hit.callee
                                ),
                                format!(
                                    "Endpoint `{}` invokes metered sink `{}` without any detected rate limiter, quota check, or `max_tokens` ceiling.",
                                    f.name, hit.callee
                                ),
                            )
                        };
                    ep_findings.push(EntrypointFinding {
                        ep_node: ep_id,
                        chain_nodes: hit.chain.clone(),
                        finding: Finding {
                            rule_id: "PAID_API_UNBOUNDED_DRAIN".to_string(),
                            title,
                            severity,
                            domain: DomainPack::AiMcpAgent,
                            file: fa.rel_path.clone(),
                            line: f.start_line,
                            matched_code,
                            snippet,
                            attack_vector: format!(
                                "Automated callers can repeatedly hit `{}` to trigger unbounded `{}` billing (denial-of-wallet / SMS pumping / LLM token exhaustion).",
                                f.name, hit.callee
                            ),
                            rationale,
                            remediation: "Attach per-user/IP rate limiting, explicit `max_tokens` ceilings, or a Forge quota guardrail cell.".to_string(),
                            call_chain: chain,
                            sink_category: Some(hit.category),
                            loopback_only,
                        },
                    });
                }
            }
        }

        // 2d. AI / MCP Tool Blast Radius + Unclamped Parameters
        if f.entrypoints.contains(&EntrypointKind::AiTool) {
            let callee_clamped = fwd[ep_id]
                .iter()
                .any(|&cid| analyses[nodes[cid].file_idx].functions[nodes[cid].fn_idx].has_numeric_clamp);
            let unclamped_params = if callee_clamped {
                Vec::new()
            } else {
                find_unclamped_sensitive_params(f)
            };
            let sink_labels: Vec<String> = reachable
                .iter()
                .map(|r| format!("{} [{}] ({}:{})", r.callee, r.category.label(), r.sink_file, r.sink_line))
                .collect();

            let tool_verified = f.has_forge_wrapper
                || fa.is_isolated_relay
                || (!reachable.is_empty() && reachable.iter().all(|r| r.any_forge_on_path));
            let tool_observed = if tool_verified {
                ObservedGuards::all_verified()
            } else {
                ObservedGuards {
                    auth: f.has_auth_guard
                        || fa.has_file_auth_guard
                        || (!reachable.is_empty() && reachable.iter().all(|r| r.any_auth_on_path)),
                    idempotency: f.has_idempotency_guard
                        || (!reachable.is_empty()
                            && reachable.iter().all(|r| r.any_idempotency_on_path)),
                    rollback: f.has_rollback_guard,
                    rate_limit: f.has_rate_limit_guard
                        || fa.has_file_rate_limit
                        || (!reachable.is_empty()
                            && reachable.iter().all(|r| r.any_rate_limit_on_path)),
                    tx_lock: f.has_tx_lock,
                    numeric_clamp: (f.has_numeric_clamp || callee_clamped)
                        && unclamped_params.is_empty(),
                    parameterized_sql: false,
                    tenant_scope: f.has_tenant_scope_guard,
                }
            };

            ai_tools.push(AiToolBlast {
                name: f.name.clone(),
                file: fa.rel_path.clone(),
                line: f.start_line,
                framework: f
                    .ai_tool_framework
                    .clone()
                    .unwrap_or_else(|| "AI/MCP Tool".to_string()),
                unclamped_params: unclamped_params.clone(),
                reachable_sinks: sink_labels.clone(),
                prompt_taint_risk: f.has_llm_tool_binding && f.has_external_untrusted_input,
                verified_by_forge: tool_verified,
                observed_guards: tool_observed,
            });

            if let Some(worst) = reachable.iter().find(|r| !r.any_forge_on_path) {
                let key = (
                    "AI_TOOL_BLAST_RADIUS".to_string(),
                    fa.rel_path.clone(),
                    f.start_line,
                );
                if seen_rule_keys.insert(key) {
                    let (matched_code, snippet) = extract_snippet(source, f.start_line);
                    let mut chain = format_chain(&worst.chain, &nodes);
                    chain.push(format!(
                        "{} ({}:{})",
                        worst.callee, worst.sink_file, worst.sink_line
                    ));
                    let sev = if matches!(
                        worst.category,
                        SinkCategory::Payment
                            | SinkCategory::HardwareActuator
                            | SinkCategory::DynamicEscape
                    ) {
                        Severity::Critical
                    } else {
                        Severity::High
                    };
                    ep_findings.push(EntrypointFinding {
                        ep_node: ep_id,
                        chain_nodes: worst.chain.clone(),
                        finding: Finding {
                            rule_id: "AI_TOOL_BLAST_RADIUS".to_string(),
                            title: format!(
                                "AI/MCP tool `{}` reaches unguarded {} sink `{}`",
                                f.name,
                                worst.category.label(),
                                worst.callee
                            ),
                            severity: sev,
                            domain: DomainPack::AiMcpAgent,
                            file: fa.rel_path.clone(),
                            line: f.start_line,
                            matched_code,
                            snippet,
                            attack_vector: format!(
                                "A prompt-injected or hallucinating agent can invoke tool `{}` to directly execute `{}` with attacker-steered parameters.",
                                f.name, worst.callee
                            ),
                            rationale: format!(
                                "Tool `{}` has an unmediated call path to `{}` (total reachable sinks: {}).",
                                f.name,
                                worst.callee,
                                reachable.len()
                            ),
                            remediation: "Gate tool execution behind a deterministic Forge airlock kernel enforcing hard caps, allowlists, and human/policy approval.".to_string(),
                            call_chain: chain,
                            sink_category: Some(worst.category),
                            loopback_only: false,
                        },
                    });
                }
            }

            if !unclamped_params.is_empty() && !f.has_forge_wrapper {
                let key = (
                    "AI_TOOL_UNCLAMPED_ARG".to_string(),
                    fa.rel_path.clone(),
                    f.start_line,
                );
                if seen_rule_keys.insert(key) {
                    let (matched_code, snippet) = extract_snippet(source, f.start_line);
                    graph_findings.push(Finding {
                        rule_id: "AI_TOOL_UNCLAMPED_ARG".to_string(),
                        title: format!(
                            "AI/MCP tool `{}` accepts unclamped parameter(s): {}",
                            f.name,
                            unclamped_params.join(", ")
                        ),
                        severity: Severity::High,
                        domain: DomainPack::AiMcpAgent,
                        file: fa.rel_path.clone(),
                        line: f.start_line,
                        matched_code,
                        snippet,
                        attack_vector: format!(
                            "An LLM can supply extreme, negative, path-traversal, or resource-exhausting values for `{}` because the tool enforces no numeric range or resource clamp.",
                            unclamped_params.join(", ")
                        ),
                        rationale: format!(
                            "Sensitive parameter(s) [{}] in AI tool `{}` have no bounds comparison, `min`/`max`, `Field(ge/le)`, or Forge kernel validation.",
                            unclamped_params.join(", "),
                            f.name
                        ),
                        remediation: "Validate and clamp all numeric/resource tool inputs explicitly (e.g., `0 < amount <= MAX_LIMIT`, path allowlist) or verify them inside a Forge guardrail kernel.".to_string(),
                        call_chain: vec![format!("{} ({}:{})", f.name, fa.rel_path, f.start_line)],
                        sink_category: None,
                        loopback_only: false,
                    });
                }
            }
        }
    }

    // Collapse subsumed inner entrypoint hops (emit only the outermost entrypoint chain for the same rule)
    let collapsed_ep_findings = collapse_subsumed_entrypoint_findings(ep_findings);
    graph_findings.extend(collapsed_ep_findings);

    // 2e. Async Check -> Slow-Await -> Write Race (with caller lock check + sibling consistency amplifier)
    for (node_id, nref) in nodes.iter().enumerate() {
        let fa = &analyses[nref.file_idx];
        let f = &fa.functions[nref.fn_idx];
        let Some(ref caw) = f.reliability.check_await_write else {
            continue;
        };
        if f.has_forge_wrapper
            || fa.is_isolated_relay
            || has_enclosing_inflight_lock(node_id, &rev, &nodes, analyses)
        {
            continue;
        }

        let (rev_eps, any_path_forge) = trace_back_to_entrypoints(node_id, &rev, &nodes, analyses);
        if any_path_forge {
            continue;
        }
        let locked_siblings: Vec<&str> = fa
            .functions
            .iter()
            .filter(|sib| {
                sib.name != f.name
                    && sib.name != "<module>"
                    && !sib.name.starts_with("<anon")
                    && sib.reliability.has_inflight_lock
            })
            .map(|sib| sib.name.as_str())
            .collect();

        let reachable_from_ep = !rev_eps.is_empty() || !f.entrypoints.is_empty();
        if !reachable_from_ep && locked_siblings.is_empty() {
            continue;
        }

        let key = (
            "ASYNC_CHECK_AWAIT_WRITE_RACE".to_string(),
            fa.rel_path.clone(),
            caw.write_line,
        );
        if seen_rule_keys.insert(key) {
            let source = sources_by_path
                .get(&fa.rel_path)
                .map(String::as_str)
                .unwrap_or("");
            let (matched_code, snippet) = extract_snippet(source, caw.write_line);
            let mut chain = rev_eps
                .first()
                .map(|(_, c)| format_chain(c, &nodes))
                .unwrap_or_else(|| {
                    vec![format!("{} ({}:{})", f.name, fa.rel_path, f.start_line)]
                });
            chain.push(format!("{} ({}:{})", caw.write_desc, fa.rel_path, caw.write_line));

            let severity = if reachable_from_ep && locked_siblings.len() >= 2 {
                Severity::Critical
            } else {
                Severity::High
            };
            let sibling_note = if locked_siblings.is_empty() {
                String::new()
            } else {
                format!(
                    " Sibling method(s) [{}] in `{}` serialize mutations with an in-flight/DB lock, while `{}` skips it.",
                    locked_siblings.join(", "),
                    fa.rel_path,
                    f.name
                )
            };

            graph_findings.push(Finding {
                rule_id: "ASYNC_CHECK_AWAIT_WRITE_RACE".to_string(),
                title: format!(
                    "Async Check → Slow-Await → Write race in `{}` without in-flight or DB lock",
                    f.name
                ),
                severity,
                domain: DomainPack::CommerceLedger,
                file: fa.rel_path.clone(),
                line: caw.write_line,
                matched_code,
                snippet,
                attack_vector: format!(
                    "Two concurrent requests pass the existence check after `{}`, both yield across slow I/O (`{}`), and both proceed to `{}` — causing duplicate side effects, double-sends, or double-writes.",
                    caw.read_desc, caw.slow_await_desc, caw.write_desc
                ),
                rationale: format!(
                    "Function `{}` performs Check (`{}`) -> Slow-Await (`{}`) -> Write (`{}`) with no enclosing in-flight Map lock, `SELECT ... FOR UPDATE`, or `pg_advisory_xact_lock`.{sibling_note}",
                    f.name, caw.read_desc, caw.slow_await_desc, caw.write_desc
                ),
                remediation: "Serialize per-key execution with an in-flight lock or Postgres advisory lock (`pg_advisory_xact_lock`), return `inserted: boolean` from `ON CONFLICT DO NOTHING`, and verify live with `forge-scan fuzz --workers 20`.".to_string(),
                call_chain: chain,
                sink_category: Some(SinkCategory::DbMutation),
                loopback_only: false,
            });
        }
    }

    // 2f. Unmapped Token/Signature Verifier Error Leaking into HTTP 500
    for (node_id, nref) in nodes.iter().enumerate() {
        let fa = &analyses[nref.file_idx];
        let f = &fa.functions[nref.fn_idx];
        let Some(ref catch_info) = f.reliability.catch_500 else {
            continue;
        };
        let is_http_handler = f.entrypoints.contains(&EntrypointKind::HttpRoute)
            || f.name.to_ascii_lowercase().starts_with("handle")
            || f.params
                .iter()
                .any(|p| matches!(p.name.as_str(), "req" | "request" | "res" | "response"));
        if !is_http_handler {
            continue;
        }

        let reachable_verifiers = find_reachable_untyped_verify_throws(node_id, &fwd, &nodes, analyses);
        for (v_node, chain_ids, prefixes) in reachable_verifiers {
            let unmapped: Vec<&String> = prefixes
                .iter()
                .filter(|p| !catch_info.catch_text_lower.contains(p.as_str()))
                .collect();
            if unmapped.is_empty() {
                continue;
            }
            let v_ref = &nodes[v_node];
            let v_fn = &analyses[v_ref.file_idx].functions[v_ref.fn_idx];
            let key = (
                "VERIFY_ERROR_UNMAPPED_500".to_string(),
                fa.rel_path.clone(),
                catch_info.catch_line,
            );
            if seen_rule_keys.insert(key) {
                let source = sources_by_path
                    .get(&fa.rel_path)
                    .map(String::as_str)
                    .unwrap_or("");
                let (matched_code, snippet) = extract_snippet(source, catch_info.catch_line);
                let chain = format_chain(&chain_ids, &nodes);
                let unmapped_list: Vec<&str> = unmapped.iter().map(|s| s.as_str()).collect();
                graph_findings.push(Finding {
                    rule_id: "VERIFY_ERROR_UNMAPPED_500".to_string(),
                    title: format!(
                        "Untyped token-verification error from `{}` falls into HTTP 500 in `{}`",
                        v_fn.name, f.name
                    ),
                    severity: Severity::High,
                    domain: DomainPack::WebAuthSupabase,
                    file: fa.rel_path.clone(),
                    line: catch_info.catch_line,
                    matched_code,
                    snippet,
                    attack_vector: format!(
                        "A malformed or tampered client token causes `{}` to throw an untyped error (`{}`), which bypasses `{}`'s 400/401 error mappers and triggers HTTP 500 alerts / retry storms.",
                        v_fn.name,
                        unmapped_list.join(", "),
                        f.name
                    ),
                    rationale: format!(
                        "Route `{}` catches errors and defaults to HTTP 500, but never maps `{}` thrown by reachable verifier `{}` ({}:{}) to 400/401.",
                        f.name,
                        unmapped_list.join(", "),
                        v_fn.name,
                        v_ref.file_path,
                        v_ref.start_line
                    ),
                    remediation: format!(
                        "Throw a typed `BadRequest`/`Unauthorized` error from `{}` or explicitly map `{}` to HTTP 400/401 in `{}`'s `catch` block.",
                        v_fn.name,
                        unmapped_list.join(", "),
                        f.name
                    ),
                    call_chain: chain,
                    sink_category: None,
                    loopback_only: false,
                });
                break;
            }
        }
    }

    // 3. Compute exact Verified Sink Coverage %
    let total_critical_sinks = sinks.len();
    let verified_sinks = sinks.iter().filter(|s| s.verified_by_forge).count();
    let unverified_sinks = total_critical_sinks.saturating_sub(verified_sinks);
    let verified_sink_coverage_pct = if total_critical_sinks == 0 {
        100.0
    } else {
        (verified_sinks as f64 / total_critical_sinks as f64) * 100.0
    };
    let sinks_reachable_from_entrypoints = sinks
        .iter()
        .filter(|s| !s.reachable_entrypoints.is_empty())
        .count();
    let ai_tools_discovered = ai_tools.len();
    let ai_tools_reaching_sinks = ai_tools
        .iter()
        .filter(|t| !t.reachable_sinks.is_empty())
        .count();

    GraphOutput {
        coverage: CoverageMetrics {
            total_critical_sinks,
            verified_sinks,
            unverified_sinks,
            verified_sink_coverage_pct,
            sinks_reachable_from_entrypoints,
            ai_tools_discovered,
            ai_tools_reaching_sinks,
        },
        sinks,
        ai_tools,
        graph_findings,
    }
}

fn find_unclamped_sensitive_params(f: &crate::ast_extract::FunctionInfo) -> Vec<String> {
    if f.has_numeric_clamp {
        return Vec::new();
    }
    let sensitive = [
        "amount", "price", "quantity", "qty", "count", "limit", "max_results", "budget", "refund",
        "dose", "dosage", "altitude", "speed", "throttle", "velocity", "path", "file_path",
        "filepath", "filename", "directory", "dir", "url", "command", "cmd", "sql", "query",
    ];
    let mut out = Vec::new();
    for p in &f.params {
        let pn = p.name.to_ascii_lowercase();
        if sensitive.iter().any(|s| pn == *s || pn.ends_with(&format!("_{s}"))) {
            if p.type_hint.is_empty() {
                out.push(p.name.clone());
            } else {
                out.push(format!("{}: {}", p.name, p.type_hint));
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn compute_sink_observed_guards(
    node_id: usize,
    verified: bool,
    is_upsert_only: bool,
    is_parameterized_sql: bool,
    rev_eps: &[(usize, Vec<usize>)],
    rev: &[Vec<usize>],
    nodes: &[FnNodeRef],
    analyses: &[FileAnalysis],
) -> ObservedGuards {
    if verified {
        return ObservedGuards::all_verified();
    }
    let path_has = |path: &[usize],
                    pred: &dyn Fn(&FileAnalysis, &crate::ast_extract::FunctionInfo) -> bool|
     -> bool {
        path.iter().any(|&nid| {
            let nref = &nodes[nid];
            let fa = &analyses[nref.file_idx];
            let f = &fa.functions[nref.fn_idx];
            pred(fa, f)
        })
    };
    if !rev_eps.is_empty() {
        ObservedGuards {
            auth: rev_eps
                .iter()
                .all(|(_, p)| path_has(p, &|_, f| f.has_auth_guard)),
            idempotency: is_upsert_only
                || rev_eps
                    .iter()
                    .all(|(_, p)| path_has(p, &|_, f| f.has_idempotency_guard)),
            rollback: rev_eps
                .iter()
                .all(|(_, p)| path_has(p, &|_, f| f.has_rollback_guard)),
            rate_limit: rev_eps
                .iter()
                .all(|(_, p)| path_has(p, &|_, f| f.has_rate_limit_guard)),
            tx_lock: rev_eps
                .iter()
                .all(|(_, p)| path_has(p, &|_, f| f.has_tx_lock)),
            numeric_clamp: rev_eps
                .iter()
                .all(|(_, p)| path_has(p, &|_, f| f.has_numeric_clamp)),
            parameterized_sql: is_parameterized_sql,
            tenant_scope: rev_eps
                .iter()
                .all(|(_, p)| path_has(p, &|_, f| f.has_tenant_scope_guard)),
        }
    } else {
        let single = [node_id];
        let caller_has_rollback = rev[node_id].iter().any(|&cid| {
            let cref = &nodes[cid];
            analyses[cref.file_idx].functions[cref.fn_idx].has_rollback_guard
        });
        let caller_has_tenant = rev[node_id].iter().any(|&cid| {
            let cref = &nodes[cid];
            analyses[cref.file_idx].functions[cref.fn_idx].has_tenant_scope_guard
        });
        ObservedGuards {
            auth: path_has(&single, &|fa, f| f.has_auth_guard || fa.has_file_auth_guard),
            idempotency: is_upsert_only || path_has(&single, &|_, f| f.has_idempotency_guard),
            rollback: path_has(&single, &|fa, f| {
                f.has_rollback_guard || fa.has_file_rollback_guard
            }) || caller_has_rollback,
            rate_limit: path_has(&single, &|fa, f| {
                f.has_rate_limit_guard || fa.has_file_rate_limit
            }),
            tx_lock: path_has(&single, &|_, f| f.has_tx_lock),
            numeric_clamp: path_has(&single, &|_, f| f.has_numeric_clamp),
            parameterized_sql: is_parameterized_sql,
            tenant_scope: path_has(&single, &|_, f| f.has_tenant_scope_guard) || caller_has_tenant,
        }
    }
}

fn trace_back_to_entrypoints(
    sink_node: usize,
    rev: &[Vec<usize>],
    nodes: &[FnNodeRef],
    analyses: &[FileAnalysis],
) -> (Vec<(usize, Vec<usize>)>, bool) {
    let mut visited: HashSet<usize> = HashSet::new();
    let mut queue: VecDeque<(usize, Vec<usize>, bool)> = VecDeque::new();
    let init_forge = analyses[nodes[sink_node].file_idx].functions[nodes[sink_node].fn_idx]
        .has_forge_wrapper;
    queue.push_back((sink_node, vec![sink_node], init_forge));
    visited.insert(sink_node);

    let mut found = Vec::new();
    let mut any_forge = init_forge;

    while let Some((curr, path, seen_forge)) = queue.pop_front() {
        let nref = &nodes[curr];
        let f = &analyses[nref.file_idx].functions[nref.fn_idx];
        let cur_forge = seen_forge || f.has_forge_wrapper;
        if cur_forge {
            any_forge = true;
        }
        if !f.entrypoints.is_empty() {
            let mut forward_path = path.clone();
            forward_path.reverse();
            found.push((curr, forward_path));
        }
        if path.len() >= 8 {
            continue;
        }
        for &caller in &rev[curr] {
            if visited.insert(caller) {
                let mut next_path = path.clone();
                next_path.push(caller);
                queue.push_back((caller, next_path, cur_forge));
            }
        }
    }
    let collapsed = collapse_subsumed_rev_entrypoints(found, nodes);
    (collapsed, any_forge)
}

struct EntrypointFinding {
    ep_node: usize,
    chain_nodes: Vec<usize>,
    finding: Finding,
}

fn collapse_subsumed_entrypoint_findings(items: Vec<EntrypointFinding>) -> Vec<Finding> {
    let mut keep = Vec::with_capacity(items.len());
    for (idx, cand) in items.iter().enumerate() {
        let subsumed = items.iter().enumerate().any(|(oidx, outer)| {
            if oidx == idx
                || outer.ep_node == cand.ep_node
                || outer.finding.rule_id != cand.finding.rule_id
            {
                return false;
            }
            if !outer.chain_nodes.contains(&cand.ep_node) {
                return false;
            }
            outer.chain_nodes.len() > cand.chain_nodes.len()
                || (outer.chain_nodes.len() == cand.chain_nodes.len()
                    && (&outer.finding.file, outer.finding.line)
                        < (&cand.finding.file, cand.finding.line))
        });
        if !subsumed {
            keep.push(cand.finding.clone());
        }
    }
    keep
}

fn collapse_subsumed_rev_entrypoints(
    found: Vec<(usize, Vec<usize>)>,
    nodes: &[FnNodeRef],
) -> Vec<(usize, Vec<usize>)> {
    let mut kept: Vec<(usize, Vec<usize>)> = found
        .iter()
        .enumerate()
        .filter(|(idx, (ep_id, path))| {
            !found.iter().enumerate().any(|(oidx, (other_ep, other_path))| {
                if oidx == *idx || other_ep == ep_id || !other_path.contains(ep_id) {
                    return false;
                }
                other_path.len() > path.len()
                    || (other_path.len() == path.len()
                        && (&nodes[*other_ep].file_path, nodes[*other_ep].start_line)
                            < (&nodes[*ep_id].file_path, nodes[*ep_id].start_line))
            })
        })
        .map(|(_, item)| item.clone())
        .collect();
    kept.sort_by(|a, b| {
        b.1.len()
            .cmp(&a.1.len())
            .then_with(|| nodes[a.0].file_path.cmp(&nodes[b.0].file_path))
            .then_with(|| nodes[a.0].start_line.cmp(&nodes[b.0].start_line))
    });
    kept
}

struct ReachableSinkHit {
    category: SinkCategory,
    domain: DomainPack,
    callee: String,
    sink_file: String,
    sink_line: usize,
    is_upsert_only: bool,
    chain: Vec<usize>,
    any_auth_on_path: bool,
    any_idempotency_on_path: bool,
    any_rate_limit_on_path: bool,
    any_forge_on_path: bool,
}

fn trace_forward_sinks(
    ep_node: usize,
    fwd: &[Vec<usize>],
    nodes: &[FnNodeRef],
    analyses: &[FileAnalysis],
) -> Vec<ReachableSinkHit> {
    let mut visited: HashSet<usize> = HashSet::new();
    let ep_fn = &analyses[nodes[ep_node].file_idx].functions[nodes[ep_node].fn_idx];
    let mut queue: VecDeque<(usize, Vec<usize>, bool, bool, bool, bool)> = VecDeque::new();
    queue.push_back((
        ep_node,
        vec![ep_node],
        ep_fn.has_auth_guard,
        ep_fn.has_idempotency_guard,
        ep_fn.has_rate_limit_guard,
        ep_fn.has_forge_wrapper,
    ));
    visited.insert(ep_node);

    let mut hits = Vec::new();
    while let Some((curr, path, auth, idem, rl, forge)) = queue.pop_front() {
        let nref = &nodes[curr];
        let fa = &analyses[nref.file_idx];
        let f = &fa.functions[nref.fn_idx];
        let c_auth = auth || f.has_auth_guard || fa.has_file_auth_guard;
        let c_idem = idem || f.has_idempotency_guard;
        let c_rl = rl || f.has_rate_limit_guard || fa.has_file_rate_limit;
        let c_forge = forge || f.has_forge_wrapper || fa.is_isolated_relay;

        for call in &f.calls {
            if let Some(ref sm) = call.sink_match {
                hits.push(ReachableSinkHit {
                    category: sm.category,
                    domain: sm.domain,
                    callee: call.callee.clone(),
                    sink_file: fa.rel_path.clone(),
                    sink_line: call.line,
                    is_upsert_only: sm.is_upsert_only,
                    chain: path.clone(),
                    any_auth_on_path: c_auth,
                    any_idempotency_on_path: c_idem,
                    any_rate_limit_on_path: c_rl,
                    any_forge_on_path: c_forge,
                });
            }
        }

        if path.len() >= 8 {
            continue;
        }
        for &callee in &fwd[curr] {
            if visited.insert(callee) {
                let mut next_path = path.clone();
                next_path.push(callee);
                queue.push_back((callee, next_path, c_auth, c_idem, c_rl, c_forge));
            }
        }
    }
    hits
}

fn monorepo_package(rel_path: &str) -> Option<&str> {
    let mut parts = rel_path.split('/');
    let first = parts.next()?;
    if matches!(first, "packages" | "apps" | "services" | "crates" | "tools" | "src") {
        let second = parts.next()?;
        if parts.next().is_some() {
            return Some(second);
        }
    }
    None
}

fn top_level_dir(rel_path: &str) -> Option<&str> {
    let (first, _rest) = rel_path.split_once('/')?;
    if !first.is_empty() {
        Some(first)
    } else {
        None
    }
}

fn is_eval_path(rel_path: &str) -> bool {
    let low = rel_path.to_ascii_lowercase();
    low.starts_with("evals/")
        || low.contains("/evals/")
        || low.starts_with("benchmarks/")
        || low.contains("/benchmarks/")
        || low.starts_with("training/")
        || low.contains("/training/")
}

fn build_imported_files_map(
    analyses: &[FileAnalysis],
    workspace_pkgs: &HashMap<String, WorkspacePackage>,
) -> Vec<HashSet<usize>> {
    let mut path_to_idx: HashMap<&str, usize> = HashMap::with_capacity(analyses.len());
    for (idx, fa) in analyses.iter().enumerate() {
        path_to_idx.insert(fa.rel_path.as_str(), idx);
    }

    let mut out = vec![HashSet::new(); analyses.len()];
    let mut reexport_edges = vec![HashSet::new(); analyses.len()];

    for (src_idx, fa) in analyses.iter().enumerate() {
        let base_dir = fa
            .rel_path
            .rsplit_once('/')
            .map(|(dir, _)| dir)
            .unwrap_or("");
        for imp in &fa.imports {
            for spec in extract_import_specs(imp) {
                if let Some(dst_idx) =
                    resolve_import_spec(base_dir, &spec, &path_to_idx, workspace_pkgs)
                {
                    if dst_idx != src_idx {
                        out[src_idx].insert(dst_idx);
                    }
                }
            }
        }
        for reexp in &fa.reexports {
            for spec in extract_import_specs(reexp) {
                if let Some(dst_idx) =
                    resolve_import_spec(base_dir, &spec, &path_to_idx, workspace_pkgs)
                {
                    if dst_idx != src_idx {
                        reexport_edges[src_idx].insert(dst_idx);
                    }
                }
            }
        }
    }

    // Expand imported barrel files (`index.ts` / `export { ... } from './...'`) up to 3 hops
    // so `import { fn } from '@org/pkg'` resolves straight to the defining module inside `@org/pkg`.
    for (src_idx, dst_set) in out.iter_mut().enumerate() {
        let mut frontier: Vec<usize> = dst_set.iter().copied().collect();
        for _ in 0..3 {
            let mut next_frontier = Vec::new();
            for fidx in frontier {
                for &re_dst in &reexport_edges[fidx] {
                    if re_dst != src_idx && dst_set.insert(re_dst) {
                        next_frontier.push(re_dst);
                    }
                }
            }
            if next_frontier.is_empty() {
                break;
            }
            frontier = next_frontier;
        }
    }

    out
}

fn resolve_candidate_path(norm: &str, path_to_idx: &HashMap<&str, usize>) -> Option<usize> {
    const EXTS: &[&str] = &[
        "",
        ".ts",
        ".tsx",
        ".mts",
        ".cts",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".py",
        "/index.ts",
        "/index.tsx",
        "/index.js",
        "/index.mjs",
    ];
    for ext in EXTS {
        let candidate = format!("{norm}{ext}");
        if let Some(&idx) = path_to_idx.get(candidate.as_str()) {
            return Some(idx);
        }
    }
    // TypeScript NodeNext ESM imports write `./foo.js` for `./foo.ts` on disk
    for js_ext in [".js", ".mjs", ".cjs", ".jsx"] {
        if let Some(stem) = norm.strip_suffix(js_ext) {
            for ts_ext in [".ts", ".tsx", ".mts", ".cts", "/index.ts", "/index.tsx"] {
                let candidate = format!("{stem}{ts_ext}");
                if let Some(&idx) = path_to_idx.get(candidate.as_str()) {
                    return Some(idx);
                }
            }
        }
    }
    // Map compiled `dist/...` targets in package.json back to `src/...`
    if norm.starts_with("dist/") || norm.contains("/dist/") {
        let src_norm = if let Some(rest) = norm.strip_prefix("dist/") {
            format!("src/{rest}")
        } else {
            norm.replacen("/dist/", "/src/", 1)
        };
        if src_norm != norm {
            return resolve_candidate_path(&src_norm, path_to_idx);
        }
    }
    None
}

fn match_export_pattern(pattern: &str, target: &str, subpath: &str) -> Option<String> {
    if pattern == subpath {
        return Some(target.to_string());
    }
    let (pre, suf) = pattern.split_once('*')?;
    if subpath.starts_with(pre) && subpath.ends_with(suf) && subpath.len() >= pre.len() + suf.len() {
        let star = &subpath[pre.len()..subpath.len() - suf.len()];
        return Some(target.replace('*', star));
    }
    None
}

fn resolve_import_spec(
    base_dir: &str,
    spec: &str,
    path_to_idx: &HashMap<&str, usize>,
    workspace_pkgs: &HashMap<String, WorkspacePackage>,
) -> Option<usize> {
    if spec.starts_with("./") || spec.starts_with("../") {
        let norm = normalize_rel_import(base_dir, spec);
        return resolve_candidate_path(&norm, path_to_idx);
    }

    if workspace_pkgs.is_empty() {
        return None;
    }

    // Parse workspace package name (`@scope/name` or `name`) and optional subpath
    let (pkg_name, subpath) = if let Some(rest_at) = spec.strip_prefix('@') {
        let mut parts = rest_at.splitn(3, '/');
        let scope = parts.next()?;
        let name = parts.next()?;
        let pkg = format!("@{scope}/{name}");
        let sub = match parts.next() {
            Some(s) if !s.is_empty() => format!("./{s}"),
            _ => ".".to_string(),
        };
        (pkg, sub)
    } else if let Some((name, rest)) = spec.split_once('/') {
        (name.to_string(), format!("./{rest}"))
    } else {
        (spec.to_string(), ".".to_string())
    };

    let pkg = workspace_pkgs.get(&pkg_name)?;

    // 1. Exact or wildcard match in package.json `"exports"`
    if let Some(target) = pkg.exports.get(&subpath) {
        let norm = normalize_rel_import(&pkg.dir, target);
        if let Some(idx) = resolve_candidate_path(&norm, path_to_idx) {
            return Some(idx);
        }
    }
    for (pat, target) in &pkg.exports {
        if pat.contains('*') {
            if let Some(mapped) = match_export_pattern(pat, target, &subpath) {
                let norm = normalize_rel_import(&pkg.dir, &mapped);
                if let Some(idx) = resolve_candidate_path(&norm, path_to_idx) {
                    return Some(idx);
                }
            }
        }
    }

    // 2. Fallback to `main`/`module` or conventional `src/index` / `src/<subpath>` layout
    if subpath == "." {
        if let Some(ref main_entry) = pkg.main_entry {
            let norm = normalize_rel_import(&pkg.dir, main_entry);
            if let Some(idx) = resolve_candidate_path(&norm, path_to_idx) {
                return Some(idx);
            }
        }
        for rel in ["./src/index", "./index"] {
            let norm = normalize_rel_import(&pkg.dir, rel);
            if let Some(idx) = resolve_candidate_path(&norm, path_to_idx) {
                return Some(idx);
            }
        }
    } else {
        let sub_clean = subpath.trim_start_matches("./");
        for rel in [format!("./src/{sub_clean}"), format!("./{sub_clean}")] {
            let norm = normalize_rel_import(&pkg.dir, &rel);
            if let Some(idx) = resolve_candidate_path(&norm, path_to_idx) {
                return Some(idx);
            }
        }
    }

    None
}

fn extract_import_specs(import_stmt: &str) -> Vec<String> {
    let mut specs = Vec::new();
    let bytes = import_stmt.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            let quote = b;
            let start = i + 1;
            let mut j = start;
            while j < bytes.len() && bytes[j] != quote {
                j += 1;
            }
            if j < bytes.len() {
                let inner = &import_stmt[start..j];
                if !inner.is_empty() && !inner.contains(char::is_whitespace) {
                    specs.push(inner.to_string());
                }
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    specs
}

fn normalize_rel_import(base_dir: &str, rel_spec: &str) -> String {
    let mut parts: Vec<&str> = if base_dir.is_empty() {
        Vec::new()
    } else {
        base_dir.split('/').filter(|p| !p.is_empty()).collect()
    };
    for seg in rel_spec.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

fn resolve_scoped_candidates(
    src_id: usize,
    cands: &[usize],
    nodes: &[FnNodeRef],
    analyses: &[FileAnalysis],
    imported_files: &[HashSet<usize>],
    max_unimported: usize,
) -> Vec<usize> {
    let src_ref = &nodes[src_id];
    let src_file_idx = src_ref.file_idx;
    let src_lang = lang_family(analyses[src_file_idx].lang);
    let src_pkg = monorepo_package(&src_ref.file_path);
    let src_top = top_level_dir(&src_ref.file_path);
    let src_is_eval = is_eval_path(&src_ref.file_path);

    // 1. Direct relative import matches ALWAYS win (immune to duplicate names in other packages/evals)
    let direct: Vec<usize> = cands
        .iter()
        .copied()
        .filter(|&dst_id| {
            dst_id != src_id
                && lang_family(analyses[nodes[dst_id].file_idx].lang) == src_lang
                && imported_files[src_file_idx].contains(&nodes[dst_id].file_idx)
        })
        .collect();
    if !direct.is_empty() {
        return direct;
    }

    // 2. Scope by language family, monorepo package, and prod-vs-eval isolation BEFORE cardinality cap
    let scoped: Vec<usize> = cands
        .iter()
        .copied()
        .filter(|&dst_id| {
            if dst_id == src_id {
                return false;
            }
            let dst_ref = &nodes[dst_id];
            if lang_family(analyses[dst_ref.file_idx].lang) != src_lang {
                return false;
            }
            if !src_is_eval && is_eval_path(&dst_ref.file_path) {
                return false;
            }
            match (src_pkg, monorepo_package(&dst_ref.file_path)) {
                (Some(a), Some(b)) => a == b,
                _ => true,
            }
        })
        .collect();

    // 3. In multi-directory monorepos, prefer same top-level directory (`chronicle/...`) when present
    let narrowed: Vec<usize> = if let Some(st) = src_top {
        let same_top: Vec<usize> = scoped
            .iter()
            .copied()
            .filter(|&dst_id| top_level_dir(&nodes[dst_id].file_path) == Some(st))
            .collect();
        if !same_top.is_empty() {
            same_top
        } else {
            scoped
        }
    } else {
        scoped
    };

    if narrowed.len() <= max_unimported {
        narrowed
    } else {
        Vec::new()
    }
}

fn lang_family(lang: crate::model::Language) -> u8 {
    use crate::model::Language;
    match lang {
        Language::Python => 1,
        Language::TypeScript | Language::Tsx | Language::JavaScript | Language::Jsx => 2,
        Language::Rust => 3,
        Language::Go => 4,
        _ => 5,
    }
}

fn format_chain(ids: &[usize], nodes: &[FnNodeRef]) -> Vec<String> {
    ids.iter()
        .map(|&id| {
            let n = &nodes[id];
            format!("{} ({}:{})", n.fn_name, n.file_path, n.start_line)
        })
        .collect()
}

fn has_enclosing_inflight_lock(
    start_node: usize,
    rev: &[Vec<usize>],
    nodes: &[FnNodeRef],
    analyses: &[FileAnalysis],
) -> bool {
    let mut visited: HashSet<usize> = HashSet::new();
    let mut queue: VecDeque<(usize, usize)> = VecDeque::new();
    visited.insert(start_node);
    for &caller in &rev[start_node] {
        if visited.insert(caller) {
            queue.push_back((caller, 1));
        }
    }
    while let Some((curr, depth)) = queue.pop_front() {
        let nref = &nodes[curr];
        let f = &analyses[nref.file_idx].functions[nref.fn_idx];
        if f.reliability.has_inflight_lock {
            return true;
        }
        if depth >= 3 {
            continue;
        }
        for &caller in &rev[curr] {
            if visited.insert(caller) {
                queue.push_back((caller, depth + 1));
            }
        }
    }
    false
}

fn find_reachable_untyped_verify_throws(
    start_node: usize,
    fwd: &[Vec<usize>],
    nodes: &[FnNodeRef],
    analyses: &[FileAnalysis],
) -> Vec<(usize, Vec<usize>, Vec<String>)> {
    let mut visited: HashSet<usize> = HashSet::new();
    let mut queue: VecDeque<(usize, Vec<usize>)> = VecDeque::new();
    visited.insert(start_node);
    queue.push_back((start_node, vec![start_node]));
    let mut out = Vec::new();

    while let Some((curr, path)) = queue.pop_front() {
        let nref = &nodes[curr];
        let f = &analyses[nref.file_idx].functions[nref.fn_idx];
        if let Some(ref vt) = f.reliability.untyped_verify_throw {
            out.push((curr, path.clone(), vt.error_prefixes.clone()));
        }
        if path.len() >= 8 {
            continue;
        }
        for &callee in &fwd[curr] {
            if visited.insert(callee) {
                let mut next_path = path.clone();
                next_path.push(callee);
                queue.push_back((callee, next_path));
            }
        }
    }
    out
}
