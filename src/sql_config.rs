use crate::model::{
    extract_snippet, DomainPack, Finding, Language, Severity, SinkCatalog, SinkCategory,
    SinkRecord,
};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

pub struct SqlConfigInput<'a> {
    pub rel_path: &'a str,
    pub lang: Language,
    pub content: &'a str,
}

#[derive(Debug, Clone)]
struct CreatedTable {
    schema: String,
    name: String,
    file: String,
    line: usize,
    matched_code: String,
    snippet: String,
}

fn re_create_table() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)\bCREATE\s+(?:UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:(?:"?([a-zA-Z0-9_]+)"?)\.)?"?([a-zA-Z0-9_]+)"?"#)
            .expect("valid create table regex")
    })
}

fn re_enable_rls() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?(?:(?:"?([a-zA-Z0-9_]+)"?)\.)?"?([a-zA-Z0-9_]+)"?\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY\b"#)
            .expect("valid enable rls regex")
    })
}

fn re_revoke_on_table() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)\bREVOKE\s+ALL(?:\s+PRIVILEGES)?\s+ON\s+(?:TABLE\s+)?([^;]+?)\s+FROM\s+([^;]+)"#)
            .expect("valid revoke regex")
    })
}

fn re_supabase_role_sql() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)\b(?:TO|GRANT\b[^;]*\bTO)\s+(?:anon|authenticated|service_role)\b"#)
            .expect("valid supabase role regex")
    })
}

fn is_sql_migration_path(lower_path: &str) -> bool {
    lower_path.starts_with("migrations/")
        || lower_path.contains("/migrations/")
        || lower_path.starts_with("db/migrate/")
        || lower_path.contains("/db/migrate/")
}

/// Split SQL text on top-level `;` while skipping semicolons inside single-quoted
/// strings and `$$...$$` / `$tag$...$tag$` dollar-quoted PL/pgSQL bodies.
fn split_sql_statements(cleaned: &str) -> Vec<(usize, &str)> {
    let bytes = cleaned.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_single = false;
    let mut dollar_tag: Option<Vec<u8>> = None;

    while i < bytes.len() {
        if let Some(ref tag) = dollar_tag {
            if bytes[i..].starts_with(tag) {
                i += tag.len();
                dollar_tag = None;
                continue;
            }
            i += 1;
            continue;
        }
        if in_single {
            if bytes[i] == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'\'' {
            in_single = true;
            i += 1;
            continue;
        }
        if bytes[i] == b'$' {
            let mut j = i + 1;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_')
            {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'$' {
                dollar_tag = Some(bytes[i..=j].to_vec());
                i = j + 1;
                continue;
            }
        }
        if bytes[i] == b';' {
            out.push((start, &cleaned[start..i]));
            start = i + 1;
        }
        i += 1;
    }
    if start < cleaned.len() {
        out.push((start, &cleaned[start..]));
    }
    out
}

fn parse_revoked_tables(table_list: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for raw in table_list.split(',') {
        let cleaned = raw.trim().trim_start_matches("ONLY ").trim();
        let token = cleaned
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_matches('"');
        if token.is_empty() {
            continue;
        }
        if let Some((schema, table)) = token.split_once('.') {
            let s = schema.trim_matches('"').to_ascii_lowercase();
            let t = table.trim_matches('"').to_ascii_lowercase();
            if !s.is_empty() && !t.is_empty() {
                out.push((s, t));
            }
        } else {
            out.push(("public".to_string(), token.to_ascii_lowercase()));
        }
    }
    out
}

fn roles_include_public_or_anon(roles_clause: &str) -> bool {
    roles_clause.split([',', ' ', '\t', '\n', '\r']).any(|tok| {
        let t = tok.trim().trim_matches('"');
        t.eq_ignore_ascii_case("public") || t.eq_ignore_ascii_case("anon")
    })
}

fn re_storage_bucket() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)\bINSERT\s+INTO\s+storage\.buckets\b[^;]*\btrue\b"#)
            .expect("valid storage bucket regex")
    })
}

fn re_sql_dml_no_where() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)^\s*(UPDATE\s+[a-zA-Z0-9_."]+\s+SET\b|DELETE\s+FROM\s+[a-zA-Z0-9_."]+)"#)
            .expect("valid sql dml regex")
    })
}

fn re_live_secret() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(sk_live_[A-Za-z0-9]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|sk-proj-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,})"#)
            .expect("valid live secret regex")
    })
}

/// Strip `--` line comments and `/* ... */` block comments while preserving exact `\n` count.
fn strip_sql_comments_preserve_lines(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    let mut in_single = false;
    while i < bytes.len() {
        if !in_single && i + 1 < bytes.len() && bytes[i] == b'-' && bytes[i + 1] == b'-' {
            while i < bytes.len() && bytes[i] != b'\n' {
                out.push(' ');
                i += 1;
            }
            continue;
        }
        if !in_single && i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            out.push_str("  ");
            i += 2;
            while i < bytes.len() {
                if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    out.push_str("  ");
                    i += 2;
                    break;
                }
                if bytes[i] == b'\n' {
                    out.push('\n');
                } else {
                    out.push(' ');
                }
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'\'' {
            in_single = !in_single;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn line_number_at_offset(src: &str, byte_offset: usize) -> usize {
    src[..byte_offset.min(src.len())]
        .bytes()
        .filter(|&b| b == b'\n')
        .count()
        + 1
}

/// Analyze SQL, .env*, Dockerfile*, and docker-compose*.yml files with cross-file RLS tracking.
pub fn analyze_sql_and_configs(
    inputs: &[SqlConfigInput<'_>],
    catalog: &SinkCatalog,
    has_supabase_context: bool,
) -> (Vec<Finding>, Vec<SinkRecord>) {
    let mut findings = Vec::new();
    let mut sinks = Vec::new();

    let mut created_tables: Vec<CreatedTable> = Vec::new();
    let mut rls_enabled: HashSet<(String, String)> = HashSet::new();
    let mut public_revoked: HashSet<(String, String)> = HashSet::new();
    let mut repo_uses_supabase = has_supabase_context;

    for item in inputs {
        match item.lang {
            Language::Sql => {
                let lower_path = item.rel_path.to_ascii_lowercase();
                if lower_path.contains("supabase") {
                    repo_uses_supabase = true;
                }
                let cleaned = strip_sql_comments_preserve_lines(item.content);
                let lower_sql = cleaned.to_ascii_lowercase();
                if lower_sql.contains("auth.uid()")
                    || lower_sql.contains("storage.buckets")
                    || lower_sql.contains("storage.objects")
                    || re_supabase_role_sql().is_match(&cleaned)
                {
                    repo_uses_supabase = true;
                }

                for cap in re_enable_rls().captures_iter(&cleaned) {
                    let schema = cap
                        .get(1)
                        .map(|m| m.as_str().to_ascii_lowercase())
                        .unwrap_or_else(|| "public".to_string());
                    let table = cap[2].to_ascii_lowercase();
                    rls_enabled.insert((schema, table));
                }

                for cap in re_revoke_on_table().captures_iter(&cleaned) {
                    let table_list = &cap[1];
                    let roles_clause = &cap[2];
                    if roles_include_public_or_anon(roles_clause) {
                        for key in parse_revoked_tables(table_list) {
                            public_revoked.insert(key);
                        }
                    }
                }

                for cap in re_create_table().captures_iter(&cleaned) {
                    let full = cap.get(0).expect("group 0");
                    let schema = cap
                        .get(1)
                        .map(|m| m.as_str().to_ascii_lowercase())
                        .unwrap_or_else(|| "public".to_string());
                    let table = cap[2].to_ascii_lowercase();
                    // Skip temporary/internal migration tables
                    if table.starts_with('_') || table == "schema_migrations" || schema == "pg_temp"
                    {
                        continue;
                    }
                    let line = line_number_at_offset(&cleaned, full.start());
                    let (matched_code, snippet) = extract_snippet(item.content, line);
                    created_tables.push(CreatedTable {
                        schema,
                        name: table,
                        file: item.rel_path.to_string(),
                        line,
                        matched_code,
                        snippet,
                    });
                }

                // Public Supabase storage bucket detection
                for m in re_storage_bucket().find_iter(&cleaned) {
                    let stmt = m.as_str();
                    let lower_stmt = stmt.to_ascii_lowercase();
                    // Flag public buckets (especially when not explicitly avatars/public-assets)
                    let likely_public_asset =
                        lower_stmt.contains("'avatars'") || lower_stmt.contains("'public'");
                    let sev = if likely_public_asset {
                        Severity::Medium
                    } else {
                        Severity::High
                    };
                    let line = line_number_at_offset(&cleaned, m.start());
                    let (matched_code, snippet) = extract_snippet(item.content, line);
                    findings.push(Finding {
                        rule_id: "PUBLIC_STORAGE_BUCKET".to_string(),
                        title: "Public Supabase storage bucket declared in SQL".to_string(),
                        severity: sev,
                        domain: DomainPack::WebAuthSupabase,
                        file: item.rel_path.to_string(),
                        line,
                        matched_code,
                        snippet,
                        attack_vector: "Any unauthenticated client with the bucket URL can download or enumerate stored objects without signed URLs or RLS read enforcement.".to_string(),
                        rationale: "INSERT INTO storage.buckets sets public = true.".to_string(),
                        remediation: "Set public = false and issue short-lived signed URLs or enforce storage.objects RLS policies scoped to auth.uid().".to_string(),
                        call_chain: Vec::new(),
                        sink_category: Some(SinkCategory::DbMutation),
                        loopback_only: false,
                    });
                }

                // Unqualified UPDATE/DELETE without WHERE inside non-migration SQL scripts
                // (schema migrations legitimately run whole-table backfills for newly added columns).
                let is_migration = is_sql_migration_path(&lower_path);
                for (stmt_start, raw_stmt) in split_sql_statements(&cleaned) {
                    let trimmed = raw_stmt.trim();
                    if re_sql_dml_no_where().is_match(trimmed) {
                        let up = trimmed.to_ascii_uppercase();
                        let leading_ws = raw_stmt.len() - raw_stmt.trim_start().len();
                        let line = line_number_at_offset(&cleaned, stmt_start + leading_ws);
                        let (matched_code, snippet) = extract_snippet(item.content, line);
                        if !is_migration {
                            sinks.push(SinkRecord {
                                rule_id: "SINK_SQL_DML".to_string(),
                                category: SinkCategory::DbMutation,
                                domain: DomainPack::WebAuthSupabase,
                                file: item.rel_path.to_string(),
                                line,
                                function_name: "<sql>".to_string(),
                                callee: if up.starts_with("DELETE") {
                                    "SQL DELETE".to_string()
                                } else {
                                    "SQL UPDATE".to_string()
                                },
                                verified_by_forge: false,
                                matched_code: matched_code.clone(),
                                snippet: snippet.clone(),
                                reachable_entrypoints: Vec::new(),
                                observed_guards: Default::default(),
                            });
                            if !up.contains(" WHERE ") && !up.contains("\nWHERE ") {
                                findings.push(Finding {
                                    rule_id: "SQL_UNBOUNDED_MUTATION".to_string(),
                                    title: "SQL UPDATE/DELETE statement without WHERE clause".to_string(),
                                    severity: Severity::High,
                                    domain: DomainPack::WebAuthSupabase,
                                    file: item.rel_path.to_string(),
                                    line,
                                    matched_code,
                                    snippet,
                                    attack_vector: "Executing an unfiltered UPDATE or DELETE mutates or wipes every row in the target table.".to_string(),
                                    rationale: "SQL mutation statement has no WHERE predicate.".to_string(),
                                    remediation: "Add an explicit WHERE predicate scoped to tenant/primary key, or wrap destructive migrations in a reviewed transaction.".to_string(),
                                    call_chain: Vec::new(),
                                    sink_category: Some(SinkCategory::DbMutation),
                                    loopback_only: false,
                                });
                            }
                        }
                    }
                }
            }
            Language::Env => {
                analyze_env_file(item.rel_path, item.content, &mut findings);
            }
            Language::Docker => {
                analyze_dockerfile(item.rel_path, item.content, catalog, &mut findings);
            }
            Language::Compose => {
                analyze_compose(item.rel_path, item.content, catalog, &mut findings);
            }
            _ => {}
        }
    }

    // Cross-file Supabase/PostgREST RLS check: only fire when the repository actually uses
    // Supabase/PostgREST (never on standard AWS/Aurora/RDS Postgres databases that lock tables
    // down via REVOKE ALL ... FROM public + SECURITY DEFINER RPCs).
    if repo_uses_supabase {
        let mut seen_tables: HashMap<(String, String), bool> = HashMap::new();
        for tbl in created_tables {
            if tbl.schema != "public" {
                continue;
            }
            let key = (tbl.schema.clone(), tbl.name.clone());
            if seen_tables.contains_key(&key) {
                continue;
            }
            seen_tables.insert(key.clone(), true);

            if !rls_enabled.contains(&key) && !public_revoked.contains(&key) {
                findings.push(Finding {
                    rule_id: "SUPABASE_MISSING_RLS".to_string(),
                    title: format!("Table `public.{}` lacks Row Level Security (RLS)", tbl.name),
                    severity: Severity::Critical,
                    domain: DomainPack::WebAuthSupabase,
                    file: tbl.file,
                    line: tbl.line,
                    matched_code: tbl.matched_code,
                    snippet: tbl.snippet,
                    attack_vector: format!(
                        "In Supabase/PostgREST, any `public.{}` table without `ENABLE ROW LEVEL SECURITY` is directly readable and writable via the public `anon` API key over REST/GraphQL.",
                        tbl.name
                    ),
                    rationale: format!(
                        "Found `CREATE TABLE {}` in `public` schema, but no `ALTER TABLE {} ENABLE ROW LEVEL SECURITY` across any `.sql` file in the repository.",
                        tbl.name, tbl.name
                    ),
                    remediation: format!(
                        "Add `ALTER TABLE public.{} ENABLE ROW LEVEL SECURITY;` and explicit `CREATE POLICY` rules scoped to `auth.uid()`.",
                        tbl.name
                    ),
                    call_chain: Vec::new(),
                    sink_category: Some(SinkCategory::DbMutation),
                    loopback_only: false,
                });
            }
        }
    }

    (findings, sinks)
}

fn analyze_env_file(rel_path: &str, content: &str, findings: &mut Vec<Finding>) {
    let lower_path = rel_path.to_ascii_lowercase();
    let is_template = lower_path.contains("example")
        || lower_path.contains("sample")
        || lower_path.contains("template");

    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key_raw, val_raw)) = trimmed.split_once('=') else {
            continue;
        };
        let key = key_raw.trim();
        let val = val_raw.trim().trim_matches('"').trim_matches('\'');
        let line_no = idx + 1;

        // Client-exposed secret prefix (even in .env.example, NEXT_PUBLIC_STRIPE_SECRET_KEY is a real design bug!)
        let is_client_public = key.starts_with("NEXT_PUBLIC_")
            || key.starts_with("VITE_")
            || key.starts_with("REACT_APP_")
            || key.starts_with("NUXT_PUBLIC_");
        let key_upper = key.to_ascii_uppercase();
        if is_client_public
            && (key_upper.contains("SECRET")
                || key_upper.contains("SERVICE_ROLE")
                || key_upper.contains("PRIVATE_KEY")
                || key_upper.contains("AUTH_TOKEN")
                || key_upper.contains("DATABASE_URL"))
        {
            let (matched_code, snippet) = extract_snippet(content, line_no);
            findings.push(Finding {
                rule_id: "CLIENT_EXPOSED_SECRET_ENV".to_string(),
                title: format!("Secret `{key}` exposed to browser bundle via public env prefix"),
                severity: Severity::Critical,
                domain: DomainPack::WebAuthSupabase,
                file: rel_path.to_string(),
                line: line_no,
                matched_code,
                snippet,
                attack_vector: format!(
                    "Variables prefixed with NEXT_PUBLIC_/VITE_/REACT_APP_ are inlined into client JavaScript bundles; any browser visitor can extract `{key}`."
                ),
                rationale: format!("Public client env variable `{key}` references a secret or privileged credential."),
                remediation: "Remove the public prefix, rotate the secret, and keep privileged keys exclusively inside server/forge-relay processes.".to_string(),
                call_chain: Vec::new(),
                sink_category: None,
                loopback_only: false,
            });
            continue;
        }

        // Committed live secret value (never flag placeholder values in .env.example unless an actual live key prefix appears!)
        if re_live_secret().is_match(val)
            && !val.contains("xxxx")
            && !val.contains("YOUR_")
            && !val.contains("changeme")
            && (!is_template || val.starts_with("sk_live_") || val.starts_with("AKIA"))
        {
            let (matched_code, snippet) = extract_snippet(content, line_no);
            findings.push(Finding {
                rule_id: "COMMITTED_LIVE_CREDENTIAL".to_string(),
                title: format!("Live-format credential committed for `{key}` in `{rel_path}`"),
                severity: Severity::Critical,
                domain: DomainPack::CommerceLedger,
                file: rel_path.to_string(),
                line: line_no,
                matched_code,
                snippet,
                attack_vector: "Committed API/cloud secret keys allow immediate unauthorized charges, data exfiltration, or account takeover.".to_string(),
                rationale: format!("Env entry `{key}` matches a live provider credential token format."),
                remediation: "Rotate the exposed credential immediately, remove it from git history, and inject secrets only into isolated forge-relay/runtime vaults.".to_string(),
                call_chain: Vec::new(),
                sink_category: None,
                loopback_only: false,
            });
        }
    }
}

fn analyze_dockerfile(
    rel_path: &str,
    content: &str,
    catalog: &SinkCatalog,
    findings: &mut Vec<Finding>,
) {
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let upper = trimmed.to_ascii_uppercase();
        if upper.starts_with("ENV ") || upper.starts_with("ARG ") {
            for secret in catalog
                .secrets
                .high_privilege_env
                .iter()
                .chain(catalog.secrets.ai_api_env.iter())
            {
                if upper.contains(&format!("{secret}=")) {
                    let val = trimmed
                        .split_once('=')
                        .map(|(_, v)| v.trim().trim_matches('"').trim_matches('\''))
                        .unwrap_or("");
                    if !val.is_empty()
                        && !val.starts_with('$')
                        && !val.eq_ignore_ascii_case("changeme")
                        && !val.contains("placeholder")
                    {
                        let line_no = idx + 1;
                        let (matched_code, snippet) = extract_snippet(content, line_no);
                        findings.push(Finding {
                            rule_id: "DOCKER_BAKED_SECRET".to_string(),
                            title: format!("Privileged secret `{secret}` baked into Dockerfile layer"),
                            severity: Severity::High,
                            domain: DomainPack::WebAuthSupabase,
                            file: rel_path.to_string(),
                            line: line_no,
                            matched_code,
                            snippet,
                            attack_vector: "Secrets defined via Dockerfile ENV/ARG persist in image layer history (`docker history`) and can be extracted by anyone pulling the image.".to_string(),
                            rationale: format!("Dockerfile assigns a non-empty value to `{secret}`."),
                            remediation: "Use BuildKit `--mount=type=secret` at build time and inject runtime secrets only into isolated sidecars/forge-relay.".to_string(),
                            call_chain: Vec::new(),
                            sink_category: None,
                            loopback_only: false,
                        });
                    }
                }
            }
        }
    }
}

fn analyze_compose(
    rel_path: &str,
    content: &str,
    catalog: &SinkCatalog,
    findings: &mut Vec<Finding>,
) {
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let line_no = idx + 1;
        if trimmed == "privileged: true" {
            let (matched_code, snippet) = extract_snippet(content, line_no);
            findings.push(Finding {
                rule_id: "COMPOSE_PRIVILEGED_CONTAINER".to_string(),
                title: "Docker Compose service runs with `privileged: true`".to_string(),
                severity: Severity::Critical,
                domain: DomainPack::CyberPhysicalHardware,
                file: rel_path.to_string(),
                line: line_no,
                matched_code,
                snippet,
                attack_vector: "A compromised web/AI container with `privileged: true` has unrestricted host device and kernel access, bypassing all isolation.".to_string(),
                rationale: "Container declares `privileged: true` in compose manifest.".to_string(),
                remediation: "Drop `privileged: true`, grant only minimal Linux capabilities, and isolate hardware/device I/O in a verified forge-relay sidecar.".to_string(),
                call_chain: Vec::new(),
                sink_category: Some(SinkCategory::HardwareActuator),
                loopback_only: false,
            });
        }
        for dev in &catalog.secrets.device_paths {
            if trimmed.contains(dev) {
                let (matched_code, snippet) = extract_snippet(content, line_no);
                findings.push(Finding {
                    rule_id: "KEY_ISOLATION_DEVICE_MOUNT".to_string(),
                    title: format!("Raw hardware device `{dev}` mounted directly into container"),
                    severity: Severity::High,
                    domain: DomainPack::CyberPhysicalHardware,
                    file: rel_path.to_string(),
                    line: line_no,
                    matched_code,
                    snippet,
                    attack_vector: "Exposing raw serial/CAN/GPIO device nodes directly into an application container lets untrusted code bypass actuator safety envelopes.".to_string(),
                    rationale: format!("Compose file mounts device path matching `{dev}`."),
                    remediation: "Bind hardware devices exclusively to an isolated forge-relay / actuator controller sidecar that verifies signed Forge batons.".to_string(),
                    call_chain: Vec::new(),
                    sink_category: Some(SinkCategory::HardwareActuator),
                    loopback_only: false,
                });
                break;
            }
        }
    }
}
