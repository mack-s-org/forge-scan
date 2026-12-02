use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const DEFAULT_SINKS_TOML: &str = include_str!("../sinks.toml");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Language {
    Python,
    TypeScript,
    Tsx,
    JavaScript,
    Jsx,
    Rust,
    Go,
    Sql,
    Env,
    Docker,
    Compose,
    Manifest,
}

impl Language {
    pub fn display_name(self) -> &'static str {
        match self {
            Language::Python => "Python",
            Language::TypeScript => "TypeScript",
            Language::Tsx => "TSX",
            Language::JavaScript => "JavaScript",
            Language::Jsx => "JSX",
            Language::Rust => "Rust",
            Language::Go => "Go",
            Language::Sql => "SQL",
            Language::Env => "Env",
            Language::Docker => "Dockerfile",
            Language::Compose => "DockerCompose",
            Language::Manifest => "Manifest",
        }
    }

    pub fn is_ast_code(self) -> bool {
        matches!(
            self,
            Language::Python
                | Language::TypeScript
                | Language::Tsx
                | Language::JavaScript
                | Language::Jsx
                | Language::Rust
                | Language::Go
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainPack {
    CommerceLedger,
    AiMcpAgent,
    WebAuthSupabase,
    CyberPhysicalHardware,
}

impl DomainPack {
    pub fn label(self) -> &'static str {
        match self {
            DomainPack::CommerceLedger => "Commerce/Ledger",
            DomainPack::AiMcpAgent => "AI/MCP Agent",
            DomainPack::WebAuthSupabase => "Web/Auth/Supabase",
            DomainPack::CyberPhysicalHardware => "Cyber-Physical/Hardware",
        }
    }

    pub fn from_tag(s: &str) -> Self {
        match s {
            "commerce" => DomainPack::CommerceLedger,
            "ai_agent" => DomainPack::AiMcpAgent,
            "cyber_physical" => DomainPack::CyberPhysicalHardware,
            _ => DomainPack::WebAuthSupabase,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

impl Severity {
    pub fn from_tag(s: &str) -> Self {
        match s {
            "critical" => Severity::Critical,
            "high" => Severity::High,
            "medium" => Severity::Medium,
            _ => Severity::Low,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Severity::Critical => "CRITICAL",
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SinkCategory {
    Payment,
    DbMutation,
    OutboundComms,
    HardwareActuator,
    DynamicEscape,
    PaidLlmApi,
}

impl SinkCategory {
    pub fn from_tag(s: &str) -> Self {
        match s {
            "payment" => SinkCategory::Payment,
            "db_mutation" => SinkCategory::DbMutation,
            "outbound_comms" => SinkCategory::OutboundComms,
            "hardware_actuator" => SinkCategory::HardwareActuator,
            "paid_llm_api" => SinkCategory::PaidLlmApi,
            _ => SinkCategory::DynamicEscape,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            SinkCategory::Payment => "Payment",
            SinkCategory::DbMutation => "DB/ORM Mutation",
            SinkCategory::OutboundComms => "Outbound Comms",
            SinkCategory::HardwareActuator => "Hardware/Actuator",
            SinkCategory::DynamicEscape => "Dynamic Escape",
            SinkCategory::PaidLlmApi => "Paid LLM API",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntrypointKind {
    HttpRoute,
    Webhook,
    CronWorker,
    AiTool,
}

impl EntrypointKind {
    pub fn label(self) -> &'static str {
        match self {
            EntrypointKind::HttpRoute => "HTTP Route",
            EntrypointKind::Webhook => "Webhook",
            EntrypointKind::CronWorker => "Cron/Worker",
            EntrypointKind::AiTool => "AI/MCP Tool",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct SinkCatalog {
    pub verified_wrappers: SymbolList,
    pub secrets: SecretRules,
    pub auth_guards: SymbolList,
    pub rate_limit_guards: SymbolList,
    pub idempotency_guards: SymbolList,
    pub transaction_locks: SymbolList,
    pub sinks: Vec<SinkRule>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SymbolList {
    pub symbols: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SecretRules {
    pub high_privilege_env: Vec<String>,
    pub ai_api_env: Vec<String>,
    pub device_paths: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SinkRule {
    pub id: String,
    pub category: String,
    pub domain: String,
    pub severity: String,
    pub description: String,
    pub patterns: Vec<String>,
}

impl SinkCatalog {
    pub fn load_default() -> Result<Self, String> {
        toml::from_str(DEFAULT_SINKS_TOML)
            .map_err(|e| format!("failed to parse embedded sinks.toml: {e}"))
    }

    pub fn load_from_str(raw: &str) -> Result<Self, String> {
        toml::from_str(raw).map_err(|e| format!("failed to parse sinks.toml: {e}"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StackProfile {
    pub languages: Vec<String>,
    pub frameworks: Vec<String>,
    pub manifests: Vec<String>,
    pub active_packs: Vec<DomainPack>,
    pub fingerprint_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub domain: DomainPack,
    pub file: String,
    pub line: usize,
    pub matched_code: String,
    pub snippet: String,
    pub attack_vector: String,
    pub rationale: String,
    pub remediation: String,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub call_chain: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sink_category: Option<SinkCategory>,
    #[serde(skip_serializing_if = "std::ops::Not::not", default)]
    pub loopback_only: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedGuards {
    #[serde(default)]
    pub auth: bool,
    #[serde(default)]
    pub idempotency: bool,
    #[serde(default)]
    pub rollback: bool,
    #[serde(default)]
    pub rate_limit: bool,
    #[serde(default)]
    pub tx_lock: bool,
    #[serde(default)]
    pub numeric_clamp: bool,
    #[serde(default)]
    pub parameterized_sql: bool,
    #[serde(default)]
    pub tenant_scope: bool,
}

impl ObservedGuards {
    pub fn all_verified() -> Self {
        Self {
            auth: true,
            idempotency: true,
            rollback: true,
            rate_limit: true,
            tx_lock: true,
            numeric_clamp: true,
            parameterized_sql: true,
            tenant_scope: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SinkRecord {
    pub rule_id: String,
    pub category: SinkCategory,
    pub domain: DomainPack,
    pub file: String,
    pub line: usize,
    pub function_name: String,
    pub callee: String,
    pub verified_by_forge: bool,
    pub matched_code: String,
    pub snippet: String,
    pub reachable_entrypoints: Vec<String>,
    #[serde(default)]
    pub observed_guards: ObservedGuards,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiToolBlast {
    pub name: String,
    pub file: String,
    pub line: usize,
    pub framework: String,
    pub unclamped_params: Vec<String>,
    pub reachable_sinks: Vec<String>,
    pub prompt_taint_risk: bool,
    #[serde(default)]
    pub verified_by_forge: bool,
    #[serde(default)]
    pub observed_guards: ObservedGuards,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoverageMetrics {
    pub total_critical_sinks: usize,
    pub verified_sinks: usize,
    pub unverified_sinks: usize,
    pub verified_sink_coverage_pct: f64,
    pub sinks_reachable_from_entrypoints: usize,
    pub ai_tools_discovered: usize,
    pub ai_tools_reaching_sinks: usize,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub scanner: String,
    pub version: String,
    pub root: String,
    pub diff_mode: bool,
    pub scanned_files: usize,
    pub total_lines: usize,
    pub scan_elapsed_ms: f64,
    pub stack_profile: StackProfile,
    pub coverage: CoverageMetrics,
    pub ai_tools: Vec<AiToolBlast>,
    pub sinks: Vec<SinkRecord>,
    pub findings: Vec<Finding>,
    pub summary_by_severity: BTreeMap<String, usize>,
    #[serde(skip_serializing_if = "is_zero", default)]
    pub suppressed_count: usize,
    #[serde(skip_serializing_if = "is_zero", default)]
    pub baselined_count: usize,
}

/// Extract a 3-line verbatim snippet centered around `line` (1-based).
pub fn extract_snippet(source: &str, line: usize) -> (String, String) {
    let lines: Vec<&str> = source.lines().collect();
    if lines.is_empty() || line == 0 {
        return (String::new(), String::new());
    }
    let idx = line.saturating_sub(1).min(lines.len() - 1);
    let matched = lines[idx].trim().to_string();
    let start = idx.saturating_sub(1);
    let end = (idx + 1).min(lines.len() - 1);
    let mut out = String::new();
    for (offset, text) in lines[start..=end].iter().enumerate() {
        let ln = start + offset + 1;
        let marker = if ln == idx + 1 { ">" } else { " " };
        if offset > 0 {
            out.push('\n');
        }
        out.push_str(&format!("{marker} {ln:>4} | {text}"));
    }
    (matched, out)
}
