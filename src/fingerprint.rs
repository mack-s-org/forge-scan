use crate::model::{DomainPack, Language, StackProfile};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

pub struct DiscoveredFile {
    pub abs_path: PathBuf,
    pub rel_path: String,
    pub lang: Language,
}

pub fn classify_file(path: &Path) -> Option<Language> {
    let file_name = path.file_name()?.to_str()?;
    let lower = file_name.to_ascii_lowercase();

    if lower.starts_with(".env") {
        return Some(Language::Env);
    }
    if lower == "dockerfile" || lower.starts_with("dockerfile.") || lower.ends_with(".dockerfile") {
        return Some(Language::Docker);
    }
    if (lower.starts_with("docker-compose") || lower.starts_with("compose"))
        && (lower.ends_with(".yml") || lower.ends_with(".yaml"))
    {
        return Some(Language::Compose);
    }
    if matches!(
        lower.as_str(),
        "package.json"
            | "pyproject.toml"
            | "requirements.txt"
            | "cargo.toml"
            | "go.mod"
            | "schema.prisma"
            | "config.toml"
    ) {
        return Some(Language::Manifest);
    }

    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    match ext.as_str() {
        "py" => Some(Language::Python),
        "ts" | "mts" | "cts" => Some(Language::TypeScript),
        "tsx" => Some(Language::Tsx),
        "js" | "mjs" | "cjs" => Some(Language::JavaScript),
        "jsx" => Some(Language::Jsx),
        "rs" => Some(Language::Rust),
        "go" => Some(Language::Go),
        "sql" => Some(Language::Sql),
        _ => None,
    }
}

pub fn is_test_or_fixture_path(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    if lower.starts_with("tools/scripts/") || lower.contains("/tools/scripts/") {
        return true;
    }
    let parts: Vec<&str> = lower.split('/').collect();
    for part in &parts {
        if matches!(
            *part,
            "tests"
                | "test"
                | "testing"
                | "test-utils"
                | "test_utils"
                | "testutils"
                | "test-helpers"
                | "test_helpers"
                | "__tests__"
                | "__mocks__"
                | "__fixtures__"
                | "mocks"
                | "fixtures"
                | "testdata"
                | "test_data"
                | "snapshots"
                | "stories"
                | "e2e"
                | "playwright"
                | "cypress"
                | "bench"
                | "benches"
                | "benchmarks"
                | "profiling"
                | "vendor"
                | "node_modules"
                | "dist"
                | "build"
                | ".next"
                | "target"
                | ".venv"
                | "venv"
                | "__pycache__"
        ) {
            return true;
        }
    }
    if let Some(fname) = parts.last() {
        if fname.starts_with("test_")
            || fname.ends_with("_test.py")
            || fname.ends_with("_test.go")
            || fname.ends_with("_test.rs")
            || fname.contains(".test.")
            || fname.contains(".spec.")
            || fname.contains("-fixture.")
            || fname.contains("_fixture.")
            || fname.contains(".fixture.")
            || fname.contains("-mock.")
            || fname.contains("_mock.")
            || fname.contains(".mock.")
            || fname.contains("-stub.")
            || fname.contains("_stub.")
            || fname.contains(".stub.")
            || fname.ends_with(".stories.tsx")
            || fname.ends_with(".stories.ts")
            || fname.ends_with(".d.ts")
            || fname.ends_with(".min.js")
        {
            return true;
        }
    }
    false
}

/// Fast (<50ms) stack fingerprinting from manifests and lightweight import sampling.
pub fn fingerprint_repo(files: &[DiscoveredFile], sampled_imports: &[String]) -> StackProfile {
    let t0 = Instant::now();
    let mut languages: BTreeSet<String> = BTreeSet::new();
    let mut frameworks: BTreeSet<String> = BTreeSet::new();
    let mut manifests: BTreeSet<String> = BTreeSet::new();
    let mut packs: BTreeSet<DomainPack> = BTreeSet::new();

    for f in files {
        if f.lang.is_ast_code() || f.lang == Language::Sql {
            languages.insert(f.lang.display_name().to_string());
        }
        if f.lang == Language::Manifest
            || f.lang == Language::Docker
            || f.lang == Language::Compose
        {
            manifests.insert(f.rel_path.clone());
            if let Ok(content) = fs::read_to_string(&f.abs_path) {
                let effective = if f.rel_path.ends_with(".toml")
                    || f.rel_path.ends_with(".txt")
                    || f.rel_path.ends_with(".yml")
                    || f.rel_path.ends_with(".yaml")
                {
                    content
                        .lines()
                        .filter(|l| !l.trim_start().starts_with('#'))
                        .collect::<Vec<_>>()
                        .join("\n")
                } else {
                    content
                };
                detect_from_text(&effective, &f.rel_path, &mut frameworks, &mut packs);
            }
        }
        if f.lang == Language::Sql {
            let low = f.rel_path.to_ascii_lowercase();
            if low.contains("supabase") || low.contains("migrations") {
                frameworks.insert("SQL/Migrations".to_string());
                packs.insert(DomainPack::WebAuthSupabase);
            }
        }
    }

    for imp in sampled_imports {
        detect_from_text(imp, "", &mut frameworks, &mut packs);
    }

    if packs.is_empty() && !languages.is_empty() {
        packs.insert(DomainPack::WebAuthSupabase);
    }

    StackProfile {
        languages: languages.into_iter().collect(),
        frameworks: frameworks.into_iter().collect(),
        manifests: manifests.into_iter().take(25).collect(),
        active_packs: packs.into_iter().collect(),
        fingerprint_ms: t0.elapsed().as_secs_f64() * 1000.0,
    }
}

fn detect_from_text(
    raw: &str,
    rel_path: &str,
    frameworks: &mut BTreeSet<String>,
    packs: &mut BTreeSet<DomainPack>,
) {
    let lower = raw.to_ascii_lowercase();
    let path_lower = rel_path.to_ascii_lowercase();

    // Commerce / Ledger signals
    let commerce_hits: &[(&str, &str)] = &[
        ("stripe", "Stripe"),
        ("paypal", "PayPal"),
        ("plaid", "Plaid"),
        ("braintree", "Braintree"),
        ("twilio", "Twilio"),
        ("sendgrid", "SendGrid"),
        ("resend", "Resend"),
        ("medusa", "MedusaJS"),
        ("shopify", "Shopify"),
    ];
    for &(needle, label) in commerce_hits {
        if contains_token(&lower, needle) {
            frameworks.insert(label.to_string());
            packs.insert(DomainPack::CommerceLedger);
        }
    }

    // AI / MCP Agent signals
    let ai_hits: &[(&str, &str)] = &[
        ("modelcontextprotocol", "MCP"),
        ("fastmcp", "FastMCP"),
        ("mcp.server", "MCP"),
        ("@modelcontextprotocol", "MCP"),
        ("openai", "OpenAI"),
        ("anthropic", "Anthropic"),
        ("langchain", "LangChain"),
        ("langgraph", "LangGraph"),
        ("crewai", "CrewAI"),
        ("autogen", "AutoGen"),
        ("pydantic_ai", "PydanticAI"),
        ("vercel/ai", "Vercel AI SDK"),
        ("litellm", "LiteLLM"),
    ];
    for &(needle, label) in ai_hits {
        if lower.contains(needle) {
            frameworks.insert(label.to_string());
            packs.insert(DomainPack::AiMcpAgent);
        }
    }

    // Web / Auth / Supabase signals
    let web_hits: &[(&str, &str)] = &[
        ("supabase", "Supabase"),
        ("prisma", "Prisma"),
        ("next", "Next.js"),
        ("fastapi", "FastAPI"),
        ("django", "Django"),
        ("flask", "Flask"),
        ("sqlalchemy", "SQLAlchemy"),
        ("express", "Express"),
        ("hono", "Hono"),
        ("axum", "Axum"),
        ("actix-web", "Actix-Web"),
        ("diesel", "Diesel"),
        ("sqlx", "SQLx"),
        ("gorm", "GORM"),
        ("gin-gonic", "Gin"),
    ];
    for &(needle, label) in web_hits {
        if needle == "next" {
            if lower.contains("\"next\"") || lower.contains("next/server") || lower.contains("next/headers") {
                frameworks.insert(label.to_string());
                packs.insert(DomainPack::WebAuthSupabase);
            }
        } else if contains_token(&lower, needle) || path_lower.contains(needle) {
            frameworks.insert(label.to_string());
            packs.insert(DomainPack::WebAuthSupabase);
        }
    }

    // Cyber-Physical / Hardware signals
    let hw_hits: &[(&str, &str)] = &[
        ("pymavlink", "PyMAVLink"),
        ("mavsdk", "MAVSDK"),
        ("dronekit", "DroneKit"),
        ("pyserial", "PySerial"),
        ("python-can", "python-can"),
        ("rpi.gpio", "RPi.GPIO"),
        ("gpiozero", "gpiozero"),
        ("rclpy", "ROS2"),
        ("rospy", "ROS"),
        ("serialport", "SerialPort"),
        ("modbus", "Modbus"),
    ];
    for &(needle, label) in hw_hits {
        if lower.contains(needle) {
            frameworks.insert(label.to_string());
            packs.insert(DomainPack::CyberPhysicalHardware);
        }
    }

    if lower.contains("forge_airlock")
        || lower.contains("forge-sysverify")
        || lower.contains("forge_relay")
        || path_lower.contains("forge")
    {
        frameworks.insert("Forge Airlock".to_string());
    }
}

fn contains_token(haystack: &str, token: &str) -> bool {
    let bytes = haystack.as_bytes();
    let tb = token.as_bytes();
    if tb.is_empty() || bytes.len() < tb.len() {
        return false;
    }
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(token) {
        let abs = start + pos;
        let left_ok = abs == 0 || !bytes[abs - 1].is_ascii_alphanumeric();
        let right = abs + tb.len();
        let right_ok = right == bytes.len() || !bytes[right].is_ascii_alphanumeric();
        if left_ok && right_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}
