//! White-box `tree-sitter` branch constant/string extraction, Pydantic/Zod/interface
//! schema extraction, and loopback OpenAPI `/openapi.json` schema discovery for `fuzz`.

use crate::model::Language;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;
use tree_sitter::{Node, Parser};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchemaField {
    pub name: String,
    pub field_type: String,
    pub required: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WhiteboxHints {
    /// Numeric seeds generated from extracted branch constants (`C - 1`, `C`, `C + 1`).
    pub branch_ints: Vec<i64>,
    /// String literals extracted from `if`/`match`/`switch` comparisons.
    pub branch_strings: Vec<String>,
    /// Named Pydantic `BaseModel` / Zod `z.object` / TS `interface` schemas found in file.
    pub schemas: BTreeMap<String, Vec<SchemaField>>,
}

fn node_text<'a>(node: Node<'_>, bytes: &'a [u8]) -> &'a str {
    node.utf8_text(bytes).unwrap_or("")
}

pub fn extract_whitebox_hints(source: &str, lang: Language, target_fn: &str) -> WhiteboxHints {
    let mut parser = Parser::new();
    let ts_lang = match lang {
        Language::Python => tree_sitter_python::LANGUAGE.into(),
        Language::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        Language::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
        Language::JavaScript | Language::Jsx => tree_sitter_javascript::LANGUAGE.into(),
        _ => return WhiteboxHints::default(),
    };
    if parser.set_language(&ts_lang).is_err() {
        return WhiteboxHints::default();
    }
    let Some(tree) = parser.parse(source, None) else {
        return WhiteboxHints::default();
    };
    let bytes = source.as_bytes();
    let root = tree.root_node();

    let mut raw_ints: BTreeSet<i64> = BTreeSet::new();
    let mut raw_strings: BTreeSet<String> = BTreeSet::new();
    let mut schemas: BTreeMap<String, Vec<SchemaField>> = BTreeMap::new();

    collect_schemas(root, bytes, lang, &mut schemas);
    collect_branch_literals(root, bytes, target_fn, false, &mut raw_ints, &mut raw_strings);

    // If the target function name wasn't matched directly (e.g. inline route callback),
    // also collect file-level branch constants bounded to avoid noise.
    if raw_ints.is_empty() && raw_strings.is_empty() {
        collect_branch_literals(root, bytes, target_fn, true, &mut raw_ints, &mut raw_strings);
    }

    let mut branch_ints: BTreeSet<i64> = BTreeSet::new();
    for c in raw_ints.into_iter().take(10) {
        if let Some(prev) = c.checked_sub(1) {
            branch_ints.insert(prev);
        }
        branch_ints.insert(c);
        if let Some(next) = c.checked_add(1) {
            branch_ints.insert(next);
        }
    }

    WhiteboxHints {
        branch_ints: branch_ints.into_iter().take(24).collect(),
        branch_strings: raw_strings.into_iter().take(16).collect(),
        schemas,
    }
}

fn collect_branch_literals(
    node: Node<'_>,
    bytes: &[u8],
    target_fn: &str,
    in_scope: bool,
    ints: &mut BTreeSet<i64>,
    strings: &mut BTreeSet<String>,
) {
    let kind = node.kind();
    let mut next_scope = in_scope;

    let is_fn = matches!(
        kind,
        "function_definition" | "function_declaration" | "method_definition"
    );
    if is_fn {
        let fname = node
            .child_by_field_name("name")
            .map(|n| node_text(n, bytes))
            .unwrap_or("");
        if fname == target_fn || target_fn.ends_with(fname) && !fname.is_empty() {
            next_scope = true;
        }
    } else if kind == "variable_declarator" {
        let vname = node
            .child_by_field_name("name")
            .map(|n| node_text(n, bytes))
            .unwrap_or("");
        if vname == target_fn {
            next_scope = true;
        }
    }

    if next_scope {
        let is_branch_expr = matches!(
            kind,
            "comparison_operator"
                | "binary_expression"
                | "case_pattern"
                | "switch_case"
                | "if_statement"
                | "elif_clause"
        );
        if is_branch_expr {
            extract_literals_under(node, bytes, ints, strings, 0);
        }
    }

    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        collect_branch_literals(ch, bytes, target_fn, next_scope, ints, strings);
    }
}

fn extract_literals_under(
    node: Node<'_>,
    bytes: &[u8],
    ints: &mut BTreeSet<i64>,
    strings: &mut BTreeSet<String>,
    depth: usize,
) {
    if depth > 4 {
        return;
    }
    let k = node.kind();
    let txt = node_text(node, bytes).trim();
    if matches!(k, "integer" | "number" | "float") {
        let cleaned = txt.replace('_', "");
        if let Ok(v) = cleaned.parse::<i64>() {
            ints.insert(v);
        } else if let Ok(f) = cleaned.parse::<f64>() {
            if f.is_finite() && f.abs() < 1e12 {
                ints.insert(f as i64);
            }
        }
        return;
    }
    if matches!(k, "string" | "string_fragment") {
        let unq = txt
            .trim_matches(|c| c == '"' || c == '\'' || c == '`')
            .to_string();
        if !unq.is_empty() && unq.len() <= 40 && !unq.contains('\n') && !unq.contains("${") {
            strings.insert(unq);
        }
        return;
    }
    // Avoid descending into full statement blocks of an if_statement; stick to condition/case header
    if matches!(k, "block" | "statement_block") && depth > 0 {
        return;
    }
    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        extract_literals_under(ch, bytes, ints, strings, depth + 1);
    }
}

fn collect_schemas(
    node: Node<'_>,
    bytes: &[u8],
    lang: Language,
    schemas: &mut BTreeMap<String, Vec<SchemaField>>,
) {
    let kind = node.kind();

    // Python Pydantic `class Foo(BaseModel): field: int`
    if lang == Language::Python && kind == "class_definition" {
        let txt = node_text(node, bytes);
        if txt.contains("BaseModel") || txt.contains("TypedDict") || txt.contains("dataclass") {
            let cname = node
                .child_by_field_name("name")
                .map(|n| node_text(n, bytes).to_string())
                .unwrap_or_default();
            if !cname.is_empty() {
                let mut fields = Vec::new();
                if let Some(body) = node.child_by_field_name("body") {
                    for line in node_text(body, bytes).lines() {
                        let t = line.trim();
                        if t.is_empty() || t.starts_with('#') || t.starts_with("def ") || t.starts_with("class ") {
                            continue;
                        }
                        if let Some((lhs, rhs)) = t.split_once(':') {
                            let fname = lhs.trim();
                            if !fname.is_empty()
                                && fname.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                                && !fname.starts_with('_')
                            {
                                let ftype = rhs.split('=').next().unwrap_or("").trim().to_string();
                                let required = !rhs.contains('=') && !ftype.contains("Optional");
                                fields.push(SchemaField {
                                    name: fname.to_string(),
                                    field_type: normalize_schema_type(&ftype),
                                    required,
                                });
                            }
                        }
                    }
                }
                if !fields.is_empty() {
                    schemas.insert(cname, fields);
                }
            }
        }
    }

    // TypeScript `interface Foo { amount: number; userId: string }`
    if matches!(lang, Language::TypeScript | Language::Tsx) && kind == "interface_declaration" {
        let iname = node
            .child_by_field_name("name")
            .map(|n| node_text(n, bytes).to_string())
            .unwrap_or_default();
        if !iname.is_empty() {
            let mut fields = Vec::new();
            if let Some(body) = node.child_by_field_name("body") {
                for line in node_text(body, bytes).lines() {
                    let t = line.trim().trim_end_matches(';').trim_end_matches(',');
                    if let Some((lhs, rhs)) = t.split_once(':') {
                        let required = !lhs.trim().ends_with('?');
                        let fname = lhs.trim().trim_end_matches('?');
                        if !fname.is_empty() && fname.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                            fields.push(SchemaField {
                                name: fname.to_string(),
                                field_type: normalize_schema_type(rhs.trim()),
                                required,
                            });
                        }
                    }
                }
            }
            if !fields.is_empty() {
                schemas.insert(iname, fields);
            }
        }
    }

    // TypeScript/JS Zod `const WithdrawSchema = z.object({ amount: z.number(), ... })`
    if matches!(
        lang,
        Language::TypeScript | Language::Tsx | Language::JavaScript | Language::Jsx
    ) && kind == "variable_declarator"
    {
        let vtxt = node_text(node, bytes);
        if vtxt.contains("z.object(") {
            let sname = node
                .child_by_field_name("name")
                .map(|n| node_text(n, bytes).to_string())
                .unwrap_or_default();
            if !sname.is_empty() {
                if let Some(idx) = vtxt.find("z.object(") {
                    let sub = &vtxt[idx..];
                    if let (Some(ob), Some(cb)) = (sub.find('{'), sub.rfind('}')) {
                        if cb > ob {
                            let inner = &sub[ob + 1..cb];
                            let mut fields = Vec::new();
                            for line in inner.lines() {
                                let t = line.trim().trim_end_matches(',');
                                if let Some((lhs, rhs)) = t.split_once(':') {
                                    let fname = lhs.trim().trim_matches(|c| c == '"' || c == '\'');
                                    if !fname.is_empty()
                                        && fname.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                                    {
                                        let rlow = rhs.to_ascii_lowercase();
                                        let ftype = if rlow.contains("z.number") || rlow.contains("z.bigint") {
                                            "number"
                                        } else if rlow.contains("z.boolean") {
                                            "boolean"
                                        } else {
                                            "string"
                                        };
                                        fields.push(SchemaField {
                                            name: fname.to_string(),
                                            field_type: ftype.to_string(),
                                            required: !rlow.contains(".optional("),
                                        });
                                    }
                                }
                            }
                            if !fields.is_empty() {
                                schemas.insert(sname, fields);
                            }
                        }
                    }
                }
            }
        }
    }

    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        collect_schemas(ch, bytes, lang, schemas);
    }
}

fn normalize_schema_type(raw: &str) -> String {
    let low = raw.to_ascii_lowercase();
    if low.contains("int") || low == "u64" || low == "i64" {
        "integer".to_string()
    } else if low.contains("float") || low.contains("number") || low.contains("decimal") {
        "number".to_string()
    } else if low.contains("bool") {
        "boolean".to_string()
    } else {
        "string".to_string()
    }
}

/// Fetch FastAPI `/openapi.json` strictly over loopback (`127.0.0.1` / `localhost`) to discover
/// exact JSON requestBody schema fields for `--url` fuzzing.
pub fn fetch_loopback_openapi_fields(local_url: &str) -> Vec<SchemaField> {
    let rest = match local_url.strip_prefix("http://") {
        Some(r) => r,
        None => return Vec::new(),
    };
    let (host_port, route_path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().unwrap_or(80)),
        None => (host_port, 80),
    };
    if !matches!(host, "127.0.0.1" | "localhost" | "::1" | "[::1]") {
        return Vec::new();
    }
    let addr = format!("127.0.0.1:{port}");
    let Ok(mut stream) = TcpStream::connect(&addr) else {
        return Vec::new();
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    let req = format!("GET /openapi.json HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n");
    if stream.write_all(req.as_bytes()).is_err() {
        return Vec::new();
    }
    let mut raw = String::new();
    if stream.read_to_string(&mut raw).is_err() {
        return Vec::new();
    }
    let Some((_, body)) = raw.split_once("\r\n\r\n") else {
        return Vec::new();
    };
    let Ok(doc) = serde_json::from_str::<serde_json::Value>(body) else {
        return Vec::new();
    };

    let clean_route = route_path.split('?').next().unwrap_or(route_path);
    let op = doc["paths"]
        .get(clean_route)
        .and_then(|p| p.get("post").or_else(|| p.get("put")).or_else(|| p.get("patch")));
    let Some(op_obj) = op else {
        return Vec::new();
    };
    let schema = &op_obj["requestBody"]["content"]["application/json"]["schema"];
    let resolved = if let Some(ref_str) = schema["$ref"].as_str() {
        let name = ref_str.rsplit('/').next().unwrap_or("");
        &doc["components"]["schemas"][name]
    } else {
        schema
    };
    let Some(props) = resolved["properties"].as_object() else {
        return Vec::new();
    };
    let req_set: BTreeSet<String> = resolved["required"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    let mut out = Vec::new();
    for (fname, fspec) in props {
        let ftype = fspec["type"].as_str().unwrap_or("string");
        out.push(SchemaField {
            name: fname.clone(),
            field_type: normalize_schema_type(ftype),
            required: req_set.contains(fname),
        });
    }
    out
}
