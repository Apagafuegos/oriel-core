//! Strict HTTP request access-level classification (`Read` vs `ReadWrite`),
//! covering `GET`/`HEAD`/`OPTIONS`, Git `/git-upload-pack`, and pinned GraphQL
//! query-only documents. Everything ambiguous or unparseable counts as a change.

use serde::{Deserialize, Serialize};

/// Access level granted to an agent for a login.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessLevel {
    /// Read-only operations (`GET`, `HEAD`, `OPTIONS`, Git upload-pack, GraphQL queries).
    #[default]
    Read,
    /// Both reads and state-changing operations.
    ReadWrite,
}

impl AccessLevel {
    pub(crate) const fn wire_id(self) -> u8 {
        match self {
            Self::Read => 1,
            Self::ReadWrite => 2,
        }
    }

    pub(crate) const fn from_wire_id(id: u8) -> Option<Self> {
        match id {
            1 => Some(Self::Read),
            2 => Some(Self::ReadWrite),
            _ => None,
        }
    }

    /// Returns `true` if `self` satisfies `required`.
    #[must_use]
    pub const fn allows(self, required: Self) -> bool {
        matches!(
            (self, required),
            (Self::ReadWrite, _) | (Self::Read, Self::Read)
        )
    }
}

/// Returns `true` if `name` is an HTTP method-override header that the holder
/// MUST strip before forwarding.
#[must_use]
pub fn is_method_override_header(name: &str) -> bool {
    let trimmed = name.trim();
    trimmed.eq_ignore_ascii_case("x-http-method-override")
        || trimmed.eq_ignore_ascii_case("x-http-method")
        || trimmed.eq_ignore_ascii_case("x-method-override")
}

/// Classify an outbound HTTP request as [`AccessLevel::Read`] or
/// [`AccessLevel::ReadWrite`].
///
/// Any unparseable, ambiguous, batched, or mixed-operation request returns
/// [`AccessLevel::ReadWrite`].
#[must_use]
pub fn classify_http_request(
    method: &str,
    path: &str,
    content_type: Option<&str>,
    body: Option<&[u8]>,
    allowed_graphql_path: Option<&str>,
) -> AccessLevel {
    let method_trimmed = method.trim();
    if method_trimmed.eq_ignore_ascii_case("GET")
        || method_trimmed.eq_ignore_ascii_case("HEAD")
        || method_trimmed.eq_ignore_ascii_case("OPTIONS")
    {
        return AccessLevel::Read;
    }

    if !method_trimmed.eq_ignore_ascii_case("POST") {
        return AccessLevel::ReadWrite;
    }

    let clean_path = path.split('?').next().unwrap_or(path);
    let media_type = content_type
        .and_then(|ct| ct.split(';').next())
        .map(str::trim);

    // 1. Git smart HTTP fetch (`POST */git-upload-pack`).
    if clean_path.ends_with("/git-upload-pack")
        && media_type
            .is_some_and(|m| m.eq_ignore_ascii_case("application/x-git-upload-pack-request"))
    {
        return AccessLevel::Read;
    }

    // 2. Pinned GraphQL query-only POST.
    if let Some(gql_path) = allowed_graphql_path {
        let norm_req = clean_path.trim_end_matches('/');
        let norm_allowed = gql_path.trim_end_matches('/');
        if !norm_allowed.is_empty()
            && norm_req == norm_allowed
            && media_type.is_some_and(|m| m.eq_ignore_ascii_case("application/json"))
            && let Some(bytes) = body
            && is_query_only_graphql_json(bytes)
        {
            return AccessLevel::Read;
        }
    }

    AccessLevel::ReadWrite
}

fn is_query_only_graphql_json(bytes: &[u8]) -> bool {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return false;
    };
    let Some(obj) = value.as_object() else {
        // Rejects JSON batch arrays `[...]` and non-object payloads.
        return false;
    };
    // Only `query`, `variables`, and `operationName` are permitted; no `extensions`
    // or REST keys like `public`.
    for key in obj.keys() {
        if !matches!(key.as_str(), "query" | "variables" | "operationName") {
            return false;
        }
    }
    let Some(query_str) = obj.get("query").and_then(serde_json::Value::as_str) else {
        return false;
    };
    let op_name = match obj.get("operationName") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) => Some(s.as_str()),
        Some(_) => return false,
    };
    if let Some(vars) = obj.get("variables")
        && !vars.is_object()
        && !vars.is_null()
    {
        return false;
    }

    is_query_only_graphql_document(query_str, op_name)
}

/// Minimal strict GraphQL document parser verifying that:
/// - The document has valid balanced braces, strings, and comments;
/// - Every top-level definition is either a `query` operation, a single
///   shorthand `{ ... }` query, or a `fragment` definition;
/// - Zero `mutation`, `subscription`, or unknown top-level definitions exist;
/// - At least one query operation is present;
/// - If `requested_op_name` is set, a named `query` with that name exists.
fn is_query_only_graphql_document(doc: &str, requested_op_name: Option<&str>) -> bool {
    let bytes = doc.as_bytes();
    let mut pos = 0usize;
    let mut query_ops = 0usize;
    let mut shorthand_ops = 0usize;
    let mut named_queries: Vec<&str> = Vec::new();

    loop {
        skip_ws_and_comments(bytes, &mut pos);
        if pos >= bytes.len() {
            break;
        }
        match bytes[pos] {
            b'{' => {
                // Shorthand anonymous query `{ ... }`.
                shorthand_ops += 1;
                if !skip_balanced_braces(bytes, &mut pos) {
                    return false;
                }
            }
            b if is_name_start(b) => {
                let word = read_name(doc, &mut pos);
                match word {
                    "query" => {
                        query_ops += 1;
                        skip_ws_and_comments(bytes, &mut pos);
                        if pos < bytes.len() && is_name_start(bytes[pos]) {
                            let op_name = read_name(doc, &mut pos);
                            named_queries.push(op_name);
                        }
                        if !skip_to_and_over_selection_set(bytes, &mut pos) {
                            return false;
                        }
                    }
                    "fragment" => {
                        // `fragment Name on TypeName [directives] { ... }`
                        skip_ws_and_comments(bytes, &mut pos);
                        if pos >= bytes.len() || !is_name_start(bytes[pos]) {
                            return false;
                        }
                        let frag_name = read_name(doc, &mut pos);
                        if frag_name == "on" {
                            return false;
                        }
                        skip_ws_and_comments(bytes, &mut pos);
                        if pos >= bytes.len() || !is_name_start(bytes[pos]) {
                            return false;
                        }
                        if read_name(doc, &mut pos) != "on" {
                            return false;
                        }
                        skip_ws_and_comments(bytes, &mut pos);
                        if pos >= bytes.len() || !is_name_start(bytes[pos]) {
                            return false;
                        }
                        let _type_name = read_name(doc, &mut pos);
                        if !skip_to_and_over_selection_set(bytes, &mut pos) {
                            return false;
                        }
                    }
                    // Reject `mutation`, `subscription`, schema definitions, or unknown tokens.
                    _ => return false,
                }
            }
            _ => return false,
        }
    }

    let total_ops = query_ops + shorthand_ops;
    if total_ops == 0 {
        return false;
    }
    // GraphQL spec forbids combining shorthand `{ ... }` with other operations.
    if shorthand_ops > 0 && total_ops > 1 {
        return false;
    }
    if let Some(target) = requested_op_name
        && !named_queries.contains(&target)
    {
        return false;
    }
    true
}

fn is_name_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_name_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn read_name<'a>(doc: &'a str, pos: &mut usize) -> &'a str {
    let start = *pos;
    let bytes = doc.as_bytes();
    while *pos < bytes.len() && is_name_continue(bytes[*pos]) {
        *pos += 1;
    }
    &doc[start..*pos]
}

fn skip_ws_and_comments(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() {
        match bytes[*pos] {
            b' ' | b'\t' | b'\r' | b'\n' | b',' => *pos += 1,
            // UTF-8 BOM (EF BB BF)
            0xEF if bytes.get(*pos..*pos + 3) == Some(&[0xEF, 0xBB, 0xBF]) => *pos += 3,
            b'#' => {
                *pos += 1;
                while *pos < bytes.len() && bytes[*pos] != b'\n' && bytes[*pos] != b'\r' {
                    *pos += 1;
                }
            }
            _ => break,
        }
    }
}

fn skip_string_literal(bytes: &[u8], pos: &mut usize) -> bool {
    if bytes.get(*pos..*pos + 3) == Some(b"\"\"\"") {
        *pos += 3;
        while *pos < bytes.len() {
            if bytes[*pos] == b'\\' && bytes.get(*pos + 1..*pos + 4) == Some(b"\"\"\"") {
                *pos += 4;
                continue;
            }
            if bytes.get(*pos..*pos + 3) == Some(b"\"\"\"") {
                *pos += 3;
                return true;
            }
            *pos += 1;
        }
        return false;
    }

    // Single-line string `"..."`
    *pos += 1;
    while *pos < bytes.len() {
        match bytes[*pos] {
            b'\\' => {
                *pos += 2;
                if *pos > bytes.len() {
                    return false;
                }
            }
            b'"' => {
                *pos += 1;
                return true;
            }
            b'\n' | b'\r' => return false,
            _ => *pos += 1,
        }
    }
    false
}

/// Skip optional variable definitions `(...)` and directives `@dir(...)`, then
/// consume the mandatory `{ ... }` selection set.
fn skip_to_and_over_selection_set(bytes: &[u8], pos: &mut usize) -> bool {
    let mut paren_depth: usize = 0;
    loop {
        skip_ws_and_comments(bytes, pos);
        if *pos >= bytes.len() {
            return false;
        }
        match bytes[*pos] {
            b'"' => {
                if !skip_string_literal(bytes, pos) {
                    return false;
                }
            }
            b'(' => {
                paren_depth += 1;
                *pos += 1;
            }
            b')' => {
                if paren_depth == 0 {
                    return false;
                }
                paren_depth -= 1;
                *pos += 1;
            }
            b'{' if paren_depth == 0 => {
                return skip_balanced_braces(bytes, pos);
            }
            b'{' => {
                // Input object literal inside variable default or directive args.
                if !skip_balanced_braces(bytes, pos) {
                    return false;
                }
            }
            b'}' => return false,
            _ => *pos += 1,
        }
    }
}

fn skip_balanced_braces(bytes: &[u8], pos: &mut usize) -> bool {
    if bytes.get(*pos) != Some(&b'{') {
        return false;
    }
    let mut depth: usize = 0;
    while *pos < bytes.len() {
        match bytes[*pos] {
            b'#' => skip_ws_and_comments(bytes, pos),
            b'"' => {
                if !skip_string_literal(bytes, pos) {
                    return false;
                }
            }
            b'{' => {
                depth += 1;
                *pos += 1;
            }
            b'}' => {
                depth -= 1;
                *pos += 1;
                if depth == 0 {
                    return true;
                }
            }
            _ => *pos += 1,
        }
    }
    false
}
