//! Pure-Rust, zero-dependency, bounded schema parser (`#![forbid(unsafe_code)]`, zero `.unwrap()`).
//!
//! Accepts both strict JSON (`.maat.json`) and clean JS export syntax (`.maat.js` with
//! `export const SCHEMA = { ... };`, `//` and `/* */` comments, bare keys, and trailing commas),
//! lowering into one validated `AppSchema` with identical `schema_hash_hex()`.

use std::collections::{BTreeMap, BTreeSet};

use super::consts::{
    parse_gql_op_kind, PrimType, DEFAULT_SIDECAR_GAS_LIMIT, MAX_IDENT_LEN, MAX_SCHEMA_BYTES,
    MAX_SCHEMA_DEPTH, MAX_SCHEMA_FIELDS, MAX_SCHEMA_MESSAGES, MAX_SCHEMA_MODELS, MAX_SCHEMA_OPS,
    MAX_SCHEMA_SIGNALS, MAX_SCHEMA_STRING_LEN, MAX_SCHEMA_SUBSCRIPTIONS, MAX_SCHEMA_TOKENS,
};
use super::types::{AppSchema, FieldSpec, ModelSpec, OpSpec, SaraswatiError, SidecarSpec};

#[derive(Debug, Clone)]
enum RawVal {
    Null,
    Bool(bool),
    Int(i128),
    Str(String),
    Array(Vec<RawVal>),
    Object(BTreeMap<String, RawVal>),
}

struct Scanner<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
    steps: usize,
}

impl<'a> Scanner<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            bytes: src.as_bytes(),
            pos: 0,
            depth: 0,
            steps: 0,
        }
    }

    fn err(&self, msg: impl Into<String>) -> SaraswatiError {
        SaraswatiError(format!("{} (at byte {})", msg.into(), self.pos))
    }

    fn tick(&mut self) -> Result<(), SaraswatiError> {
        self.steps += 1;
        if self.steps > MAX_SCHEMA_TOKENS {
            return Err(self.err("schema token ceiling exceeded"));
        }
        Ok(())
    }

    fn enter_depth(&mut self) -> Result<(), SaraswatiError> {
        self.depth += 1;
        if self.depth > MAX_SCHEMA_DEPTH {
            return Err(self.err(format!("schema nesting depth exceeded max {MAX_SCHEMA_DEPTH}")));
        }
        Ok(())
    }

    fn exit_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn starts_with(&self, pat: &[u8]) -> bool {
        self.bytes.get(self.pos..self.pos + pat.len()) == Some(pat)
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), SaraswatiError> {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else if self.starts_with(b"//") {
                self.pos += 2;
                while let Some(c) = self.peek() {
                    self.pos += 1;
                    if c == b'\n' {
                        break;
                    }
                }
            } else if self.starts_with(b"/*") {
                let start = self.pos;
                self.pos += 2;
                let mut closed = false;
                while self.pos < self.bytes.len() {
                    if self.starts_with(b"*/") {
                        self.pos += 2;
                        closed = true;
                        break;
                    }
                    self.pos += 1;
                }
                if !closed {
                    return Err(SaraswatiError(format!("unclosed block comment at byte {start}")));
                }
            } else {
                break;
            }
        }
        Ok(())
    }

    fn read_quoted_str(&mut self) -> Result<String, SaraswatiError> {
        self.tick()?;
        let quote = self.peek().ok_or_else(|| self.err("expected quoted string"))?;
        if quote != b'"' && quote != b'\'' {
            return Err(self.err("expected quoted string"));
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(b) = self.peek() {
            if b == quote {
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 || b == 0x7f {
                return Err(self.err("unescaped control character in string literal"));
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self.peek().ok_or_else(|| self.err("unterminated escape sequence"))?;
                self.pos += 1;
                let ch = match esc {
                    b'"' => '"',
                    b'\'' => '\'',
                    b'\\' => '\\',
                    b'/' => '/',
                    b'n' => '\n',
                    b'r' => '\r',
                    b't' => '\t',
                    b'u' => {
                        let hex = self
                            .bytes
                            .get(self.pos..self.pos + 4)
                            .ok_or_else(|| self.err("truncated \\uXXXX escape"))?;
                        let hex_str = std::str::from_utf8(hex)
                            .map_err(|_| self.err("invalid \\uXXXX escape"))?;
                        let code = u16::from_str_radix(hex_str, 16)
                            .map_err(|_| self.err("invalid hex in \\uXXXX escape"))?;
                        if code > 0x7f || code < 0x20 {
                            return Err(self.err("non-ASCII or control \\uXXXX escape forbidden"));
                        }
                        self.pos += 4;
                        code as u8 as char
                    }
                    _ => return Err(self.err("unsupported string escape sequence")),
                };
                out.push(ch);
            } else {
                self.pos += 1;
                out.push(b as char);
            }
            if out.len() > MAX_SCHEMA_STRING_LEN {
                return Err(self.err("string literal exceeds maximum length"));
            }
        }
        Err(self.err("unterminated string literal"))
    }

    fn read_bare_ident(&mut self) -> Result<String, SaraswatiError> {
        self.tick()?;
        let start = self.pos;
        let first = self.peek().ok_or_else(|| self.err("expected identifier"))?;
        if !(first.is_ascii_alphabetic() || first == b'_' || first == b'$') {
            return Err(self.err("invalid identifier start"));
        }
        self.pos += 1;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' || b == b'$' {
                self.pos += 1;
            } else {
                break;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("invalid UTF-8 identifier"))?;
        if s.len() > MAX_IDENT_LEN {
            return Err(self.err("identifier exceeds maximum length"));
        }
        Ok(s.to_string())
    }

    fn read_int(&mut self) -> Result<i128, SaraswatiError> {
        self.tick()?;
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digit_start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == digit_start {
            return Err(self.err("invalid integer literal"));
        }
        if let Some(next) = self.peek() {
            if next == b'.' || next == b'e' || next == b'E' || next.is_ascii_alphabetic() || next == b'_' {
                return Err(self.err("unsupported non-integer numeric literal"));
            }
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("invalid integer slice"))?;
        raw.parse::<i128>()
            .map_err(|_| self.err("integer literal overflow"))
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), SaraswatiError> {
        self.skip_ws_and_comments()?;
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            _ => Err(self.err(format!("expected '{}'", expected as char))),
        }
    }

    fn skip_js_export_preamble(&mut self) -> Result<(), SaraswatiError> {
        self.skip_ws_and_comments()?;
        if self.peek() == Some(b'{') {
            return Ok(());
        }
        let first = self.read_bare_ident()?;
        self.skip_ws_and_comments()?;
        match first.as_str() {
            "export" => {
                let kw = self.read_bare_ident()?;
                self.skip_ws_and_comments()?;
                match kw.as_str() {
                    "default" => {}
                    "const" | "let" | "var" => {
                        let _binding = self.read_bare_ident()?;
                        self.expect_byte(b'=')?;
                    }
                    _ => return Err(self.err("expected 'default', 'const', 'let', or 'var' after 'export'")),
                }
            }
            "const" | "let" | "var" => {
                let _binding = self.read_bare_ident()?;
                self.expect_byte(b'=')?;
            }
            "module" => {
                self.expect_byte(b'.')?;
                let prop = self.read_bare_ident()?;
                if prop != "exports" {
                    return Err(self.err("expected 'module.exports ='"));
                }
                self.expect_byte(b'=')?;
            }
            _ => return Err(self.err("expected '{' or JS schema export preamble")),
        }
        self.skip_ws_and_comments()?;
        if self.peek() != Some(b'{') {
            return Err(self.err("expected '{' starting schema object"));
        }
        Ok(())
    }

    fn read_value(&mut self) -> Result<RawVal, SaraswatiError> {
        self.skip_ws_and_comments()?;
        let b = self.peek().ok_or_else(|| self.err("unexpected end of schema"))?;
        match b {
            b'{' => self.read_object(),
            b'[' => self.read_array(),
            b'"' | b'\'' => Ok(RawVal::Str(self.read_quoted_str()?)),
            b'-' | b'0'..=b'9' => Ok(RawVal::Int(self.read_int()?)),
            _ => {
                let kw = self.read_bare_ident()?;
                match kw.as_str() {
                    "true" => Ok(RawVal::Bool(true)),
                    "false" => Ok(RawVal::Bool(false)),
                    "null" => Ok(RawVal::Null),
                    _ => Err(self.err(format!("unexpected identifier '{kw}' in value position"))),
                }
            }
        }
    }

    fn read_array(&mut self) -> Result<RawVal, SaraswatiError> {
        self.tick()?;
        self.expect_byte(b'[')?;
        self.enter_depth()?;
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                break;
            }
            if items.len() >= MAX_SCHEMA_MESSAGES {
                self.exit_depth();
                return Err(self.err("array item count exceeds limit"));
            }
            let val = self.read_value()?;
            items.push(val);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws_and_comments()?;
                    if self.peek() == Some(b']') {
                        self.pos += 1;
                        break;
                    }
                }
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    self.exit_depth();
                    return Err(self.err("expected ',' or ']' in array"));
                }
            }
        }
        self.exit_depth();
        Ok(RawVal::Array(items))
    }

    fn read_object(&mut self) -> Result<RawVal, SaraswatiError> {
        self.tick()?;
        self.expect_byte(b'{')?;
        self.enter_depth()?;
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b'}') {
                self.pos += 1;
                break;
            }
            let key = match self.peek() {
                Some(b'"') | Some(b'\'') => self.read_quoted_str()?,
                Some(_) => self.read_bare_ident()?,
                None => {
                    self.exit_depth();
                    return Err(self.err("unexpected EOF in object"));
                }
            };
            if key.is_empty() || key.len() > MAX_IDENT_LEN {
                self.exit_depth();
                return Err(self.err(format!("invalid object key '{key}'")));
            }
            if map.contains_key(&key) {
                self.exit_depth();
                return Err(self.err(format!("duplicate key '{key}'")));
            }
            self.expect_byte(b':')?;
            let val = self.read_value()?;
            map.insert(key, val);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws_and_comments()?;
                    if self.peek() == Some(b'}') {
                        self.pos += 1;
                        break;
                    }
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    self.exit_depth();
                    return Err(self.err("expected ',' or '}' in object"));
                }
            }
        }
        self.exit_depth();
        Ok(RawVal::Object(map))
    }
}

fn is_reserved_keyword(s: &str) -> bool {
    matches!(
        s,
        "as" | "async"
            | "await"
            | "break"
            | "case"
            | "char"
            | "class"
            | "const"
            | "constructor"
            | "continue"
            | "crate"
            | "default"
            | "do"
            | "double"
            | "dyn"
            | "else"
            | "enum"
            | "export"
            | "extern"
            | "false"
            | "fn"
            | "for"
            | "if"
            | "impl"
            | "import"
            | "in"
            | "int"
            | "interface"
            | "let"
            | "loop"
            | "match"
            | "mod"
            | "move"
            | "mut"
            | "new"
            | "null"
            | "prototype"
            | "pub"
            | "ref"
            | "return"
            | "self"
            | "Self"
            | "static"
            | "struct"
            | "super"
            | "switch"
            | "this"
            | "trait"
            | "true"
            | "type"
            | "typeof"
            | "unsafe"
            | "use"
            | "var"
            | "void"
            | "where"
            | "while"
            | "__proto__"
    )
}

fn validate_code_ident(s: &str, role: &str, allow_leading_underscore: bool) -> Result<(), SaraswatiError> {
    if s.is_empty() || s.len() > MAX_IDENT_LEN {
        return Err(SaraswatiError(format!("invalid {role} identifier '{s}'")));
    }
    let bytes = s.as_bytes();
    let valid_first = bytes[0].is_ascii_alphabetic() || (allow_leading_underscore && bytes[0] == b'_');
    if !valid_first || !bytes[1..].iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_') {
        return Err(SaraswatiError(format!("invalid {role} identifier '{s}'")));
    }
    if is_reserved_keyword(s) {
        return Err(SaraswatiError(format!("{role} identifier '{s}' is a reserved keyword")));
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum CharRule {
    AppId,
    Version,
    Topic { allow_star: bool },
}

fn validate_allowed_chars(s: &str, role: &str, rule: CharRule) -> Result<(), SaraswatiError> {
    let bytes = s.as_bytes();
    let alpha_head = matches!(rule, CharRule::AppId);
    if bytes.is_empty() || bytes.len() > MAX_IDENT_LEN || (alpha_head && !bytes[0].is_ascii_alphabetic()) {
        return Err(SaraswatiError(format!("invalid {role} '{s}'")));
    }
    let ok = bytes.iter().all(|b| {
        b.is_ascii_alphanumeric()
            || match rule {
                CharRule::AppId => matches!(*b, b'_' | b'-'),
                CharRule::Version => matches!(*b, b'.' | b'_' | b'+' | b'-'),
                CharRule::Topic { allow_star } => {
                    matches!(*b, b'.' | b'_' | b':' | b'-' | b'/') || (allow_star && *b == b'*')
                }
            }
    });
    if !ok {
        return Err(SaraswatiError(format!("invalid {role} '{s}'")));
    }
    Ok(())
}

fn expect_obj<'a>(val: &'a RawVal, ctx: &str) -> Result<&'a BTreeMap<String, RawVal>, SaraswatiError> {
    match val {
        RawVal::Object(m) => Ok(m),
        _ => Err(SaraswatiError(format!("{ctx} must be an object"))),
    }
}

fn expect_str<'a>(val: &'a RawVal, ctx: &str) -> Result<&'a str, SaraswatiError> {
    match val {
        RawVal::Str(s) => Ok(s.as_str()),
        _ => Err(SaraswatiError(format!("{ctx} must be a string"))),
    }
}

fn expect_bool(val: &RawVal, ctx: &str) -> Result<bool, SaraswatiError> {
    match val {
        RawVal::Bool(b) => Ok(*b),
        _ => Err(SaraswatiError(format!("{ctx} must be a boolean"))),
    }
}

fn reject_unknown_keys(map: &BTreeMap<String, RawVal>, allowed: &[&str], ctx: &str) -> Result<(), SaraswatiError> {
    for k in map.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(SaraswatiError(format!("unknown key '{k}' in {ctx}")));
        }
    }
    Ok(())
}

fn extract_sidecar(root: &BTreeMap<String, RawVal>) -> Result<SidecarSpec, SaraswatiError> {
    let Some(raw) = root.get("sidecar") else {
        return Ok(SidecarSpec {
            subscriptions: Vec::new(),
            e2ee_required: true,
            gas_limit: DEFAULT_SIDECAR_GAS_LIMIT,
        });
    };
    let map = expect_obj(raw, "sidecar")?;
    reject_unknown_keys(map, &["subscriptions", "e2ee_required", "gas_limit"], "sidecar")?;
    let e2ee_required = match map.get("e2ee_required") {
        Some(v) => expect_bool(v, "sidecar.e2ee_required")?,
        None => true,
    };
    let gas_limit = match map.get("gas_limit") {
        Some(RawVal::Int(n)) => u32::try_from(*n)
            .ok()
            .filter(|g| *g > 0)
            .ok_or_else(|| SaraswatiError("sidecar.gas_limit must be 1..=u32::MAX".into()))?,
        Some(_) => return Err(SaraswatiError("sidecar.gas_limit must be an integer".into())),
        None => DEFAULT_SIDECAR_GAS_LIMIT,
    };
    let mut subscriptions = Vec::new();
    if let Some(sub_val) = map.get("subscriptions") {
        let arr = match sub_val {
            RawVal::Array(a) => a,
            _ => return Err(SaraswatiError("sidecar.subscriptions must be an array".into())),
        };
        if arr.len() > MAX_SCHEMA_SUBSCRIPTIONS {
            return Err(SaraswatiError("too many sidecar subscriptions".into()));
        }
        let mut seen = BTreeSet::new();
        for item in arr {
            let s = expect_str(item, "sidecar.subscriptions[]")?;
            validate_allowed_chars(s, "sidecar subscription", CharRule::Topic { allow_star: true })?;
            if !seen.insert(s.to_string()) {
                return Err(SaraswatiError(format!("duplicate sidecar subscription '{s}'")));
            }
            subscriptions.push(s.to_string());
        }
    }
    Ok(SidecarSpec {
        subscriptions,
        e2ee_required,
        gas_limit,
    })
}

fn extract_opt_int(
    map: &BTreeMap<String, RawVal>,
    primary: &str,
    alias: &str,
    ctx: &str,
) -> Result<Option<i128>, SaraswatiError> {
    if map.contains_key(primary) && map.contains_key(alias) {
        return Err(SaraswatiError(format!("{ctx}: specify '{primary}' or '{alias}', not both")));
    }
    match map.get(primary).or_else(|| map.get(alias)) {
        None | Some(RawVal::Null) => Ok(None),
        Some(RawVal::Int(v)) => Ok(Some(*v)),
        Some(_) => Err(SaraswatiError(format!("{ctx}.{primary} must be an integer or null"))),
    }
}

fn extract_field(raw: &RawVal, model_name: &str) -> Result<FieldSpec, SaraswatiError> {
    let map = expect_obj(raw, model_name)?;
    reject_unknown_keys(
        map,
        &["name", "type", "required", "min", "min_val", "max", "max_val", "max_len"],
        model_name,
    )?;
    let name = expect_str(
        map.get("name")
            .ok_or_else(|| SaraswatiError(format!("{model_name}: field missing 'name'")))?,
        &format!("{model_name}.field.name"),
    )?;
    validate_code_ident(name, "field", true)?;

    let ctx = format!("{model_name}.{name}");
    let type_str = expect_str(
        map.get("type")
            .ok_or_else(|| SaraswatiError(format!("{ctx}: missing 'type'")))?,
        &format!("{ctx}.type"),
    )?;
    let kind = PrimType::parse(type_str)
        .ok_or_else(|| SaraswatiError(format!("{ctx}: unsupported type '{type_str}'")))?;

    let required = match map.get("required") {
        Some(v) => expect_bool(v, &format!("{ctx}.required"))?,
        None => true,
    };
    let min_val = extract_opt_int(map, "min", "min_val", &ctx)?;
    let max_val = extract_opt_int(map, "max", "max_val", &ctx)?;
    if (min_val.is_some() || max_val.is_some()) && matches!(kind, PrimType::Bool | PrimType::Str) {
        return Err(SaraswatiError(format!(
            "{ctx}: min/max bounds are not valid on type '{}'",
            kind.as_str()
        )));
    }
    let max_len = match map.get("max_len") {
        None | Some(RawVal::Null) => None,
        Some(RawVal::Int(n)) => {
            if kind != PrimType::Str {
                return Err(SaraswatiError(format!("{ctx}: max_len is only valid on 'str'")));
            }
            let len = usize::try_from(*n)
                .map_err(|_| SaraswatiError(format!("{ctx}: max_len must be non-negative")))?;
            Some(len)
        }
        Some(_) => return Err(SaraswatiError(format!("{ctx}.max_len must be an integer or null"))),
    };

    Ok(FieldSpec {
        name: name.to_string(),
        kind,
        required,
        min_val,
        max_val,
        max_len,
    })
}

fn extract_models(root: &BTreeMap<String, RawVal>) -> Result<BTreeMap<String, ModelSpec>, SaraswatiError> {
    let raw = root
        .get("models")
        .ok_or_else(|| SaraswatiError("schema missing required 'models' object".into()))?;
    let map = expect_obj(raw, "models")?;
    if map.len() > MAX_SCHEMA_MODELS {
        return Err(SaraswatiError("too many models in schema".into()));
    }
    let mut models = BTreeMap::new();
    let mut seen_lower = BTreeSet::new();
    for (model_name, val) in map {
        validate_code_ident(model_name, "model", false)?;
        let lower = model_name.to_ascii_lowercase();
        if !seen_lower.insert(lower) {
            return Err(SaraswatiError(format!(
                "case-colliding model name '{model_name}' in C11 ABI"
            )));
        }
        let field_vals = match val {
            RawVal::Array(arr) => arr,
            RawVal::Object(obj) => {
                reject_unknown_keys(obj, &["fields"], model_name)?;
                match obj.get("fields") {
                    Some(RawVal::Array(arr)) => arr,
                    _ => {
                        return Err(SaraswatiError(format!(
                            "model '{model_name}' must contain a 'fields' array"
                        )))
                    }
                }
            }
            _ => {
                return Err(SaraswatiError(format!(
                    "model '{model_name}' must be an array of field specs"
                )))
            }
        };
        if field_vals.is_empty() || field_vals.len() > MAX_SCHEMA_FIELDS {
            return Err(SaraswatiError(format!(
                "model '{model_name}' must have 1..={MAX_SCHEMA_FIELDS} fields"
            )));
        }
        let mut fields = Vec::new();
        let mut seen_fields = BTreeSet::new();
        for fv in field_vals {
            let fld = extract_field(fv, model_name)?;
            if !seen_fields.insert(fld.name.clone()) {
                return Err(SaraswatiError(format!(
                    "duplicate field '{model_name}.{}'",
                    fld.name
                )));
            }
            fields.push(fld);
        }
        models.insert(
            model_name.clone(),
            ModelSpec {
                name: model_name.clone(),
                fields,
            },
        );
    }
    Ok(models)
}

fn extract_ops(root: &BTreeMap<String, RawVal>) -> Result<BTreeMap<String, OpSpec>, SaraswatiError> {
    let Some(raw) = root.get("ops") else {
        return Ok(BTreeMap::new());
    };
    let map = expect_obj(raw, "ops")?;
    if map.len() > MAX_SCHEMA_OPS {
        return Err(SaraswatiError("too many ops in schema".into()));
    }
    let mut ops = BTreeMap::new();
    for (op_name, val) in map {
        validate_code_ident(op_name, "op", true)?;
        let obj = expect_obj(val, op_name)?;
        reject_unknown_keys(
            obj,
            &[
                "kind",
                "input",
                "input_model",
                "output",
                "output_model",
                "topic",
                "allow_plaintext",
                "audit_reason",
            ],
            op_name,
        )?;
        let kind_str = expect_str(
            obj.get("kind")
                .ok_or_else(|| SaraswatiError(format!("op '{op_name}' missing required 'kind'")))?,
            &format!("ops.{op_name}.kind"),
        )?;
        let kind = parse_gql_op_kind(kind_str)
            .ok_or_else(|| SaraswatiError(format!("op '{op_name}' unsupported kind '{kind_str}'")))?;

        if obj.contains_key("input") && obj.contains_key("input_model") {
            return Err(SaraswatiError(format!(
                "op '{op_name}': specify 'input' or 'input_model', not both"
            )));
        }
        let input_model = match obj.get("input").or_else(|| obj.get("input_model")) {
            None | Some(RawVal::Null) => None,
            Some(v) => {
                let s = expect_str(v, &format!("ops.{op_name}.input"))?;
                validate_code_ident(s, "model reference", false)?;
                Some(s.to_string())
            }
        };

        if obj.contains_key("output") && obj.contains_key("output_model") {
            return Err(SaraswatiError(format!(
                "op '{op_name}': specify 'output' or 'output_model', not both"
            )));
        }
        let output_val = obj
            .get("output")
            .or_else(|| obj.get("output_model"))
            .ok_or_else(|| SaraswatiError(format!("op '{op_name}' missing required 'output'")))?;
        let output_model = expect_str(output_val, &format!("ops.{op_name}.output"))?;
        validate_code_ident(output_model, "output model reference", false)?;

        let topic = match obj.get("topic") {
            None | Some(RawVal::Null) => None,
            Some(v) => {
                let t = expect_str(v, &format!("ops.{op_name}.topic"))?;
                validate_allowed_chars(t, "op topic", CharRule::Topic { allow_star: false })?;
                Some(t.to_string())
            }
        };
        let allow_plaintext = match obj.get("allow_plaintext") {
            None => false,
            Some(v) => expect_bool(v, &format!("ops.{op_name}.allow_plaintext"))?,
        };
        let audit_reason = match obj.get("audit_reason") {
            None | Some(RawVal::Null) => String::new(),
            Some(v) => expect_str(v, &format!("ops.{op_name}.audit_reason"))?.to_string(),
        };

        ops.insert(
            op_name.clone(),
            OpSpec {
                name: op_name.clone(),
                kind,
                input_model,
                output_model: output_model.to_string(),
                topic,
                allow_plaintext,
                audit_reason,
            },
        );
    }
    Ok(ops)
}

fn extract_str_list(
    root: &BTreeMap<String, RawVal>,
    key: &str,
    max_len: usize,
    is_ident: bool,
) -> Result<Vec<String>, SaraswatiError> {
    let Some(raw) = root.get(key) else {
        return Ok(Vec::new());
    };
    let arr = match raw {
        RawVal::Array(a) => a,
        _ => return Err(SaraswatiError(format!("'{key}' must be an array of strings"))),
    };
    if arr.len() > max_len {
        return Err(SaraswatiError(format!("'{key}' exceeds maximum length {max_len}")));
    }
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for item in arr {
        let s = expect_str(item, key)?;
        if is_ident {
            validate_code_ident(s, "message", false)?;
        } else {
            validate_allowed_chars(s, "signal", CharRule::Topic { allow_star: false })?;
        }
        if !seen.insert(s.to_string()) {
            return Err(SaraswatiError(format!("duplicate entry '{s}' in '{key}'")));
        }
        out.push(s.to_string());
    }
    Ok(out)
}

fn build_app_schema(root_val: &RawVal) -> Result<AppSchema, SaraswatiError> {
    let root = expect_obj(root_val, "schema root")?;
    reject_unknown_keys(
        root,
        &["app_id", "version", "sidecar", "models", "ops", "messages", "signals"],
        "schema root",
    )?;
    let app_id = expect_str(
        root.get("app_id")
            .ok_or_else(|| SaraswatiError("schema missing required 'app_id'".into()))?,
        "app_id",
    )?;
    validate_allowed_chars(app_id, "app_id", CharRule::AppId)?;

    let version = expect_str(
        root.get("version")
            .ok_or_else(|| SaraswatiError("schema missing required 'version'".into()))?,
        "version",
    )?;
    validate_allowed_chars(version, "schema version", CharRule::Version)?;

    let sidecar = extract_sidecar(root)?;
    let models = extract_models(root)?;
    let ops = extract_ops(root)?;
    let messages = extract_str_list(root, "messages", MAX_SCHEMA_MESSAGES, true)?;
    let signals = extract_str_list(root, "signals", MAX_SCHEMA_SIGNALS, false)?;

    Ok(AppSchema {
        app_id: app_id.to_string(),
        version: version.to_string(),
        sidecar,
        models,
        ops,
        messages,
        signals,
    })
}

/// Parse strict JSON (`.maat.json`) or JS export syntax (`export const SCHEMA = { ... };`)
/// into one validated `AppSchema` (100% 7-bit ASCII, bounded depth, zero external deps).
pub fn parse_schema_text(src: &str) -> Result<AppSchema, SaraswatiError> {
    if src.len() > MAX_SCHEMA_BYTES {
        return Err(SaraswatiError(format!(
            "schema source ({} B) exceeds maximum {MAX_SCHEMA_BYTES} B",
            src.len()
        )));
    }
    if !src.is_ascii() {
        return Err(SaraswatiError("non-ASCII bytes are forbidden in Saraswati schema".into()));
    }
    if src.bytes().any(|b| (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) || b == 0x7f) {
        return Err(SaraswatiError("control bytes are forbidden in Saraswati schema".into()));
    }
    if src.trim().is_empty() {
        return Err(SaraswatiError("empty Saraswati schema".into()));
    }

    let mut scanner = Scanner::new(src);
    scanner.skip_js_export_preamble()?;
    let root_val = scanner.read_object()?;
    scanner.skip_ws_and_comments()?;
    if scanner.peek() == Some(b';') {
        scanner.pos += 1;
        scanner.skip_ws_and_comments()?;
    }
    if scanner.pos < scanner.bytes.len() {
        return Err(scanner.err("unexpected trailing syntax after schema object"));
    }
    build_app_schema(&root_val)
}
