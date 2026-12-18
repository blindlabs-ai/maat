//! Pure-Rust Maat Saraswati Web Hygiene Linter (`MAAT-01`, `MAAT-04`, `MAAT-07`, `MAAT-11`).
//! `#![forbid(unsafe_code)]`, zero unwrap, zero dot-clamp, zero external crates.

use std::collections::{BTreeMap, BTreeSet};

use super::consts::{
    RuleId, MAAT01_DOC_METHODS, MAAT01_DOM_SINKS, MAAT01_TIMER_FNS, MAAT04_SELECTOR_FNS,
    MAAT07_CLAMP_METHOD, MAAT11_FAB_CLEARANCE_MIN_PX, MAAT11_FAB_SELECTORS,
    MAAT11_LIST_SCROLL_SELECTORS, MAAT11_NEG_MARGIN_FLOOR_PX, MAAT11_NEG_MARGIN_SELECTORS,
    MAAT11_OVERLAY_SCROLL_SELECTORS,
};
use super::css_html::{
    extract_selector_leaf_tokens, find_ascii_ci, parse_css_px, parse_css_rules, parse_html_tree,
    HtmlTree,
};
use super::types::ContractFinding;

#[derive(Debug, Clone, PartialEq, Eq)]
enum JsTok {
    Ident(String),
    Str(String),
    Tmpl { text: String, has_interp: bool },
    Punct(&'static str),
    Other,
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$'
}

fn is_ident_cont(b: u8) -> bool {
    is_ident_start(b) || b.is_ascii_digit()
}

fn prev_allows_regex(toks: &[JsTok]) -> bool {
    match toks.last() {
        None => true,
        Some(JsTok::Punct(p)) => !matches!(*p, ")" | "]"),
        Some(JsTok::Ident(id)) => {
            matches!(id.as_str(), "return" | "throw" | "case" | "typeof" | "void" | "delete" | "await" | "yield" | "in" | "of")
        }
        Some(JsTok::Other) => false,
        Some(JsTok::Str(_)) | Some(JsTok::Tmpl { .. }) => false,
    }
}

fn scan_quoted(bytes: &[u8], start: usize, quote: u8) -> (String, usize) {
    let mut out = String::new();
    let mut i = start;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            let nxt = bytes[i + 1];
            match nxt {
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                other => out.push(other as char),
            }
            i += 2;
            continue;
        }
        if b == quote {
            return (out, i + 1);
        }
        out.push(b as char);
        i += 1;
    }
    (out, bytes.len())
}

fn tokenize_js(src: &str) -> Vec<JsTok> {
    let bytes = src.as_bytes();
    let mut toks = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'/' {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if bytes[i + 1] == b'*' {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
                continue;
            }
            if prev_allows_regex(&toks) {
                i += 1;
                let mut in_cls = false;
                while i < bytes.len() {
                    let rb = bytes[i];
                    if rb == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                        continue;
                    }
                    if rb == b'[' {
                        in_cls = true;
                    } else if rb == b']' {
                        in_cls = false;
                    } else if rb == b'/' && !in_cls {
                        i += 1;
                        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                            i += 1;
                        }
                        break;
                    } else if rb == b'\n' {
                        break;
                    }
                    i += 1;
                }
                toks.push(JsTok::Other);
                continue;
            }
        }
        if b == b'"' || b == b'\'' {
            let (s, next) = scan_quoted(bytes, i + 1, b);
            toks.push(JsTok::Str(s));
            i = next;
            continue;
        }
        if b == b'`' {
            let (s, next) = scan_quoted(bytes, i + 1, b'`');
            let has_interp = s.contains("${");
            toks.push(JsTok::Tmpl { text: s, has_interp });
            i = next;
            continue;
        }
        if is_ident_start(b) {
            let start = i;
            i += 1;
            while i < bytes.len() && is_ident_cont(bytes[i]) {
                i += 1;
            }
            toks.push(JsTok::Ident(src[start..i].to_string()));
            continue;
        }
        if b.is_ascii_digit() {
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'.' || bytes[i] == b'_') {
                i += 1;
            }
            toks.push(JsTok::Other);
            continue;
        }
        if b == b'?' && i + 1 < bytes.len() && bytes[i + 1] == b'.' {
            toks.push(JsTok::Punct("?."));
            i += 2;
            continue;
        }
        if b == b'=' && i + 1 < bytes.len() && bytes[i + 1] == b'>' {
            toks.push(JsTok::Punct("=>"));
            i += 2;
            continue;
        }
        let p = match b {
            b'.' => Some("."),
            b'(' => Some("("),
            b')' => Some(")"),
            b'{' => Some("{"),
            b'}' => Some("}"),
            b'[' => Some("["),
            b']' => Some("]"),
            b'=' => Some("="),
            b',' => Some(","),
            b';' => Some(";"),
            b':' => Some(":"),
            _ => None,
        };
        if let Some(ps) = p {
            toks.push(JsTok::Punct(ps));
        } else {
            toks.push(JsTok::Other);
        }
        i += 1;
    }
    toks
}

fn is_dot_punct(tok: Option<&JsTok>) -> bool {
    matches!(tok, Some(JsTok::Punct(".")) | Some(JsTok::Punct("?.")))
}

fn split_first_call_arg(toks: &[JsTok], open_paren: usize) -> Vec<&JsTok> {
    let mut depth = 0usize;
    let mut out = Vec::new();
    for tok in toks.iter().skip(open_paren) {
        match tok {
            JsTok::Punct("(") | JsTok::Punct("[") | JsTok::Punct("{") => {
                if depth >= 1 {
                    out.push(tok);
                }
                depth += 1;
            }
            JsTok::Punct(")") | JsTok::Punct("]") | JsTok::Punct("}") => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    break;
                }
                out.push(tok);
            }
            JsTok::Punct(",") if depth == 1 => break,
            _ if depth >= 1 => out.push(tok),
            _ => {}
        }
    }
    out
}

fn check_js_xss_tokens(label: &str, toks: &[JsTok], findings: &mut Vec<ContractFinding>) {
    let mut saw_dom_parser = false;
    let mut saw_text_html = false;
    for i in 0..toks.len() {
        let prev = i.checked_sub(1).and_then(|k| toks.get(k));
        let next = toks.get(i + 1);
        match &toks[i] {
            JsTok::Ident(v) if is_dot_punct(prev) => {
                if MAAT01_DOM_SINKS.contains(&v.as_str()) {
                    findings.push(ContractFinding {
                        rule: RuleId::Maat01XssSink,
                        detail: format!("{label}: disallowed DOM sink property .{v}"),
                        fix: "Use textContent or createElement/replaceChildren instead.".into(),
                    });
                } else if MAAT01_DOC_METHODS.contains(&v.as_str())
                    && i >= 2
                    && matches!(&toks[i - 2], JsTok::Ident(d) if d == "document")
                {
                    findings.push(ContractFinding {
                        rule: RuleId::Maat01XssSink,
                        detail: format!("{label}: disallowed document.{v}() call"),
                        fix: "Build DOM nodes safely with createElement/textContent.".into(),
                    });
                }
            }
            JsTok::Ident(v)
                if v == "eval"
                    && matches!(next, Some(JsTok::Punct("(")))
                    && !is_dot_punct(prev) =>
            {
                findings.push(ContractFinding {
                    rule: RuleId::Maat01XssSink,
                    detail: format!("{label}: disallowed dynamic eval() call"),
                    fix: "Remove eval() and use structured JSON/dispatch.".into(),
                });
            }
            JsTok::Ident(v)
                if v == "Function" && matches!(prev, Some(JsTok::Ident(n)) if n == "new") =>
            {
                findings.push(ContractFinding {
                    rule: RuleId::Maat01XssSink,
                    detail: format!("{label}: disallowed new Function constructor"),
                    fix: "Replace dynamic Function compilation with static functions.".into(),
                });
            }
            JsTok::Ident(v)
                if MAAT01_TIMER_FNS.contains(&v.as_str())
                    && matches!(next, Some(JsTok::Punct("("))) =>
            {
                let global_or_bare = !is_dot_punct(prev)
                    || (i >= 2
                        && matches!(&toks[i - 2], JsTok::Ident(g) if g == "window" || g == "globalThis"));
                if global_or_bare {
                    if let Some(JsTok::Str(_)) | Some(JsTok::Tmpl { .. }) = toks.get(i + 2) {
                        findings.push(ContractFinding {
                            rule: RuleId::Maat01XssSink,
                            detail: format!("{label}: string-eval {v}() call"),
                            fix: format!("Pass a function reference to {v}() instead of a string."),
                        });
                    }
                }
            }
            JsTok::Ident(v) if v == "DOMParser" => saw_dom_parser = true,
            JsTok::Str(s) | JsTok::Tmpl { text: s, .. }
                if find_ascii_ci(s, "text/html").is_some() =>
            {
                saw_text_html = true;
            }
            _ => {}
        }
    }
    if saw_dom_parser && saw_text_html {
        findings.push(ContractFinding {
            rule: RuleId::Maat01XssSink,
            detail: format!("{label}: DOMParser paired with text/html literal"),
            fix: "Avoid parsing untrusted HTML strings with DOMParser.".into(),
        });
    }
}

/// MAAT-01: Zero XSS sinks across HTML attributes and inline/external JS sources.
pub fn audit_xss_sinks(
    view_name: &str,
    html: &str,
    js_sources: &[(&str, &str)],
) -> Vec<ContractFinding> {
    let tree = parse_html_tree(html);
    let mut findings = Vec::new();
    for hit in &tree.xss_attr_hits {
        findings.push(ContractFinding {
            rule: RuleId::Maat01XssSink,
            detail: format!("{view_name}: HTML sink {hit}"),
            fix: "Bind listeners in JS via addEventListener and use safe URL schemes.".into(),
        });
    }
    for (line, body) in &tree.inline_scripts {
        let toks = tokenize_js(body);
        check_js_xss_tokens(&format!("{view_name}:script@L{line}"), &toks, &mut findings);
    }
    for (js_name, js_src) in js_sources {
        let toks = tokenize_js(js_src);
        check_js_xss_tokens(js_name, &toks, &mut findings);
    }
    findings
}

fn contains_css_token(haystack: &str, prefix: char, name: &str) -> bool {
    let needle = format!("{prefix}{name}");
    let bytes = haystack.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() || nb.len() > bytes.len() {
        return false;
    }
    let mut i = 0usize;
    while i + nb.len() <= bytes.len() {
        if &bytes[i..i + nb.len()] == nb {
            let after = bytes.get(i + nb.len()).copied().unwrap_or(0);
            if !(after.is_ascii_alphanumeric() || after == b'_' || after == b'-') {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn collect_js_wiring_refs(
    toks: &[JsTok],
    js_label: &str,
    literal_strings: &mut BTreeSet<String>,
    selector_strings: &mut Vec<String>,
    bind_action_ids: &mut Vec<(String, String)>,
) {
    for i in 0..toks.len() {
        match &toks[i] {
            JsTok::Str(s) => {
                literal_strings.insert(s.clone());
            }
            JsTok::Tmpl { text, has_interp: false } => {
                literal_strings.insert(text.clone());
            }
            JsTok::Ident(v)
                if MAAT04_SELECTOR_FNS.contains(&v.as_str())
                    && matches!(toks.get(i + 1), Some(JsTok::Punct("("))) =>
            {
                for arg_tok in split_first_call_arg(toks, i + 1) {
                    match arg_tok {
                        JsTok::Str(s) => selector_strings.push(s.clone()),
                        JsTok::Tmpl { text, .. } => selector_strings.push(text.clone()),
                        _ => {}
                    }
                }
            }
            JsTok::Ident(v)
                if v == "bindAction" && matches!(toks.get(i + 1), Some(JsTok::Punct("("))) =>
            {
                let first = split_first_call_arg(toks, i + 1);
                if first.len() == 1 {
                    if let JsTok::Str(id) = first[0] {
                        bind_action_ids.push((js_label.to_string(), id.clone()));
                    }
                }
            }
            _ => {}
        }
    }
}

/// MAAT-04: Verify `<button id="...">`, `<form id="...">`, submit inputs, and `role="tab|button"`
/// controls in HTML are wired by JS sources, and check `bindAction` targets exist.
pub fn audit_id_wiring(
    view_name: &str,
    html: &str,
    js_sources: &[(&str, &str)],
) -> Vec<ContractFinding> {
    let tree = parse_html_tree(html);
    let mut literal_strings = BTreeSet::new();
    let mut selector_strings = Vec::new();
    let mut bind_action_ids = Vec::new();

    for (line, body) in &tree.inline_scripts {
        let toks = tokenize_js(body);
        collect_js_wiring_refs(
            &toks,
            &format!("{view_name}:script@L{line}"),
            &mut literal_strings,
            &mut selector_strings,
            &mut bind_action_ids,
        );
    }
    for (js_name, js_src) in js_sources {
        let toks = tokenize_js(js_src);
        collect_js_wiring_refs(
            &toks,
            js_name,
            &mut literal_strings,
            &mut selector_strings,
            &mut bind_action_ids,
        );
    }

    let id_referenced = |cid: &str| -> bool {
        literal_strings.contains(cid)
            || literal_strings.contains(&format!("#{cid}"))
            || selector_strings.iter().any(|sel| contains_css_token(sel, '#', cid))
    };

    let mut findings = Vec::new();
    for el in &tree.elements {
        if !el.is_control || el.maat_static {
            continue;
        }
        let Some(ref cid) = el.id else {
            continue;
        };
        if id_referenced(cid) {
            continue;
        }
        if el.is_submit {
            if let Some(ref fid) = el.parent_form_id {
                if id_referenced(fid) {
                    continue;
                }
            }
        }
        let covered_by_sel = selector_strings.iter().any(|sel| {
            el.classes.iter().any(|c| contains_css_token(sel, '.', c))
                || el.data_attrs.iter().any(|da| sel.contains(&format!("[{da}")))
        });
        if !covered_by_sel {
            findings.push(ContractFinding {
                rule: RuleId::Maat04IdWiring,
                detail: format!(
                    "{view_name}: unwired HTML control <{} id=\"{cid}\"> has no JS reference",
                    el.tag
                ),
                fix: format!(
                    "Wire '{cid}' in JS (getElementById/querySelector) or mark data-maat-static=\"true\"."
                ),
            });
        }
    }

    for (lbl, bid) in bind_action_ids {
        if !tree.all_ids.contains(&bid) {
            findings.push(ContractFinding {
                rule: RuleId::Maat04IdWiring,
                detail: format!("{lbl}: bindAction(\"{bid}\") references missing HTML id"),
                fix: format!("Declare id=\"{bid}\" in HTML or remove stale bindAction call."),
            });
        }
    }

    findings
}

fn contains_dot_clamp_call(source: &str) -> bool {
    let bytes = source.as_bytes();
    let method = MAAT07_CLAMP_METHOD.as_bytes();
    let mut i = 0usize;
    while i + 1 + method.len() < bytes.len() {
        if bytes[i] == b'.' && &bytes[i + 1..i + 1 + method.len()] == method {
            let mut j = i + 1 + method.len();
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'(' {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// MAAT-07: Enforce 100% 7-bit ASCII and zero dot-clamp calls on any web source file.
pub fn audit_ascii_and_no_clamp(label: &str, source: &str) -> Vec<ContractFinding> {
    let mut findings = Vec::new();
    let non_ascii = source.bytes().filter(|&b| !b.is_ascii()).count();
    if non_ascii > 0 {
        findings.push(ContractFinding {
            rule: RuleId::Maat07AsciiNoClamp,
            detail: format!("{label}: found {non_ascii} non-ASCII byte(s)"),
            fix: "Replace non-ASCII glyphs with pure 7-bit ASCII or HTML entities.".into(),
        });
    }
    if contains_dot_clamp_call(source) {
        findings.push(ContractFinding {
            rule: RuleId::Maat07AsciiNoClamp,
            detail: format!("{label}: forbidden dot-{MAAT07_CLAMP_METHOD}() call detected"),
            fix: "Replace dot-clamp calls with explicit min/max bounds.".into(),
        });
    }
    findings
}

fn sel_contains_any(sel: &str, needles: &[&str]) -> bool {
    let low = sel.to_ascii_lowercase();
    needles.iter().any(|n| low.contains(n))
}

fn is_neg_margin_selector(sel: &str) -> bool {
    let low = sel.to_ascii_lowercase();
    for &kw in MAAT11_NEG_MARGIN_SELECTORS {
        if matches!(kw, "button" | "a" | "input") {
            let mut start = 0usize;
            while let Some(rel) = low[start..].find(kw) {
                let idx = start + rel;
                let before = idx.checked_sub(1).and_then(|k| low.as_bytes().get(k)).copied().unwrap_or(b' ');
                let after = low.as_bytes().get(idx + kw.len()).copied().unwrap_or(b' ');
                let b_ok = !before.is_ascii_alphanumeric() && before != b'_' && before != b'-' && before != b'.';
                let a_ok = !after.is_ascii_alphanumeric() && after != b'_' && after != b'-';
                if b_ok && a_ok {
                    return true;
                }
                start = idx + kw.len();
            }
        } else if low.contains(&format!(".{kw}")) || low.contains(kw) && low.contains('.') {
            return true;
        }
    }
    false
}

fn strip_important_lower(raw: &str) -> String {
    if let Some(idx) = find_ascii_ci(raw, "!important") {
        raw[..idx].trim().to_ascii_lowercase()
    } else {
        raw.trim().to_ascii_lowercase()
    }
}

fn has_no_shrink(decls: &BTreeMap<String, String>) -> bool {
    if let Some(fs) = decls.get("flex-shrink") {
        let v = strip_important_lower(fs);
        if v == "0" || v.parse::<f64>().is_ok_and(|x| x == 0.0) {
            return true;
        }
    }
    if let Some(fx) = decls.get("flex") {
        let v = strip_important_lower(fx);
        if v == "none" {
            return true;
        }
        let parts: Vec<&str> = v.split_ascii_whitespace().collect();
        if parts.get(1).is_some_and(|p| *p == "0") {
            return true;
        }
    }
    false
}

fn is_flex_grow_fill(decls: &BTreeMap<String, String>) -> bool {
    if let Some(fg) = decls.get("flex-grow") {
        let v = strip_important_lower(fg);
        if !v.is_empty() && v != "0" {
            return true;
        }
    }
    if let Some(fx) = decls.get("flex") {
        let v = strip_important_lower(fx);
        if !v.is_empty() && !matches!(v.as_str(), "none" | "initial" | "0") {
            if let Some(first) = v.split_ascii_whitespace().next() {
                if !matches!(first, "0" | "auto" | "none")
                    && !first.ends_with("px")
                    && !first.ends_with('%')
                    && !first.ends_with("rem")
                    && !first.ends_with("em")
                    && !first.ends_with("vh")
                    && !first.ends_with("vw")
                {
                    return true;
                }
            }
        }
    }
    false
}

fn collect_neg_margins(decls: &BTreeMap<String, String>) -> Vec<(&'static str, String)> {
    let mut hits = Vec::new();
    for prop in ["margin-top", "margin-bottom", "margin-left", "margin-right"] {
        if let Some(val) = decls.get(prop) {
            if let Some(px) = parse_css_px(val) {
                if px <= MAAT11_NEG_MARGIN_FLOOR_PX {
                    hits.push((prop, val.clone()));
                }
            }
        }
    }
    if let Some(val) = decls.get("margin") {
        let clean = strip_important_lower(val);
        let parts: Vec<&str> = clean.split_ascii_whitespace().collect();
        if (1..=4).contains(&parts.len()) {
            for tok in parts {
                if let Some(px) = parse_css_px(tok) {
                    if px <= MAAT11_NEG_MARGIN_FLOOR_PX {
                        hits.push(("margin", val.clone()));
                        break;
                    }
                }
            }
        }
    }
    hits
}

fn has_fab_bottom_clearance(decls: &BTreeMap<String, String>) -> bool {
    let pb = decls.get("padding-bottom").map(String::as_str).unwrap_or("");
    let pad = decls.get("padding").map(String::as_str).unwrap_or("");
    if pb.contains("calc(") || pb.contains("env(") || pad.contains("calc(") || pad.contains("env(") {
        return true;
    }
    if !pb.is_empty() {
        return parse_css_px(pb).is_some_and(|px| px >= MAAT11_FAB_CLEARANCE_MIN_PX);
    }
    if !pad.is_empty() {
        let clean = strip_important_lower(pad);
        let parts: Vec<&str> = clean.split_ascii_whitespace().collect();
        let bottom_tok = match parts.len() {
            1 | 2 => Some(parts[0]),
            3 | 4 => Some(parts[2]),
            _ => None,
        };
        if let Some(bt) = bottom_tok {
            return parse_css_px(bt).is_some_and(|px| px >= MAAT11_FAB_CLEARANCE_MIN_PX);
        }
    }
    false
}

/// MAAT-11: Static CSS layout & overlap guard (flex-scroll shrink-clip trap,
/// negative-margin clipping on interactive/sibling selectors, and fixed FAB clearance).
pub fn audit_css_hygiene(
    view_name: &str,
    css_sources: &[(&str, &str)],
    html: &str,
) -> Vec<ContractFinding> {
    let tree: HtmlTree = parse_html_tree(html);
    let mut all_rules = Vec::new();
    for style in &tree.inline_styles {
        all_rules.extend(parse_css_rules(style));
    }
    for (_, css) in css_sources {
        all_rules.extend(parse_css_rules(css));
    }
    if all_rules.is_empty() {
        return Vec::new();
    }

    let mut by_scope: BTreeMap<String, BTreeMap<String, BTreeMap<String, String>>> = BTreeMap::new();
    for r in all_rules {
        let sc_map = by_scope.entry(r.scope).or_default();
        let sel_map = sc_map.entry(r.selector).or_default();
        for (k, v) in r.decls {
            sel_map.insert(k, v);
        }
    }
    let base_map = by_scope.get("base").cloned().unwrap_or_default();
    let scopes: Vec<String> = by_scope.keys().cloned().collect();

    let mut findings = Vec::new();
    let mut seen_flex: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut seen_neg: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut seen_fab: BTreeSet<(String, String)> = BTreeSet::new();

    for sc in &scopes {
        let mut eff: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        let mut all_sels: BTreeSet<String> = base_map.keys().cloned().collect();
        if let Some(sc_rules) = by_scope.get(sc) {
            all_sels.extend(sc_rules.keys().cloned());
        }
        for sel in all_sels {
            let mut merged = base_map.get(&sel).cloned().unwrap_or_default();
            if sc != "base" {
                if let Some(ov) = by_scope.get(sc).and_then(|m| m.get(&sel)) {
                    for (k, v) in ov {
                        merged.insert(k.clone(), v.clone());
                    }
                }
            }
            eff.insert(sel, merged);
        }

        let mut flex_scroll_parents: Vec<(String, Vec<String>)> = Vec::new();
        for (sel, decls) in &eff {
            let disp = decls.get("display").map(|s| strip_important_lower(s)).unwrap_or_default();
            let fdir = decls.get("flex-direction").map(|s| strip_important_lower(s)).unwrap_or_default();
            let fflow = decls.get("flex-flow").map(|s| strip_important_lower(s)).unwrap_or_default();
            let ovy = decls.get("overflow-y").map(|s| strip_important_lower(s)).unwrap_or_default();
            let ovx = decls.get("overflow-x").map(|s| strip_important_lower(s)).unwrap_or_default();
            let ov = decls.get("overflow").map(|s| strip_important_lower(s)).unwrap_or_default();
            let is_flex = matches!(disp.as_str(), "flex" | "inline-flex");
            let is_col = fdir.starts_with("column") || fflow.contains("column");
            let is_scroll_y = matches!(ovy.as_str(), "auto" | "scroll") || matches!(ov.as_str(), "auto" | "scroll");
            let is_scroll_x = !is_col && matches!(ovx.as_str(), "auto" | "scroll");
            if is_flex && ((is_col && is_scroll_y) || is_scroll_x) {
                let ptoks = extract_selector_leaf_tokens(sel);
                if !ptoks.is_empty() {
                    flex_scroll_parents.push((sel.clone(), ptoks));
                }
            }
        }

        for (p_sel, ptoks) in &flex_scroll_parents {
            if sel_contains_any(p_sel, MAAT11_OVERLAY_SCROLL_SELECTORS) {
                continue;
            }
            let mut child_toks: BTreeSet<String> = BTreeSet::new();
            for pt in ptoks {
                if let Some(set) = tree.edges.get(pt) {
                    child_toks.extend(set.iter().cloned());
                }
            }
            if child_toks.is_empty() {
                continue;
            }
            for (c_sel, c_decls) in &eff {
                if c_sel == p_sel {
                    continue;
                }
                let ctoks = extract_selector_leaf_tokens(c_sel);
                if !ctoks.iter().any(|t| child_toks.contains(t)) {
                    continue;
                }
                let c_disp = c_decls.get("display").map(|s| strip_important_lower(s)).unwrap_or_default();
                let c_pos = c_decls.get("position").map(|s| strip_important_lower(s)).unwrap_or_default();
                if matches!(c_disp.as_str(), "none" | "contents") || matches!(c_pos.as_str(), "absolute" | "fixed") {
                    continue;
                }
                if is_flex_grow_fill(c_decls) || c_decls.contains_key("aspect-ratio") {
                    continue;
                }
                let c_ov = c_decls.get("overflow").map(|s| strip_important_lower(s)).unwrap_or_default();
                let c_ovy = c_decls.get("overflow-y").map(|s| strip_important_lower(s)).unwrap_or_default();
                let c_ovx = c_decls.get("overflow-x").map(|s| strip_important_lower(s)).unwrap_or_default();
                let clips = matches!(c_ov.as_str(), "hidden" | "clip")
                    || matches!(c_ovy.as_str(), "hidden" | "clip")
                    || matches!(c_ovx.as_str(), "hidden" | "clip");
                if clips && !has_no_shrink(c_decls) {
                    let key = (sc.clone(), p_sel.clone(), c_sel.clone());
                    if seen_flex.insert(key) {
                        findings.push(ContractFinding {
                            rule: RuleId::Maat11CssClip,
                            detail: format!(
                                "{view_name}: flex-scroll child '{c_sel}' inside '{p_sel}' ({sc}) sets overflow hidden without flex-shrink: 0"
                            ),
                            fix: format!("Add 'flex-shrink: 0;' to {c_sel} inside {p_sel}."),
                        });
                    }
                }
            }
        }

        if let Some(sc_rules) = by_scope.get(sc) {
            for (sel, decls) in sc_rules {
                if !is_neg_margin_selector(sel) {
                    continue;
                }
                for (prop, val) in collect_neg_margins(decls) {
                    let key = (sc.clone(), sel.clone(), prop.to_string());
                    if seen_neg.insert(key) {
                        findings.push(ContractFinding {
                            rule: RuleId::Maat11CssClip,
                            detail: format!(
                                "{view_name}: negative margin ({prop}: {val}) on '{sel}' ({sc}) risks sibling overlap"
                            ),
                            fix: format!("Replace negative margin on {sel} with padding or flex/grid gap."),
                        });
                    }
                }
            }
        }

        let mut fixed_bottom_bars = Vec::new();
        for (sel, decls) in &eff {
            if !sel_contains_any(sel, MAAT11_FAB_SELECTORS) {
                continue;
            }
            let disp = decls.get("display").map(|s| strip_important_lower(s)).unwrap_or_default();
            let pos = decls.get("position").map(|s| strip_important_lower(s)).unwrap_or_default();
            if disp == "none" || pos != "fixed" {
                continue;
            }
            if decls.contains_key("inset") || (decls.contains_key("top") && decls.contains_key("bottom")) {
                continue;
            }
            if decls.contains_key("bottom") {
                fixed_bottom_bars.push(sel.clone());
            }
        }
        if !fixed_bottom_bars.is_empty() {
            for (p_sel, _) in &flex_scroll_parents {
                if sel_contains_any(p_sel, MAAT11_OVERLAY_SCROLL_SELECTORS)
                    || !sel_contains_any(p_sel, MAAT11_LIST_SCROLL_SELECTORS)
                {
                    continue;
                }
                if let Some(p_decls) = eff.get(p_sel) {
                    if !has_fab_bottom_clearance(p_decls) {
                        let key = (sc.clone(), p_sel.clone());
                        if seen_fab.insert(key) {
                            findings.push(ContractFinding {
                                rule: RuleId::Maat11CssClip,
                                detail: format!(
                                    "{view_name}: scroll container '{p_sel}' ({sc}) lacks bottom clearance for fixed {}",
                                    fixed_bottom_bars[0]
                                ),
                                fix: format!("Add bottom padding >= 48px to {p_sel}."),
                            });
                        }
                    }
                }
            }
        }
    }

    findings
}

/// Combined pure-Rust hygiene pass running `MAAT-01`, `MAAT-04`, `MAAT-07`, and `MAAT-11`.
pub fn audit_web_hygiene(
    view_name: &str,
    html: &str,
    css_sources: &[(&str, &str)],
    js_sources: &[(&str, &str)],
) -> Vec<ContractFinding> {
    let mut findings = Vec::new();
    findings.extend(audit_ascii_and_no_clamp(view_name, html));
    for (name, css) in css_sources {
        findings.extend(audit_ascii_and_no_clamp(name, css));
    }
    for (name, js) in js_sources {
        findings.extend(audit_ascii_and_no_clamp(name, js));
    }
    findings.extend(audit_xss_sinks(view_name, html, js_sources));
    findings.extend(audit_id_wiring(view_name, html, js_sources));
    findings.extend(audit_css_hygiene(view_name, css_sources, html));
    findings
}
