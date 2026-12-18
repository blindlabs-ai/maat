//! Shared zero-dependency CSS & HTML scanners for Saraswati `MAAT-01/04/11/24/25`.
//! `#![forbid(unsafe_code)]`, zero unwrap, zero dot-clamp, 100% 7-bit ASCII.

use std::collections::{BTreeMap, BTreeSet};

use super::consts::{
    HTML_VOID_TAGS, MAAT01_BAD_SCHEMES, MAAT01_URL_ATTRS,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CssRule {
    pub scope: String,
    pub selector: String,
    pub decls: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub(crate) struct HtmlElement {
    pub tag: String,
    pub id: Option<String>,
    pub classes: Vec<String>,
    pub data_attrs: Vec<String>,
    pub parent_idx: Option<usize>,
    pub children: Vec<usize>,
    pub inline_text_runs: Vec<usize>,
    pub max_word_runs: Vec<usize>,
    pub has_svg: bool,
    pub has_block_descendant: bool,
    pub is_control: bool,
    pub is_submit: bool,
    pub maat_static: bool,
    pub parent_form_id: Option<String>,
}

#[derive(Debug, Default)]
pub(crate) struct HtmlTree {
    pub elements: Vec<HtmlElement>,
    pub all_ids: BTreeSet<String>,
    pub xss_attr_hits: Vec<String>,
    pub edges: BTreeMap<String, BTreeSet<String>>,
    pub id_classes: BTreeMap<String, BTreeSet<String>>,
    pub inline_styles: Vec<String>,
    pub inline_scripts: Vec<(usize, String)>,
}

pub(crate) fn find_ascii_ci(haystack: &str, needle_lower: &str) -> Option<usize> {
    let hb = haystack.as_bytes();
    let nb = needle_lower.as_bytes();
    if nb.is_empty() || nb.len() > hb.len() {
        return None;
    }
    let last = hb.len() - nb.len();
    for i in 0..=last {
        let mut matched = true;
        for j in 0..nb.len() {
            if hb[i + j].to_ascii_lowercase() != nb[j] {
                matched = false;
                break;
            }
        }
        if matched {
            return Some(i);
        }
    }
    None
}

pub(crate) fn strip_css_comments(css: &str) -> String {
    let bytes = css.as_bytes();
    let mut out = String::with_capacity(css.len());
    let mut i = 0;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            out.push(b as char);
            if b == b'\\' && i + 1 < bytes.len() {
                i += 1;
                out.push(bytes[i] as char);
            } else if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            quote = Some(b);
            out.push(b as char);
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push(' ');
            continue;
        }
        if let Some(ch) = css[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn find_matching_brace(bytes: &[u8], open_idx: usize) -> usize {
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut i = open_idx;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'{' {
            depth += 1;
        } else if b == b'}' {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return i;
            }
        }
        i += 1;
    }
    bytes.len()
}

fn split_top_level_balanced(input: &str, is_sep: fn(char) -> bool) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut p_depth = 0usize;
    let mut b_depth = 0usize;
    for ch in input.chars() {
        match ch {
            '(' => {
                p_depth += 1;
                cur.push(ch);
            }
            ')' => {
                p_depth = p_depth.saturating_sub(1);
                cur.push(ch);
            }
            '[' => {
                b_depth += 1;
                cur.push(ch);
            }
            ']' => {
                b_depth = b_depth.saturating_sub(1);
                cur.push(ch);
            }
            c if p_depth == 0 && b_depth == 0 && is_sep(c) => {
                let t = cur.trim();
                if !t.is_empty() {
                    parts.push(t.to_string());
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let t = cur.trim();
    if !t.is_empty() {
        parts.push(t.to_string());
    }
    parts
}

fn split_css_selectors(header: &str) -> Vec<String> {
    split_top_level_balanced(header, |c| c == ',')
}

fn parse_css_decls(body: &str) -> BTreeMap<String, String> {
    let mut decls = BTreeMap::new();
    let mut cur = String::new();
    let mut p_depth = 0usize;
    let mut quote: Option<char> = None;
    let mut flush_decl = |raw: &str| {
        if let Some((k, v)) = raw.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vl = v.trim();
            if !kl.is_empty() && !vl.is_empty() {
                decls.insert(kl, vl.to_string());
            }
        }
    };
    let mut prev_esc = false;
    for ch in body.chars() {
        if let Some(q) = quote {
            cur.push(ch);
            if prev_esc {
                prev_esc = false;
            } else if ch == '\\' {
                prev_esc = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => {
                quote = Some(ch);
                cur.push(ch);
            }
            '(' => {
                p_depth += 1;
                cur.push(ch);
            }
            ')' => {
                p_depth = p_depth.saturating_sub(1);
                cur.push(ch);
            }
            ';' if p_depth == 0 => {
                flush_decl(&cur);
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    if !cur.trim().is_empty() {
        flush_decl(&cur);
    }
    decls
}

const MAX_CSS_DEPTH: usize = 64;

fn parse_css_block(clean: &str, scope: &str, out: &mut Vec<CssRule>) {
    parse_css_block_depth(clean, scope, out, 0);
}

fn parse_css_block_depth(clean: &str, scope: &str, out: &mut Vec<CssRule>, depth: usize) {
    if depth >= MAX_CSS_DEPTH {
        return;
    }
    let bytes = clean.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let mut i = pos;
        let mut quote: Option<u8> = None;
        while i < bytes.len() {
            let b = bytes[i];
            if let Some(q) = quote {
                if b == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if b == q {
                    quote = None;
                }
                i += 1;
                continue;
            }
            if b == b'"' || b == b'\'' {
                quote = Some(b);
                i += 1;
                continue;
            }
            if b == b'{' || b == b';' {
                break;
            }
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b';' {
            pos = i + 1;
            continue;
        }
        let header = clean.get(pos..i).unwrap_or("").trim();
        let close = find_matching_brace(bytes, i);
        let body = if close > i + 1 { clean.get(i + 1..close).unwrap_or("") } else { "" };
        pos = (close + 1).min(bytes.len());
        if header.is_empty() {
            continue;
        }
        let low = header.to_ascii_lowercase();
        if low.starts_with("@media") {
            parse_css_block_depth(body, header, out, depth + 1);
        } else if low.starts_with('@') {
            if low.starts_with("@supports") || low.starts_with("@layer") {
                parse_css_block_depth(body, scope, out, depth + 1);
            }
        } else {
            let decls = parse_css_decls(body);
            if !decls.is_empty() {
                for sel in split_css_selectors(header) {
                    out.push(CssRule {
                        scope: scope.to_string(),
                        selector: sel,
                        decls: decls.clone(),
                    });
                }
            }
        }
    }
}

pub(crate) fn parse_css_rules(css: &str) -> Vec<CssRule> {
    let clean = strip_css_comments(css);
    let mut out = Vec::new();
    parse_css_block(&clean, "base", &mut out);
    out
}

pub(crate) fn media_applies_to_viewport(scope: &str, viewport_px: u32) -> bool {
    if scope == "base" {
        return true;
    }
    let low = scope.to_ascii_lowercase();
    if low.contains("print") && !low.contains("screen") {
        return false;
    }
    let check_bound = |key: &str, is_max: bool| -> Option<bool> {
        let idx = low.find(key)?;
        let rest = low.get(idx + key.len()..)?.trim_start();
        let rest = rest.strip_prefix(':')?.trim_start();
        let px = parse_css_px(rest.split(|c: char| c == ')' || c.is_ascii_whitespace()).next()?)?;
        if is_max {
            Some((viewport_px as f64) <= px)
        } else {
            Some((viewport_px as f64) >= px)
        }
    };
    if let Some(ok) = check_bound("max-width", true) {
        if !ok {
            return false;
        }
    }
    if let Some(ok) = check_bound("min-width", false) {
        if !ok {
            return false;
        }
    }
    true
}

pub(crate) fn parse_css_px(raw: &str) -> Option<f64> {
    let mut s = raw.trim();
    if let Some(idx) = find_ascii_ci(s, "!important") {
        s = s[..idx].trim();
    }
    if s.is_empty() {
        return None;
    }
    if s == "0" {
        return Some(0.0);
    }
    let low = s.to_ascii_lowercase();
    if let Some(num) = low.strip_suffix("px") {
        return num.trim().parse::<f64>().ok();
    }
    if let Some(num) = low.strip_suffix("rem") {
        return num.trim().parse::<f64>().ok().map(|v| v * 16.0);
    }
    if let Some(num) = low.strip_suffix("em") {
        return num.trim().parse::<f64>().ok().map(|v| v * 16.0);
    }
    None
}

fn strip_pseudo_clauses(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len());
    let bytes = seg.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b':' {
            i += 1;
            if i < bytes.len() && bytes[i] == b':' {
                i += 1;
            }
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-' || bytes[i] == b'_') {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'(' {
                let mut depth = 1usize;
                i += 1;
                while i < bytes.len() && depth > 0 {
                    if bytes[i] == b'(' {
                        depth += 1;
                    } else if bytes[i] == b')' {
                        depth -= 1;
                    }
                    i += 1;
                }
            }
            continue;
        }
        if bytes[i] == b'[' {
            while i < bytes.len() && bytes[i] != b']' {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn extract_compound_tokens(compound: &str) -> Vec<String> {
    let stripped = strip_pseudo_clauses(compound);
    let bytes = stripped.as_bytes();
    let mut toks = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'.' || bytes[i] == b'#' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'-') {
                i += 1;
            }
            if i > start + 1 {
                toks.push(stripped[start..i].to_string());
            }
            continue;
        }
        i += 1;
    }
    toks
}

pub(crate) fn extract_selector_chain_tokens(sel: &str) -> Vec<Vec<String>> {
    split_top_level_balanced(sel, |c| c.is_ascii_whitespace() || matches!(c, '>' | '+' | '~'))
        .into_iter()
        .map(|seg| extract_compound_tokens(&seg))
        .filter(|toks| !toks.is_empty())
        .collect()
}

pub(crate) fn extract_selector_leaf_tokens(sel: &str) -> Vec<String> {
    extract_selector_chain_tokens(sel)
        .into_iter()
        .last()
        .unwrap_or_default()
}

pub(crate) fn iter_tag_attrs(tag_body: &str) -> Vec<(&str, Option<&str>)> {
    let mut out = Vec::new();
    let bytes = tag_body.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'>'
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let name_end = i;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            if let Some(k) = tag_body.get(name_start..name_end) {
                if !k.is_empty() {
                    out.push((k, None));
                }
            }
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let (val_start, val_end) = if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            i += 1;
            let s = i;
            while i < bytes.len() && bytes[i] != quote {
                i += 1;
            }
            let e = i;
            if i < bytes.len() {
                i += 1;
            }
            (s, e)
        } else {
            let s = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                i += 1;
            }
            (s, i)
        };
        if let (Some(k), Some(v)) = (tag_body.get(name_start..name_end), tag_body.get(val_start..val_end)) {
            out.push((k, Some(v.trim())));
        }
    }
    out
}

pub(crate) fn extract_tag_attr<'a>(tag_body: &'a str, want_name_lower: &str) -> Option<&'a str> {
    for (k, v) in iter_tag_attrs(tag_body) {
        if k.eq_ignore_ascii_case(want_name_lower) {
            return v;
        }
    }
    None
}

pub(crate) fn collect_void_tags<'a>(html: &'a str, tag_lower: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let needle = format!("<{tag_lower}");
    let mut offset = 0;
    while offset < html.len() {
        let Some(rel) = find_ascii_ci(&html[offset..], &needle) else {
            break;
        };
        let start = offset + rel + needle.len();
        let next_b = html.as_bytes().get(start).copied().unwrap_or(0);
        if !(next_b.is_ascii_whitespace() || next_b == b'>' || next_b == b'/') {
            offset = start;
            continue;
        }
        let Some(close_rel) = html[start..].find('>') else {
            break;
        };
        out.push(&html[start..start + close_rel]);
        offset = start + close_rel + 1;
    }
    out
}

fn is_inline_handler_attr(attr_lower: &str) -> bool {
    attr_lower.len() > 2
        && attr_lower.starts_with("on")
        && attr_lower[2..].bytes().all(|b| b.is_ascii_alphabetic())
}

fn is_bad_url_scheme(val: &str) -> bool {
    let trimmed = val.trim_start();
    let lower = trimmed.to_ascii_lowercase();
    MAAT01_BAD_SCHEMES.iter().any(|p| {
        if *p == "data:text/html" {
            if let Some(after) = lower.strip_prefix("data") {
                let after = after.trim_start();
                if let Some(mime) = after.strip_prefix(':') {
                    return mime.trim_start().starts_with("text/html");
                }
            }
            false
        } else {
            lower.starts_with(p)
        }
    })
}

fn collapsed_text_metrics(raw: &str) -> (usize, usize) {
    let mut len = 0usize;
    let mut cur_word = 0usize;
    let mut max_word = 0usize;
    let mut prev_ws = true;
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            if !prev_ws {
                len += 1;
                prev_ws = true;
            }
            max_word = max_word.max(cur_word);
            cur_word = 0;
            i += 1;
            continue;
        }
        prev_ws = false;
        if bytes[i] == b'&' {
            if let Some(semi) = bytes[i..].iter().take(10).position(|&b| b == b';') {
                len += 1;
                cur_word += 1;
                i += semi + 1;
                continue;
            }
        }
        len += 1;
        cur_word += 1;
        i += 1;
    }
    max_word = max_word.max(cur_word);
    if prev_ws && len > 0 {
        len -= 1;
    }
    (len, max_word)
}

fn push_text_metrics(tree: &mut HtmlTree, stack: &[(String, Option<usize>)], raw: &str) {
    let (run, max_word) = collapsed_text_metrics(raw);
    if run > 0 {
        if let Some((_, Some(idx))) = stack.last() {
            tree.elements[*idx].inline_text_runs.push(run);
            tree.elements[*idx].max_word_runs.push(max_word);
        }
    }
}

pub(crate) fn find_tag_close(bytes: &[u8], start: usize) -> Option<usize> {
    let mut quote: Option<u8> = None;
    let mut i = start;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'>' {
            return Some(i);
        }
        i += 1;
    }
    None
}

pub(crate) fn parse_html_tree(html: &str) -> HtmlTree {
    let mut tree = HtmlTree::default();
    let bytes = html.as_bytes();
    let mut stack: Vec<(String, Option<usize>)> = Vec::new();
    let mut form_stack: Vec<Option<String>> = Vec::new();
    let mut in_template = 0usize;
    let mut svg_depth = 0usize;
    let mut skip_qs_depth = 0usize;
    let mut pos = 0usize;
    let mut line_no = 1usize;

    while pos < bytes.len() {
        let Some(rel_lt) = html[pos..].find('<') else {
            if in_template == 0 && svg_depth == 0 && skip_qs_depth == 0 {
                push_text_metrics(&mut tree, &stack, &html[pos..]);
            }
            break;
        };
        if rel_lt > 0 {
            let chunk = &html[pos..pos + rel_lt];
            line_no += chunk.bytes().filter(|&b| b == b'\n').count();
            if in_template == 0 && svg_depth == 0 && skip_qs_depth == 0 {
                push_text_metrics(&mut tree, &stack, chunk);
            }
            pos += rel_lt;
        }
        if html[pos..].starts_with("<!--") {
            let end = html[pos + 4..].find("-->").map(|d| pos + 4 + d + 3).unwrap_or(bytes.len());
            line_no += html[pos..end].bytes().filter(|&b| b == b'\n').count();
            pos = end;
            continue;
        }
        if html[pos..].starts_with("<!") || html[pos..].starts_with("<?") {
            let end = html[pos..].find('>').map(|d| pos + d + 1).unwrap_or(bytes.len());
            line_no += html[pos..end].bytes().filter(|&b| b == b'\n').count();
            pos = end;
            continue;
        }
        let Some(close_gt) = find_tag_close(bytes, pos + 1) else {
            break;
        };
        let raw_inside = html[pos + 1..close_gt].trim();
        line_no += html[pos..=close_gt].bytes().filter(|&b| b == b'\n').count();
        pos = close_gt + 1;

        if raw_inside.is_empty() {
            continue;
        }
        if let Some(closing) = raw_inside.strip_prefix('/') {
            let tag = closing.trim().to_ascii_lowercase();
            if tag == "template" {
                in_template = in_template.saturating_sub(1);
                continue;
            }
            if tag == "svg" {
                svg_depth = svg_depth.saturating_sub(1);
                continue;
            }
            if tag == "form" {
                let _ = form_stack.pop();
            }
            if let Some(found) = stack.iter().rposition(|(t, _)| *t == tag) {
                if skip_qs_depth > 0 {
                    let popped = stack.len() - found;
                    skip_qs_depth = skip_qs_depth.saturating_sub(popped);
                }
                stack.truncate(found);
            }
            continue;
        }

        let self_closing = raw_inside.ends_with('/');
        let tag_slice = raw_inside.strip_suffix('/').unwrap_or(raw_inside).trim();
        let name_end = tag_slice
            .find(|c: char| c.is_ascii_whitespace())
            .unwrap_or(tag_slice.len());
        let tag = tag_slice[..name_end].to_ascii_lowercase();
        let attr_str = tag_slice[name_end..].trim();

        if tag == "script" || tag == "style" {
            let close_needle = format!("</{tag}");
            let body_start = pos;
            let (body_end, next_pos) = if let Some(rel) = find_ascii_ci(&html[pos..], &close_needle) {
                let tag_end = html[pos + rel..].find('>').map(|d| pos + rel + d + 1).unwrap_or(bytes.len());
                (pos + rel, tag_end)
            } else {
                (bytes.len(), bytes.len())
            };
            let body = &html[body_start..body_end];
            for (k, v) in iter_tag_attrs(attr_str) {
                let kl = k.to_ascii_lowercase();
                if is_inline_handler_attr(&kl) {
                    tree.xss_attr_hits.push(format!("inline event attribute <{tag} {kl}=...>"));
                } else if MAAT01_URL_ATTRS.contains(&kl.as_str()) {
                    if let Some(val) = v {
                        if is_bad_url_scheme(val) {
                            tree.xss_attr_hits.push(format!("dangerous URL scheme in <{tag} {kl}>"));
                        }
                    }
                }
            }
            if in_template == 0 && !body.trim().is_empty() {
                if tag == "style" {
                    tree.inline_styles.push(body.to_string());
                } else {
                    let stype = extract_tag_attr(attr_str, "type").unwrap_or("").to_ascii_lowercase();
                    if stype.is_empty() || stype.contains("javascript") || stype == "module" {
                        tree.inline_scripts.push((line_no, body.to_string()));
                    }
                }
            }
            line_no += html[body_start..next_pos].bytes().filter(|&b| b == b'\n').count();
            pos = next_pos;
            continue;
        }

        if tag == "template" {
            if !self_closing {
                in_template += 1;
            }
            continue;
        }
        if tag == "svg" {
            if let Some((_, Some(idx))) = stack.last() {
                tree.elements[*idx].has_svg = true;
            }
            if !self_closing {
                svg_depth += 1;
            }
            continue;
        }
        if svg_depth > 0 {
            continue;
        }

        let mut el_id: Option<String> = None;
        let mut classes = Vec::new();
        let mut data_attrs = Vec::new();
        let mut role = String::new();
        let mut input_type = String::new();
        let mut maat_static = false;

        for (k, v) in iter_tag_attrs(attr_str) {
            let kl = k.to_ascii_lowercase();
            let val = v.unwrap_or("");
            if is_inline_handler_attr(&kl) {
                tree.xss_attr_hits.push(format!("inline event attribute <{tag} {kl}=...>"));
            } else if kl == "srcdoc" {
                tree.xss_attr_hits.push(format!("disallowed srcdoc attribute on <{tag}>"));
            } else if MAAT01_URL_ATTRS.contains(&kl.as_str()) && is_bad_url_scheme(val) {
                tree.xss_attr_hits.push(format!("dangerous URL scheme in <{tag} {kl}>"));
            }
            if kl == "id" && !val.is_empty() {
                el_id = Some(val.to_string());
            } else if kl == "class" && !val.is_empty() {
                classes.extend(val.split_ascii_whitespace().map(str::to_string));
            } else if kl.starts_with("data-") {
                data_attrs.push(kl.clone());
                if kl == "data-maat-static" && val.eq_ignore_ascii_case("true") {
                    maat_static = true;
                }
            } else if kl == "role" {
                role = val.to_ascii_lowercase();
            } else if kl == "type" {
                input_type = val.to_ascii_lowercase();
            }
        }

        if in_template > 0 {
            continue;
        }

        if skip_qs_depth > 0 {
            skip_qs_depth += 1;
        } else if el_id.as_deref() == Some("qs-code") {
            skip_qs_depth = 1;
        }

        if let Some(ref cid) = el_id {
            tree.all_ids.insert(cid.clone());
            if !classes.is_empty() {
                let entry = tree.id_classes.entry(format!("#{cid}")).or_default();
                for c in &classes {
                    entry.insert(format!(".{c}"));
                }
            }
        }

        let parent_idx = stack.last().and_then(|(_, idx)| *idx);
        let is_block = matches!(tag.as_str(), "p" | "ul" | "ol" | "blockquote" | "pre" | "table" | "h1" | "h2" | "h3" | "h4");
        if is_block {
            for (_, opt_idx) in &stack {
                if let Some(anc_idx) = *opt_idx {
                    tree.elements[anc_idx].has_block_descendant = true;
                }
            }
        }

        let mut my_toks = Vec::new();
        if let Some(ref cid) = el_id {
            my_toks.push(format!("#{cid}"));
        }
        for c in &classes {
            my_toks.push(format!(".{c}"));
        }
        if let Some(p_idx) = parent_idx {
            let p_el = &tree.elements[p_idx];
            let mut p_toks = Vec::new();
            if let Some(ref pid) = p_el.id {
                p_toks.push(format!("#{pid}"));
            }
            for pc in &p_el.classes {
                p_toks.push(format!(".{pc}"));
            }
            for pt in &p_toks {
                let entry = tree.edges.entry(pt.clone()).or_default();
                for ct in &my_toks {
                    entry.insert(ct.clone());
                }
            }
        }

        if tag == "form" && !self_closing {
            form_stack.push(el_id.clone());
        }
        let parent_form_id = if tag == "form" {
            None
        } else {
            form_stack.iter().rev().flatten().next().cloned()
        };

        let is_control = tag == "button"
            || tag == "form"
            || (tag == "input" && input_type == "submit")
            || matches!(role.as_str(), "tab" | "button");
        let is_submit = (tag == "input" && input_type == "submit")
            || (tag == "button" && (input_type.is_empty() || input_type == "submit"));

        let el_idx = tree.elements.len();
        tree.elements.push(HtmlElement {
            tag: tag.clone(),
            id: el_id,
            classes,
            data_attrs,
            parent_idx,
            children: Vec::new(),
            inline_text_runs: Vec::new(),
            max_word_runs: Vec::new(),
            has_svg: false,
            has_block_descendant: false,
            is_control,
            is_submit,
            maat_static,
            parent_form_id,
        });
        if let Some(p_idx) = parent_idx {
            tree.elements[p_idx].children.push(el_idx);
        }
        let is_void = self_closing || HTML_VOID_TAGS.contains(&tag.as_str());
        if !is_void {
            stack.push((tag, Some(el_idx)));
        }
    }
    tree
}
