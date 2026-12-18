//! Pure-Rust Maat Saraswati Web Layout & SEO Auditor (`MAAT-24`, `MAAT-25`).
//! `#![forbid(unsafe_code)]`, zero unwrap, zero dot-clamp, zero external crates.

use std::collections::BTreeMap;

use super::consts::{
    RuleId, DEFAULT_CELL_PAD_X_PX, DEFAULT_CHAR_WIDTH_PX, DEFAULT_CHIP_ICON_PX,
    DEFAULT_GRID_GAP_PX, DEFAULT_ICON_GAP_PX, MAAT_BUDGET_PREFIX, MIN_GRID_CELL_PX,
    SEO_HTTPS_PREFIX, SEO_MAX_TITLE_LEN, SEO_MIN_DESC_LEN, SEO_MIN_TITLE_LEN, SEO_OG_REQUIRED,
    SEO_RASTER_EXTS, SEO_TWITTER_CARDS,
};
use super::css_html::{
    collect_void_tags, extract_selector_chain_tokens, extract_tag_attr, find_ascii_ci,
    media_applies_to_viewport, parse_css_px, parse_css_rules, parse_html_tree, CssRule,
    HtmlElement, HtmlTree,
};
use super::types::{ContractFinding, GridBudgetSpec};

/// MAAT-24: Exact `u32` static CSS grid cell-width overflow proof.
/// Catches clipped labels (e.g. `Custom` truncated to `Custo` inside narrow equal-width grids)
/// deterministically before any browser render.
pub fn audit_layout_overflow(spec: &GridBudgetSpec) -> Vec<ContractFinding> {
    let mut findings = Vec::new();
    let Some(chk) = spec.evaluate() else {
        findings.push(ContractFinding {
            rule: RuleId::Maat24LayoutOverflow,
            detail: format!("{}: '{}' declares columns=0", spec.view_name, spec.selector),
            fix: "Declare columns >= 1 in grid budget spec.".into(),
        });
        return findings;
    };
    if chk.cell_px < MIN_GRID_CELL_PX && spec.max_label_chars > 0 {
        findings.push(ContractFinding {
            rule: RuleId::Maat24LayoutOverflow,
            detail: format!(
                "{}: '{}' cell_px={} below floor {}px ({} cols in {}px container)",
                spec.view_name,
                spec.selector,
                chk.cell_px,
                MIN_GRID_CELL_PX,
                spec.columns,
                spec.container_px
            ),
            fix: "Widen container or reduce grid column count.".into(),
        });
    }
    if chk.overflow_px > 0 {
        findings.push(ContractFinding {
            rule: RuleId::Maat24LayoutOverflow,
            detail: format!(
                "{}: '{}' clips text by {}px (required={}px > cell={}px, {} cols, {} chars)",
                spec.view_name,
                spec.selector,
                chk.overflow_px,
                chk.required_px,
                chk.cell_px,
                spec.columns,
                spec.max_label_chars
            ),
            fix: "Use full-width row, fewer columns, or smaller horizontal padding/gap.".into(),
        });
    }
    findings
}

fn parse_budget_u32(kv: &BTreeMap<&str, &str>, key: &str, default_val: u32) -> Option<u32> {
    match kv.get(key) {
        Some(raw) => raw.parse::<u32>().ok(),
        None => Some(default_val),
    }
}

/// MAAT-24: Scan CSS/HTML comments containing `/* maat-budget: ... */` and prove each grid fits.
/// Directive grammar:
/// `/* maat-budget: selector=.ops-grid container=360 cols=6 gap=6 pad=10 icon=14 icon_gap=5 char=8 chars=6 */`
pub fn audit_css_grid_budgets(view_name: &str, source: &str) -> Vec<ContractFinding> {
    let mut findings = Vec::new();
    let mut rest = source;
    while let Some(open_idx) = rest.find("/*") {
        let after_open = &rest[open_idx + 2..];
        let Some(close_idx) = after_open.find("*/") else {
            break;
        };
        let comment = after_open[..close_idx].trim();
        rest = &after_open[close_idx + 2..];
        let Some(body) = comment.strip_prefix(MAAT_BUDGET_PREFIX) else {
            continue;
        };
        let mut kv: BTreeMap<&str, &str> = BTreeMap::new();
        for tok in body.split_whitespace() {
            if let Some((k, v)) = tok.split_once('=') {
                kv.insert(k.trim(), v.trim());
            }
        }
        let selector = kv.get("selector").copied().unwrap_or("grid").to_string();
        let (
            Some(container_px),
            Some(columns),
            Some(grid_gap_px),
            Some(cell_pad_x_px),
            Some(icon_px),
            Some(icon_gap_px),
            Some(char_width_px),
            Some(max_label_chars),
        ) = (
            parse_budget_u32(&kv, "container", 0),
            parse_budget_u32(&kv, "cols", 0),
            parse_budget_u32(&kv, "gap", DEFAULT_GRID_GAP_PX),
            parse_budget_u32(&kv, "pad", DEFAULT_CELL_PAD_X_PX),
            parse_budget_u32(&kv, "icon", 0),
            parse_budget_u32(&kv, "icon_gap", DEFAULT_ICON_GAP_PX),
            parse_budget_u32(&kv, "char", DEFAULT_CHAR_WIDTH_PX),
            parse_budget_u32(&kv, "chars", 0),
        )
        else {
            findings.push(ContractFinding {
                rule: RuleId::Maat24LayoutOverflow,
                detail: format!("{view_name}: malformed maat-budget directive for '{selector}'"),
                fix: "Use unsigned integer px values in maat-budget comment.".into(),
            });
            continue;
        };
        let spec = GridBudgetSpec {
            view_name: view_name.to_string(),
            selector,
            container_px,
            columns,
            grid_gap_px,
            cell_pad_x_px,
            icon_px,
            icon_gap_px,
            char_width_px,
            max_label_chars,
        };
        findings.extend(audit_layout_overflow(&spec));
    }
    findings
}

fn parse_repeat_cols(grid_tpl: &str) -> Option<u32> {
    let low = grid_tpl.to_ascii_lowercase();
    if let Some(idx) = low.find("repeat(") {
        let rest = &low[idx + "repeat(".len()..];
        let count_raw = rest.split(',').next()?.trim();
        if let Ok(n) = count_raw.parse::<u32>() {
            if n >= 2 {
                return Some(n);
            }
        }
        return None;
    }
    let tracks: Vec<&str> = low.split_ascii_whitespace().collect();
    if tracks.len() >= 2 && tracks.iter().all(|t| t.ends_with("fr")) {
        return Some(tracks.len() as u32);
    }
    None
}

fn parse_gap_x_px(decls: &BTreeMap<String, String>) -> Option<u32> {
    if let Some(cg) = decls.get("column-gap") {
        if let Some(px) = parse_css_px(cg) {
            return Some(px.max(0.0).round() as u32);
        }
    }
    if let Some(gap) = decls.get("gap") {
        let parts: Vec<&str> = gap.split_ascii_whitespace().collect();
        let tok = if parts.len() >= 2 { parts[1] } else { parts.first().copied()? };
        if let Some(px) = parse_css_px(tok) {
            return Some(px.max(0.0).round() as u32);
        }
    }
    None
}

fn parse_pad_x_sides_px(decls: &BTreeMap<String, String>) -> Option<(u32, u32)> {
    let mut left: Option<u32> = None;
    let mut right: Option<u32> = None;
    if let Some(pad) = decls.get("padding") {
        let parts: Vec<&str> = pad.split_ascii_whitespace().collect();
        let (l_tok, r_tok) = match parts.len() {
            1 => (parts[0], parts[0]),
            2 | 3 => (parts[1], parts[1]),
            4 => (parts[3], parts[1]),
            _ => return None,
        };
        left = parse_css_px(l_tok).map(|v| v.max(0.0).round() as u32);
        right = parse_css_px(r_tok).map(|v| v.max(0.0).round() as u32);
    }
    if let Some(pl) = decls.get("padding-left").and_then(|v| parse_css_px(v)) {
        left = Some(pl.max(0.0).round() as u32);
    }
    if let Some(pr) = decls.get("padding-right").and_then(|v| parse_css_px(v)) {
        right = Some(pr.max(0.0).round() as u32);
    }
    match (left, right) {
        (Some(l), Some(r)) => Some((l, r)),
        (Some(l), None) => Some((l, 0)),
        (None, Some(r)) => Some((0, r)),
        (None, None) => None,
    }
}

fn element_matches_tokens(el: &HtmlElement, toks: &[String]) -> bool {
    !toks.is_empty()
        && toks.iter().all(|tok| {
            if let Some(cls) = tok.strip_prefix('.') {
                el.classes.iter().any(|c| c == cls)
            } else if let Some(id) = tok.strip_prefix('#') {
                el.id.as_deref() == Some(id)
            } else {
                false
            }
        })
}

fn element_matches_chain(tree: &HtmlTree, el_idx: usize, chain: &[Vec<String>]) -> bool {
    let Some((leaf, ancestors)) = chain.split_last() else {
        return false;
    };
    if !element_matches_tokens(&tree.elements[el_idx], leaf) {
        return false;
    }
    let mut cur_anc = tree.elements[el_idx].parent_idx;
    for req in ancestors.iter().rev() {
        let mut found = None;
        while let Some(a_idx) = cur_anc {
            if element_matches_tokens(&tree.elements[a_idx], req) {
                found = Some(tree.elements[a_idx].parent_idx);
                break;
            }
            cur_anc = tree.elements[a_idx].parent_idx;
        }
        match found {
            Some(next_parent) => cur_anc = next_parent,
            None => return false,
        }
    }
    true
}

fn parse_class_col_hint(el: &HtmlElement) -> Option<u32> {
    for cls in &el.classes {
        let low = cls.to_ascii_lowercase();
        for pat in ["-row-", "-cols-", "-col-"] {
            if let Some(idx) = low.find(pat) {
                let tail = &low[idx + pat.len()..];
                let num_str = tail.split('-').next().unwrap_or(tail);
                if let Ok(n) = num_str.parse::<u32>() {
                    if (2..=12).contains(&n) {
                        return Some(n);
                    }
                }
            }
        }
    }
    None
}

fn child_layout_flags(
    tree: &HtmlTree,
    el_idx: usize,
    rules: &[(Vec<Vec<String>>, &CssRule)],
) -> (bool, bool) {
    let mut is_nowrap = false;
    let mut is_col = false;
    for (chain, rule) in rules {
        if !element_matches_chain(tree, el_idx, chain) {
            continue;
        }
        if let Some(ws) = rule.decls.get("white-space") {
            let low = ws.to_ascii_lowercase();
            if low.contains("nowrap") {
                is_nowrap = true;
            } else if low.contains("normal") {
                is_nowrap = false;
            }
        }
        if let Some(te) = rule.decls.get("text-overflow") {
            if te.to_ascii_lowercase().contains("ellipsis") {
                is_nowrap = true;
            }
        }
        if let Some(fd) = rule.decls.get("flex-direction") {
            if fd.to_ascii_lowercase().contains("column") {
                is_col = true;
            }
        }
    }
    (is_nowrap, is_col)
}

fn collect_descendant_svg_and_label(
    tree: &HtmlTree,
    el_idx: usize,
    rules: &[(Vec<Vec<String>>, &CssRule)],
    parent_nowrap: bool,
) -> (usize, bool) {
    let el = &tree.elements[el_idx];
    let mut has_svg = el.has_svg;
    let (self_nowrap, self_col) = child_layout_flags(tree, el_idx, rules);
    let nowrap = parent_nowrap || self_nowrap;
    let is_inline_holder = !self_col && matches!(el.tag.as_str(), "button" | "a" | "label");
    let runs = if nowrap {
        &el.inline_text_runs
    } else {
        &el.max_word_runs
    };
    let mut max_run = runs.iter().copied().max().unwrap_or(0);
    let mut combined_inline = runs.iter().sum::<usize>();

    for &c_idx in &el.children {
        let (c_run, c_svg) = collect_descendant_svg_and_label(tree, c_idx, rules, nowrap);
        has_svg |= c_svg;
        max_run = max_run.max(c_run);
        if is_inline_holder {
            combined_inline = combined_inline.saturating_add(c_run);
        }
    }
    let final_len = if is_inline_holder && nowrap {
        combined_inline.max(max_run)
    } else {
        max_run
    };
    (final_len, has_svg)
}

fn measure_grid_children(
    tree: &HtmlTree,
    grid_idx: usize,
    rules: &[(Vec<Vec<String>>, &CssRule)],
) -> (u32, u32) {
    let mut max_chars = 0usize;
    let mut icon_px = 0u32;
    for &c_idx in &tree.elements[grid_idx].children {
        let child = &tree.elements[c_idx];
        if child.has_block_descendant {
            continue;
        }
        let (len, has_svg) = collect_descendant_svg_and_label(tree, c_idx, rules, false);
        if len > max_chars {
            max_chars = len;
        }
        if has_svg {
            icon_px = DEFAULT_CHIP_ICON_PX;
        }
    }
    (max_chars as u32, icon_px)
}

fn effective_container_px(
    tree: &HtmlTree,
    el_idx: usize,
    rules: &[(Vec<Vec<String>>, &CssRule)],
    viewport_px: u32,
) -> u32 {
    let mut ancestors = Vec::new();
    let mut cur = tree.elements[el_idx].parent_idx;
    while let Some(idx) = cur {
        ancestors.push(idx);
        cur = tree.elements[idx].parent_idx;
    }
    ancestors.reverse();

    let mut width_px = viewport_px;
    for anc_idx in ancestors {
        let mut anc_cols: Option<u32> = None;
        let mut anc_gap = DEFAULT_GRID_GAP_PX;
        let mut anc_pad = 0u32;
        for (chain, rule) in rules {
            if !element_matches_chain(tree, anc_idx, chain) {
                continue;
            }
            for prop in ["max-width", "width"] {
                if let Some(raw) = rule.decls.get(prop) {
                    if let Some(px) = parse_css_px(raw) {
                        if px >= 1.0 {
                            width_px = width_px.min(px.round() as u32);
                        }
                    }
                }
            }
            if let Some(tpl) = rule.decls.get("grid-template-columns") {
                if let Some(cols) = parse_repeat_cols(tpl) {
                    anc_cols = Some(cols);
                }
            }
            if let Some(g) = parse_gap_x_px(&rule.decls) {
                anc_gap = g;
            }
            if let Some((pl, pr)) = parse_pad_x_sides_px(&rule.decls) {
                anc_pad = pl.saturating_add(pr);
            }
        }
        if anc_cols.is_none() {
            anc_cols = parse_class_col_hint(&tree.elements[anc_idx]);
        }
        width_px = width_px.saturating_sub(anc_pad);
        if let Some(cols) = anc_cols {
            let total_gap = cols.saturating_sub(1).saturating_mul(anc_gap);
            width_px = width_px.saturating_sub(total_gap) / cols;
        }
    }

    for (chain, rule) in rules {
        if !element_matches_chain(tree, el_idx, chain) {
            continue;
        }
        for prop in ["max-width", "width"] {
            if let Some(raw) = rule.decls.get(prop) {
                if let Some(px) = parse_css_px(raw) {
                    if px >= 1.0 {
                        width_px = width_px.min(px.round() as u32);
                    }
                }
            }
        }
        if let Some((pl, pr)) = parse_pad_x_sides_px(&rule.decls) {
            width_px = width_px.saturating_sub(pl.saturating_add(pr));
        }
    }
    width_px
}

/// MAAT-24: Automatic unannotated CSS + HTML grid overflow auditing (`viewport_px` e.g. `1280`).
/// Parses `grid-template-columns: repeat(N, ...)`, ancestor column division, `gap`/`padding`,
/// and HTML child label lengths + SVG icons without requiring `/* maat-budget: ... */` comments.
pub fn audit_css_and_html_layout(
    view_name: &str,
    css: &str,
    html: &str,
    viewport_px: u32,
) -> Vec<ContractFinding> {
    let mut findings = audit_css_grid_budgets(view_name, css);
    findings.extend(audit_css_grid_budgets(view_name, html));

    let tree = parse_html_tree(html);
    let mut raw_rules = parse_css_rules(css);
    for style in &tree.inline_styles {
        raw_rules.extend(parse_css_rules(style));
    }

    let mut merged: BTreeMap<String, CssRule> = BTreeMap::new();
    for rule in raw_rules {
        if !media_applies_to_viewport(&rule.scope, viewport_px) {
            continue;
        }
        let entry = merged.entry(rule.selector.clone()).or_insert_with(|| CssRule {
            scope: rule.scope.clone(),
            selector: rule.selector.clone(),
            decls: BTreeMap::new(),
        });
        for (k, v) in rule.decls {
            entry.decls.insert(k, v);
        }
    }
    let merged_list: Vec<CssRule> = merged.into_values().collect();
    let indexed_rules: Vec<(Vec<Vec<String>>, &CssRule)> = merged_list
        .iter()
        .map(|r| (extract_selector_chain_tokens(&r.selector), r))
        .filter(|(c, _)| !c.is_empty())
        .collect();

    for (chain, rule) in &indexed_rules {
        let Some(tpl) = rule.decls.get("grid-template-columns") else {
            continue;
        };
        let Some(columns) = parse_repeat_cols(tpl) else {
            continue;
        };
        let grid_gap_px = parse_gap_x_px(&rule.decls).unwrap_or(DEFAULT_GRID_GAP_PX);
        let child_pad_x_px = DEFAULT_CELL_PAD_X_PX;

        for el_idx in 0..tree.elements.len() {
            if !element_matches_chain(&tree, el_idx, chain) {
                continue;
            }
            let (max_label_chars, icon_px) = measure_grid_children(&tree, el_idx, &indexed_rules);
            if max_label_chars == 0 {
                continue;
            }
            let container_px = effective_container_px(&tree, el_idx, &indexed_rules, viewport_px);
            let spec = GridBudgetSpec {
                view_name: view_name.to_string(),
                selector: rule.selector.clone(),
                container_px,
                columns,
                grid_gap_px,
                cell_pad_x_px: child_pad_x_px,
                icon_px,
                icon_gap_px: DEFAULT_ICON_GAP_PX,
                char_width_px: DEFAULT_CHAR_WIDTH_PX,
                max_label_chars,
            };
            findings.extend(audit_layout_overflow(&spec));
        }
    }

    findings
}

pub(crate) fn extract_title_text(html: &str) -> Option<&str> {
    let open = find_ascii_ci(html, "<title")?;
    let after_open = html.get(open + 6..)?;
    let gt = after_open.find('>')?;
    let content = after_open.get(gt + 1..)?;
    let close = find_ascii_ci(content, "</title>")?;
    Some(content[..close].trim())
}

pub(crate) fn collect_meta_maps(html: &str) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
    let mut meta_by_name: BTreeMap<String, String> = BTreeMap::new();
    let mut meta_by_prop: BTreeMap<String, String> = BTreeMap::new();
    for tag in collect_void_tags(html, "meta") {
        let content = extract_tag_attr(tag, "content").unwrap_or("");
        if let Some(name) = extract_tag_attr(tag, "name") {
            meta_by_name.insert(name.to_ascii_lowercase(), content.to_string());
        }
        if let Some(prop) = extract_tag_attr(tag, "property") {
            meta_by_prop.insert(prop.to_ascii_lowercase(), content.to_string());
        }
    }
    (meta_by_name, meta_by_prop)
}

pub(crate) fn extract_canonical_href(html: &str) -> Option<&str> {
    let mut canonical: Option<&str> = None;
    for tag in collect_void_tags(html, "link") {
        if let Some(rel) = extract_tag_attr(tag, "rel") {
            if rel.split_ascii_whitespace().any(|r| r.eq_ignore_ascii_case("canonical")) {
                canonical = extract_tag_attr(tag, "href");
            }
        }
    }
    canonical
}

fn has_raster_image_ext(url: &str) -> bool {
    let no_frag = url.split('#').next().unwrap_or(url);
    let clean = no_frag.split('?').next().unwrap_or(no_frag);
    let lower = clean.to_ascii_lowercase();
    SEO_RASTER_EXTS.iter().any(|ext| lower.ends_with(ext))
}

/// MAAT-25: Audit a public web page HTML document for SEO, canonical URL, OpenGraph
/// raster social preview card (`.png`/`.jpg`/`.webp`, rejecting `.svg`), and Twitter card parity.
pub fn audit_html_seo(view_name: &str, html: &str) -> Vec<ContractFinding> {
    let mut findings = Vec::new();

    match extract_title_text(html) {
        None => findings.push(ContractFinding {
            rule: RuleId::Maat25MetaSeo,
            detail: format!("{view_name}: missing <title> element"),
            fix: "Add descriptive <title> inside <head>.".into(),
        }),
        Some(t) if t.len() < SEO_MIN_TITLE_LEN || t.len() > SEO_MAX_TITLE_LEN => {
            findings.push(ContractFinding {
                rule: RuleId::Maat25MetaSeo,
                detail: format!(
                    "{view_name}: <title> length {} outside [{}..{}]",
                    t.len(),
                    SEO_MIN_TITLE_LEN,
                    SEO_MAX_TITLE_LEN
                ),
                fix: "Keep <title> concise and descriptive (8..120 bytes).".into(),
            });
        }
        Some(_) => {}
    }

    let (meta_by_name, meta_by_prop) = collect_meta_maps(html);

    if meta_by_name.get("viewport").map(String::as_str).unwrap_or("").is_empty() {
        findings.push(ContractFinding {
            rule: RuleId::Maat25MetaSeo,
            detail: format!("{view_name}: missing <meta name=\"viewport\">"),
            fix: "Add <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">.".into(),
        });
    }

    let desc = meta_by_name.get("description").map(String::as_str).unwrap_or("");
    if desc.len() < SEO_MIN_DESC_LEN {
        findings.push(ContractFinding {
            rule: RuleId::Maat25MetaSeo,
            detail: format!(
                "{view_name}: <meta name=\"description\"> length {} below minimum {}",
                desc.len(),
                SEO_MIN_DESC_LEN
            ),
            fix: "Add clear <meta name=\"description\" content=\"...\"> (>= 24 chars).".into(),
        });
    }

    let canonical = extract_canonical_href(html);
    match canonical {
        Some(href) if href.starts_with(SEO_HTTPS_PREFIX) => {}
        Some(href) => findings.push(ContractFinding {
            rule: RuleId::Maat25MetaSeo,
            detail: format!("{view_name}: canonical href '{href}' must use https://"),
            fix: "Set <link rel=\"canonical\" href=\"https://...\">.".into(),
        }),
        None => findings.push(ContractFinding {
            rule: RuleId::Maat25MetaSeo,
            detail: format!("{view_name}: missing <link rel=\"canonical\">"),
            fix: "Declare an absolute HTTPS <link rel=\"canonical\" href=\"https://...\">.".into(),
        }),
    }

    for &og_key in SEO_OG_REQUIRED {
        let val = meta_by_prop.get(og_key).map(String::as_str).unwrap_or("");
        if val.is_empty() {
            findings.push(ContractFinding {
                rule: RuleId::Maat25MetaSeo,
                detail: format!("{view_name}: missing <meta property=\"{og_key}\">"),
                fix: format!("Add OpenGraph meta tag property=\"{og_key}\"."),
            });
            continue;
        }
        if (og_key == "og:url" || og_key == "og:image") && !val.starts_with(SEO_HTTPS_PREFIX) {
            findings.push(ContractFinding {
                rule: RuleId::Maat25MetaSeo,
                detail: format!("{view_name}: {og_key}='{val}' must be absolute https:// URL"),
                fix: format!("Use an absolute https:// URL for {og_key}."),
            });
        }
        if og_key == "og:image" && !has_raster_image_ext(val) {
            findings.push(ContractFinding {
                rule: RuleId::Maat25MetaSeo,
                detail: format!(
                    "{view_name}: og:image '{val}' is not a raster .png/.jpg/.webp card"
                ),
                fix: "Point og:image to a 1200x630 PNG/JPG social preview card (X/Discord ignore SVG).".into(),
            });
        }
    }

    let tw_card = meta_by_name.get("twitter:card").map(String::as_str).unwrap_or("");
    if !SEO_TWITTER_CARDS.contains(&tw_card) {
        findings.push(ContractFinding {
            rule: RuleId::Maat25MetaSeo,
            detail: format!(
                "{view_name}: <meta name=\"twitter:card\">='{tw_card}' not in {:?}",
                SEO_TWITTER_CARDS
            ),
            fix: "Add <meta name=\"twitter:card\" content=\"summary_large_image\">.".into(),
        });
    }

    findings
}
