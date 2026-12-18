//! Pure-Rust Maat Saraswati Site-Scale Anti-Doorway SEO Auditor (`MAAT-26`).
//! `#![forbid(unsafe_code)]`, zero unwrap, zero dot-clamp, zero external crates.

use std::collections::{BTreeMap, BTreeSet};

use super::consts::{
    RuleId, SEO_BANNED_CLAIMS, SEO_MIN_H2_COUNT, SEO_MIN_INTERNAL_LINKS,
};
use super::css_html::{
    collect_void_tags, extract_tag_attr, find_ascii_ci, find_tag_close, parse_html_tree,
};
use super::types::ContractFinding;
use super::web_audit::{
    audit_html_seo, collect_meta_maps, extract_canonical_href, extract_title_text,
};

fn normalize_ws_lower(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_ws = true;
    for ch in raw.chars() {
        if ch.is_ascii_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_ws = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn push_space_if_needed(out: &mut String) {
    if !out.ends_with(' ') && !out.is_empty() {
        out.push(' ');
    }
}

fn skip_block_end(html: &str, after_open: usize, tag_lower: &str) -> usize {
    let close_needle = format!("</{tag_lower}");
    if let Some(rel) = find_ascii_ci(&html[after_open..], &close_needle) {
        let close_start = after_open + rel + close_needle.len();
        if let Some(gt_rel) = html[close_start..].find('>') {
            return close_start + gt_rel + 1;
        }
        return close_start;
    }
    if tag_lower == "head" {
        if let Some(body_rel) = find_ascii_ci(&html[after_open..], "<body") {
            return after_open + body_rel;
        }
    }
    html.len()
}

/// Extract visible body text by stripping comments, `<head>`, `<script>`, `<style>`,
/// HTML tags, and HTML entities cleanly so markup never inflates word counts.
pub(crate) fn extract_visible_body_text(html: &str) -> String {
    let bytes = html.as_bytes();
    let mut out = String::with_capacity(html.len() / 2);
    let mut pos = 0usize;

    while pos < bytes.len() {
        if html[pos..].starts_with("<!--") {
            pos = html[pos + 4..]
                .find("-->")
                .map(|d| pos + 4 + d + 3)
                .unwrap_or(bytes.len());
            push_space_if_needed(&mut out);
            continue;
        }
        if html[pos..].starts_with("<!") || html[pos..].starts_with("<?") {
            pos = html[pos..]
                .find('>')
                .map(|d| pos + d + 1)
                .unwrap_or(bytes.len());
            push_space_if_needed(&mut out);
            continue;
        }
        if bytes[pos] == b'<' {
            let Some(close_gt) = find_tag_close(bytes, pos + 1) else {
                break;
            };
            let inside = html[pos + 1..close_gt].trim();
            let self_closing = inside.ends_with('/');
            let body = inside.strip_suffix('/').unwrap_or(inside).trim();
            let name_end = body
                .find(|c: char| c.is_ascii_whitespace())
                .unwrap_or(body.len());
            let tag_lower = body[..name_end].to_ascii_lowercase();
            pos = close_gt + 1;
            if !self_closing && matches!(tag_lower.as_str(), "head" | "script" | "style") {
                pos = skip_block_end(html, pos, &tag_lower);
            }
            push_space_if_needed(&mut out);
            continue;
        }
        if bytes[pos] == b'&' {
            if let Some(semi) = bytes[pos + 1..].iter().take(12).position(|&b| b == b';') {
                let ent = &html[pos + 1..pos + 1 + semi];
                if !ent.is_empty()
                    && ent
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'#')
                {
                    if ent.eq_ignore_ascii_case("nbsp") {
                        push_space_if_needed(&mut out);
                    }
                    pos += semi + 2;
                    continue;
                }
            }
        }
        if let Some(ch) = html[pos..].chars().next() {
            if ch.is_ascii_whitespace() {
                push_space_if_needed(&mut out);
            } else {
                out.push(ch);
            }
            pos += ch.len_utf8();
        } else {
            break;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn count_visible_words(visible_text: &str) -> usize {
    visible_text
        .split_ascii_whitespace()
        .filter(|tok| tok.chars().any(|c| c.is_alphanumeric()))
        .count()
}

/// Extract all `<loc>...</loc>` entries from a `sitemap.xml` document.
pub(crate) fn parse_sitemap_locs(sitemap_xml: &str) -> BTreeSet<String> {
    let mut locs = BTreeSet::new();
    let mut offset = 0usize;
    while offset < sitemap_xml.len() {
        let Some(rel) = find_ascii_ci(&sitemap_xml[offset..], "<loc") else {
            break;
        };
        let after_tag = offset + rel + 4;
        let next_b = sitemap_xml.as_bytes().get(after_tag).copied().unwrap_or(0);
        if !(next_b == b'>' || next_b.is_ascii_whitespace()) {
            offset = after_tag;
            continue;
        }
        let Some(gt_rel) = sitemap_xml[after_tag..].find('>') else {
            break;
        };
        let inner_start = after_tag + gt_rel + 1;
        let Some(close_rel) = find_ascii_ci(&sitemap_xml[inner_start..], "</loc>") else {
            break;
        };
        let raw = sitemap_xml[inner_start..inner_start + close_rel].trim();
        let clean = raw
            .strip_prefix("<![CDATA[")
            .and_then(|s| s.strip_suffix("]]>"))
            .unwrap_or(raw)
            .trim();
        if !clean.is_empty() {
            locs.insert(clean.to_string());
        }
        offset = inner_start + close_rel + 6;
    }
    locs
}

fn count_valid_anchor_links(html: &str) -> usize {
    collect_void_tags(html, "a")
        .into_iter()
        .filter(|attrs| {
            extract_tag_attr(attrs, "href").is_some_and(|h| {
                let trimmed = h.trim();
                !trimmed.is_empty() && trimmed != "#"
            })
        })
        .count()
}

fn check_unique_field<'a>(
    seen: &mut BTreeMap<String, &'a str>,
    key: String,
    page_name: &'a str,
    label: &str,
    fix: &str,
    findings: &mut Vec<ContractFinding>,
) {
    if key.is_empty() {
        return;
    }
    if let Some(&prev_page) = seen.get(&key) {
        findings.push(ContractFinding {
            rule: RuleId::Maat26SeoScaleQuality,
            detail: format!("{page_name}: duplicate {label} matching '{prev_page}'"),
            fix: fix.to_string(),
        });
    } else {
        seen.insert(key, page_name);
    }
}

fn check_banned_claims(
    page_name: &str,
    haystacks: &[(&str, String)],
    findings: &mut Vec<ContractFinding>,
) {
    for &claim in SEO_BANNED_CLAIMS {
        let claim_lower = claim.to_ascii_lowercase();
        for (source_label, text_lower) in haystacks {
            if text_lower.contains(&claim_lower) {
                findings.push(ContractFinding {
                    rule: RuleId::Maat26SeoScaleQuality,
                    detail: format!(
                        "{page_name}: banned marketing claim '{claim}' found in {source_label}"
                    ),
                    fix: format!("Remove prohibited claim '{claim}' from {source_label}."),
                });
                break;
            }
        }
    }
}

/// MAAT-26: Audit an entire multi-page HTML site + `sitemap.xml` against doorway/scaled-content
/// penalties: per-page `MAAT-25`, cross-page unique `<title>` / `<meta name="description">` /
/// `<link rel="canonical">`, stripped visible body word count, semantic heading hierarchy,
/// internal link connectivity, canonical -> sitemap `<loc>` parity, and banned claim rejection.
pub fn audit_seo_site_scale(
    pages: &[(&str, &str)],
    sitemap_xml: &str,
    min_words: usize,
) -> Vec<ContractFinding> {
    let mut findings = Vec::new();
    if pages.is_empty() {
        findings.push(ContractFinding {
            rule: RuleId::Maat26SeoScaleQuality,
            detail: "site-scale SEO audit requires at least 1 HTML page".into(),
            fix: "Pass one or more HTML documents to audit_seo_site_scale.".into(),
        });
        return findings;
    }

    let check_sitemap = !sitemap_xml.trim().is_empty();
    let sitemap_locs = if check_sitemap {
        parse_sitemap_locs(sitemap_xml)
    } else {
        BTreeSet::new()
    };

    let mut seen_titles: BTreeMap<String, &str> = BTreeMap::new();
    let mut seen_descs: BTreeMap<String, &str> = BTreeMap::new();
    let mut seen_canonicals: BTreeMap<String, &str> = BTreeMap::new();

    for &(page_name, html) in pages {
        findings.extend(audit_html_seo(page_name, html));

        let title = extract_title_text(html).unwrap_or("");
        check_unique_field(
            &mut seen_titles,
            normalize_ws_lower(title),
            page_name,
            "<title>",
            "Give every indexable page a unique <title>.",
            &mut findings,
        );

        let (meta_by_name, meta_by_prop) = collect_meta_maps(html);
        let desc = meta_by_name.get("description").map(String::as_str).unwrap_or("");
        check_unique_field(
            &mut seen_descs,
            normalize_ws_lower(desc),
            page_name,
            "<meta name=\"description\">",
            "Write a unique <meta name=\"description\"> for every page.",
            &mut findings,
        );

        if let Some(canon_raw) = extract_canonical_href(html) {
            let canon = canon_raw.trim();
            if !canon.is_empty() {
                check_unique_field(
                    &mut seen_canonicals,
                    canon.to_string(),
                    page_name,
                    "<link rel=\"canonical\">",
                    "Assign each page a distinct canonical URL.",
                    &mut findings,
                );
                if check_sitemap && !sitemap_locs.contains(canon) {
                    findings.push(ContractFinding {
                        rule: RuleId::Maat26SeoScaleQuality,
                        detail: format!(
                            "{page_name}: canonical URL '{canon}' missing from sitemap.xml"
                        ),
                        fix: "Add matching <url><loc>...</loc></url> entry to sitemap.xml.".into(),
                    });
                }
            }
        }

        let visible_text = extract_visible_body_text(html);
        let word_count = count_visible_words(&visible_text);
        if min_words > 0 && word_count < min_words {
            findings.push(ContractFinding {
                rule: RuleId::Maat26SeoScaleQuality,
                detail: format!(
                    "{page_name}: visible body word count {word_count} below minimum {min_words}"
                ),
                fix: format!("Expand unique technical body copy to >= {min_words} visible words."),
            });
        }

        let tree = parse_html_tree(html);
        let h1_count = tree.elements.iter().filter(|e| e.tag == "h1").count();
        let h2_count = tree.elements.iter().filter(|e| e.tag == "h2").count();
        if h1_count < 1 {
            findings.push(ContractFinding {
                rule: RuleId::Maat26SeoScaleQuality,
                detail: format!("{page_name}: missing <h1> heading"),
                fix: "Include exactly one primary <h1> heading in the page body.".into(),
            });
        }
        if h2_count < SEO_MIN_H2_COUNT {
            findings.push(ContractFinding {
                rule: RuleId::Maat26SeoScaleQuality,
                detail: format!(
                    "{page_name}: <h2> heading count {h2_count} below minimum {SEO_MIN_H2_COUNT}"
                ),
                fix: format!(
                    "Structure the page with at least {SEO_MIN_H2_COUNT} <h2> section headings."
                ),
            });
        }

        let link_count = count_valid_anchor_links(html);
        if link_count < SEO_MIN_INTERNAL_LINKS {
            findings.push(ContractFinding {
                rule: RuleId::Maat26SeoScaleQuality,
                detail: format!(
                    "{page_name}: link count {link_count} below minimum {SEO_MIN_INTERNAL_LINKS}"
                ),
                fix: format!(
                    "Add at least {SEO_MIN_INTERNAL_LINKS} <a href=\"...\"> internal links."
                ),
            });
        }

        let mut claim_sources: Vec<(&str, String)> = Vec::new();
        claim_sources.push(("visible body", normalize_ws_lower(&visible_text)));
        if !title.is_empty() {
            claim_sources.push(("<title>", normalize_ws_lower(title)));
        }
        let meta_joined = meta_by_name
            .values()
            .chain(meta_by_prop.values())
            .map(|s| normalize_ws_lower(s))
            .collect::<Vec<_>>()
            .join("\n");
        if !meta_joined.is_empty() {
            claim_sources.push(("<meta>", meta_joined));
        }
        check_banned_claims(page_name, &claim_sources, &mut findings);
    }

    findings
}
