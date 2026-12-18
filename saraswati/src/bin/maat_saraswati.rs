//! Pure-Rust, zero-dependency CLI for Maat Saraswati (`maat-saraswati`).
//! Parses `.maat.json` / `.maat.js` schemas, emits Rust + C11 ABI + Android JNI +
//! Browser JS + TypeScript `.d.ts`, and lints HTML `data-akasha-*` parity with
//! zero Python and zero external crates.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use maat_saraswati::{
    audit_css_and_html_layout, audit_css_grid_budgets, audit_html_seo, audit_layout_overflow,
    audit_seo_site_scale, audit_web_hygiene, parse_schema_text, validate_contract,
    write_all_targets, AppSchema, FieldSpec, GridBudgetSpec, ModelSpec, OpSpec, PrimType,
    SidecarSpec, DEFAULT_SIDECAR_GAS_LIMIT, DEFAULT_VIEWPORT_PX,
};
use maat_saraswati::consts::GqlOpKind;

fn default_workspace_schema() -> AppSchema {
    let mut models = BTreeMap::new();
    models.insert(
        "SendMsgInput".to_string(),
        ModelSpec {
            name: "SendMsgInput".to_string(),
            fields: vec![
                FieldSpec {
                    name: "room_id".to_string(),
                    kind: PrimType::Str,
                    required: true,
                    min_val: None,
                    max_val: None,
                    max_len: Some(64),
                },
                FieldSpec {
                    name: "epoch".to_string(),
                    kind: PrimType::U32,
                    required: true,
                    min_val: Some(1),
                    max_val: Some(1_000_000),
                    max_len: None,
                },
            ],
        },
    );
    models.insert(
        "RoomAck".to_string(),
        ModelSpec {
            name: "RoomAck".to_string(),
            fields: vec![
                FieldSpec {
                    name: "offset".to_string(),
                    kind: PrimType::U64,
                    required: true,
                    min_val: Some(0),
                    max_val: None,
                    max_len: None,
                },
                FieldSpec {
                    name: "ok".to_string(),
                    kind: PrimType::Bool,
                    required: true,
                    min_val: None,
                    max_val: None,
                    max_len: None,
                },
            ],
        },
    );
    let mut ops = BTreeMap::new();
    ops.insert(
        "sendSealed".to_string(),
        OpSpec {
            name: "sendSealed".to_string(),
            kind: GqlOpKind::Mutation,
            input_model: Some("SendMsgInput".to_string()),
            output_model: "RoomAck".to_string(),
            topic: Some("chat:general".to_string()),
            allow_plaintext: false,
            audit_reason: String::new(),
        },
    );
    ops.insert(
        "roomState".to_string(),
        OpSpec {
            name: "roomState".to_string(),
            kind: GqlOpKind::Query,
            input_model: None,
            output_model: "RoomAck".to_string(),
            topic: None,
            allow_plaintext: false,
            audit_reason: String::new(),
        },
    );
    ops.insert(
        "onRoomMsg".to_string(),
        OpSpec {
            name: "onRoomMsg".to_string(),
            kind: GqlOpKind::Subscription,
            input_model: None,
            output_model: "RoomAck".to_string(),
            topic: Some("chat:general".to_string()),
            allow_plaintext: false,
            audit_reason: String::new(),
        },
    );
    AppSchema {
        app_id: "blindchat".to_string(),
        version: "2.0.0".to_string(),
        sidecar: SidecarSpec {
            subscriptions: vec!["chat:*".to_string(), "mesh:*".to_string()],
            e2ee_required: true,
            gas_limit: DEFAULT_SIDECAR_GAS_LIMIT,
        },
        models,
        ops,
        messages: vec![
            "MsgSent".to_string(),
            "RoomJoined".to_string(),
            "ToggleMute".to_string(),
        ],
        signals: vec!["room.unread".to_string(), "room.status".to_string()],
    }
}

fn load_schema_file(path: &str) -> Result<AppSchema, String> {
    let src = fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    parse_schema_text(&src).map_err(|e| format!("invalid schema {path}: {e}"))
}

fn extract_quoted_specifier(after_from: &str) -> Option<&str> {
    let trimmed = after_from.trim_start();
    let quote = trimmed.as_bytes().first().copied()?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let rest = &trimmed[1..];
    let end = rest.find(quote as char)?;
    Some(&rest[..end])
}

fn extract_js_relative_imports(js_src: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in js_src.lines() {
        let t = line.trim();
        if !t.starts_with("import") && !t.starts_with("export") {
            continue;
        }
        let spec = if let Some(idx) = t.find("from") {
            extract_quoted_specifier(&t[idx + 4..])
        } else if let Some(rest) = t.strip_prefix("import") {
            extract_quoted_specifier(rest)
        } else {
            None
        };
        if let Some(s) = spec {
            if s.starts_with("./") || s.starts_with("../") {
                out.push(s.to_string());
            }
        }
    }
    out
}

fn extract_html_local_refs(html: &str, base_dir: &Path) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut css_paths = Vec::new();
    let mut js_paths = Vec::new();
    let mut rest = html;
    while let Some(lt) = rest.find('<') {
        rest = &rest[lt + 1..];
        let Some(gt) = rest.find('>') else {
            break;
        };
        let tag = &rest[..gt];
        rest = &rest[gt + 1..];
        let low = tag.to_ascii_lowercase();
        let is_link = low.starts_with("link") && low.contains("stylesheet");
        let is_script = low.starts_with("script");
        if !is_link && !is_script {
            continue;
        }
        let attr = if is_link { "href" } else { "src" };
        if let Some(pos) = low.find(attr) {
            if let Some(eq_rel) = tag[pos + attr.len()..].find('=') {
                if let Some(val) = extract_quoted_specifier(&tag[pos + attr.len() + eq_rel + 1..]) {
                    let clean = val.split('?').next().unwrap_or(val).trim();
                    if !clean.starts_with("http://")
                        && !clean.starts_with("https://")
                        && !clean.starts_with("//")
                        && !clean.starts_with("data:")
                        && !clean.starts_with('/')
                    {
                        let cand = base_dir.join(clean);
                        if cand.is_file() {
                            if is_link {
                                css_paths.push(cand);
                            } else {
                                js_paths.push(cand);
                            }
                        }
                    }
                }
            }
        }
    }
    (css_paths, js_paths)
}

fn run_audit_subcommand(args: &[String]) -> ExitCode {
    let Some(html_path_str) = args.get(2) else {
        eprintln!("usage: maat-saraswati audit <html_file> [css_or_js_files...]");
        return ExitCode::FAILURE;
    };
    let t0 = Instant::now();
    let html_path = Path::new(html_path_str);
    let html = match fs::read_to_string(html_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("FAIL: cannot read {html_path_str}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let html_dir = html_path.parent().unwrap_or_else(|| Path::new("."));
    let mut css_files: Vec<(String, String)> = Vec::new();
    let mut js_queue: Vec<PathBuf> = Vec::new();
    let mut seen_css: BTreeSet<PathBuf> = BTreeSet::new();
    let mut seen_js: BTreeSet<PathBuf> = BTreeSet::new();

    for p_str in args.iter().skip(3) {
        let p = PathBuf::from(p_str);
        let canon = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
        let ext = p
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if ext == "css" {
            if seen_css.insert(canon) {
                match fs::read_to_string(&p) {
                    Ok(txt) => css_files.push((p_str.clone(), txt)),
                    Err(e) => {
                        eprintln!("FAIL: cannot read {p_str}: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            }
        } else {
            js_queue.push(p);
        }
    }

    let (auto_css, auto_js) = extract_html_local_refs(&html, html_dir);
    for p in auto_css {
        let canon = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
        if seen_css.insert(canon) {
            if let Ok(txt) = fs::read_to_string(&p) {
                css_files.push((p.display().to_string(), txt));
            }
        }
    }
    for p in auto_js {
        js_queue.push(p);
    }

    let mut js_files: Vec<(String, String)> = Vec::new();
    let mut idx = 0usize;
    while idx < js_queue.len() {
        let p = js_queue[idx].clone();
        idx += 1;
        let canon = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
        if !seen_js.insert(canon) {
            continue;
        }
        let txt = match fs::read_to_string(&p) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("FAIL: cannot read {}: {e}", p.display());
                return ExitCode::FAILURE;
            }
        };
        let parent = p.parent().unwrap_or(html_dir);
        for rel in extract_js_relative_imports(&txt) {
            let child = parent.join(&rel);
            if child.is_file() {
                js_queue.push(child);
            }
        }
        js_files.push((p.display().to_string(), txt));
    }

    let css_refs: Vec<(&str, &str)> = css_files
        .iter()
        .map(|(n, s)| (n.as_str(), s.as_str()))
        .collect();
    let js_refs: Vec<(&str, &str)> = js_files
        .iter()
        .map(|(n, s)| (n.as_str(), s.as_str()))
        .collect();
    let combined_css = css_files
        .iter()
        .map(|(_, s)| s.as_str())
        .collect::<Vec<_>>()
        .join("\n");

    let mut findings = audit_web_hygiene(html_path_str, &html, &css_refs, &js_refs);
    findings.extend(audit_css_and_html_layout(
        html_path_str,
        &combined_css,
        &html,
        DEFAULT_VIEWPORT_PX,
    ));
    findings.extend(audit_html_seo(html_path_str, &html));

    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    if findings.is_empty() {
        println!(
            "OK [Saraswati Rust MAAT-01/04/07/11/24/25]: 0 findings across {} CSS + {} JS file(s) in {:.2}ms",
            css_files.len(),
            js_files.len(),
            elapsed_ms
        );
        ExitCode::SUCCESS
    } else {
        for f in &findings {
            eprintln!("FAIL {f}");
        }
        eprintln!(
            "FAIL [Saraswati Rust MAAT-01/04/07/11/24/25]: {} finding(s) in {:.2}ms",
            findings.len(),
            elapsed_ms
        );
        ExitCode::FAILURE
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("check");

    match cmd {
        "check" => {
            let schema = if let Some(schema_path) = args.get(2) {
                match load_schema_file(schema_path) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("FAIL: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                default_workspace_schema()
            };
            let mut html_bufs: Vec<(String, String)> = Vec::new();
            for p in args.iter().skip(3) {
                match fs::read_to_string(p) {
                    Ok(txt) => html_bufs.push((p.clone(), txt)),
                    Err(e) => {
                        eprintln!("FAIL: cannot read {p}: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            let refs: Vec<(&str, &str)> = html_bufs
                .iter()
                .map(|(n, s)| (n.as_str(), s.as_str()))
                .collect();
            let findings = validate_contract(&schema, &refs);
            if findings.is_empty() {
                println!(
                    "OK [Saraswati Rust]: 0 findings (app={}, hash={})",
                    schema.app_id,
                    schema.schema_hash_hex()
                );
                ExitCode::SUCCESS
            } else {
                for f in &findings {
                    eprintln!("FAIL {f}");
                }
                ExitCode::FAILURE
            }
        }
        "emit" => {
            let (Some(schema_path), Some(out_dir)) = (args.get(2), args.get(3)) else {
                eprintln!(
                    "usage: maat-saraswati <check [<schema_file> [html...]] | emit <schema_file> <out_dir>>"
                );
                return ExitCode::FAILURE;
            };
            let schema = match load_schema_file(schema_path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("FAIL: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let findings = validate_contract(&schema, &[]);
            if !findings.is_empty() {
                for f in &findings {
                    eprintln!("FAIL {f}");
                }
                return ExitCode::FAILURE;
            }
            if let Err(e) = write_all_targets(&schema, Path::new(out_dir)) {
                eprintln!("FAIL: {e}");
                return ExitCode::FAILURE;
            }
            println!(
                "OK [Saraswati Rust]: emitted Rust + C11 + JNI + JS + TS to {out_dir} (hash={})",
                schema.schema_hash_hex()
            );
            ExitCode::SUCCESS
        }
        "seo" => {
            if args.len() < 3 {
                eprintln!("usage: maat-saraswati seo <page.html> [more.html...]");
                return ExitCode::FAILURE;
            }
            let mut all_findings = Vec::new();
            for path in args.iter().skip(2) {
                match fs::read_to_string(path) {
                    Ok(html) => all_findings.extend(audit_html_seo(path, &html)),
                    Err(e) => {
                        eprintln!("FAIL: cannot read {path}: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            if all_findings.is_empty() {
                println!(
                    "OK [Saraswati Rust MAAT-25]: 0 SEO/OG findings across {} page(s)",
                    args.len() - 2
                );
                ExitCode::SUCCESS
            } else {
                for f in &all_findings {
                    eprintln!("FAIL {f}");
                }
                ExitCode::FAILURE
            }
        }
        "seo-site" => {
            if args.len() < 5 {
                eprintln!(
                    "usage: maat-saraswati seo-site <sitemap.xml> <min_words> <page1.html> [page2.html...]"
                );
                return ExitCode::FAILURE;
            }
            let Ok(min_words) = args[3].parse::<usize>() else {
                eprintln!("FAIL: min_words '{}' must be an unsigned integer", args[3]);
                return ExitCode::FAILURE;
            };
            let sitemap_xml = match fs::read_to_string(&args[2]) {
                Ok(xml) => xml,
                Err(e) => {
                    eprintln!("FAIL: cannot read {}: {e}", args[2]);
                    return ExitCode::FAILURE;
                }
            };
            let mut page_bufs: Vec<(String, String)> = Vec::with_capacity(args.len() - 4);
            for path in args.iter().skip(4) {
                match fs::read_to_string(path) {
                    Ok(html) => page_bufs.push((path.clone(), html)),
                    Err(e) => {
                        eprintln!("FAIL: cannot read {path}: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            let page_refs: Vec<(&str, &str)> = page_bufs
                .iter()
                .map(|(p, h)| (p.as_str(), h.as_str()))
                .collect();
            let findings = audit_seo_site_scale(&page_refs, &sitemap_xml, min_words);
            if findings.is_empty() {
                println!(
                    "OK [Saraswati Rust MAAT-25+26]: 0 findings across {} page(s)",
                    page_refs.len()
                );
                ExitCode::SUCCESS
            } else {
                for f in &findings {
                    eprintln!("FAIL {f}");
                }
                ExitCode::FAILURE
            }
        }
        "audit" => run_audit_subcommand(&args),
        "layout" => {
            if args.len() < 3 {
                eprintln!("usage: maat-saraswati layout <file.css|html> [more...]");
                return ExitCode::FAILURE;
            }
            let mut all_findings = Vec::new();
            for path in args.iter().skip(2) {
                match fs::read_to_string(path) {
                    Ok(src) => all_findings.extend(audit_css_grid_budgets(path, &src)),
                    Err(e) => {
                        eprintln!("FAIL: cannot read {path}: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            if all_findings.is_empty() {
                println!(
                    "OK [Saraswati Rust MAAT-24]: 0 layout overflow findings across {} file(s)",
                    args.len() - 2
                );
                ExitCode::SUCCESS
            } else {
                for f in &all_findings {
                    eprintln!("FAIL {f}");
                }
                ExitCode::FAILURE
            }
        }
        "budget" => {
            if args.len() != 11 {
                eprintln!(
                    "usage: maat-saraswati budget <selector> <container_px> <cols> <gap_px> <pad_x_px> <icon_px> <icon_gap_px> <char_px> <max_chars>"
                );
                return ExitCode::FAILURE;
            }
            let parse_u = |idx: usize| -> Option<u32> { args.get(idx)?.parse::<u32>().ok() };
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
                parse_u(3),
                parse_u(4),
                parse_u(5),
                parse_u(6),
                parse_u(7),
                parse_u(8),
                parse_u(9),
                parse_u(10),
            )
            else {
                eprintln!("FAIL: budget arguments must be unsigned integers");
                return ExitCode::FAILURE;
            };
            let spec = GridBudgetSpec {
                view_name: "cli".to_string(),
                selector: args[2].clone(),
                container_px,
                columns,
                grid_gap_px,
                cell_pad_x_px,
                icon_px,
                icon_gap_px,
                char_width_px,
                max_label_chars,
            };
            let findings = audit_layout_overflow(&spec);
            if findings.is_empty() {
                let chk = spec.evaluate().unwrap_or(maat_saraswati::GridBudgetCheck {
                    cell_px: 0,
                    required_px: 0,
                    overflow_px: 0,
                });
                println!(
                    "OK [Saraswati Rust MAAT-24]: '{}' fits (required={}px <= cell={}px)",
                    spec.selector, chk.required_px, chk.cell_px
                );
                ExitCode::SUCCESS
            } else {
                for f in &findings {
                    eprintln!("FAIL {f}");
                }
                ExitCode::FAILURE
            }
        }
        _ => {
            eprintln!(
                "usage: maat-saraswati <audit <html...> [css_or_js...] | check [<schema_file> [html...]] | emit <schema_file> <out_dir> | seo <html...> | seo-site <sitemap.xml> <min_words> <page1.html...> | layout <css...> | budget ...>"
            );
            ExitCode::FAILURE
        }
    }
}
