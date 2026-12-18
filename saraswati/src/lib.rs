#![forbid(unsafe_code)]
#![deny(warnings)]
//! Maat Saraswati (`maat-saraswati`): 100% pure Rust (`#![forbid(unsafe_code)]`, zero Python,
//! zero external crates) E2E schema parser (`.maat.json` / `.maat.js`), contract linter
//! (`MAAT-01/04/07/11/20..26` including static grid layout overflow and web SEO/OG card parity),
//! and multi-target Rust / C11 ABI / Android JNI / Browser JS / TypeScript `.d.ts` compiler.

pub fn json_escape_into(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

pub mod codegen_c_jni;
pub mod codegen_js;
pub mod codegen_rust;
pub mod codegen_ts;
pub mod consts;
mod css_html;
pub mod hygiene_audit;
pub mod parse;
pub mod seo_scale;
pub mod types;
pub mod validator;
pub mod web_audit;

use std::fs;
use std::path::Path;

pub use codegen_c_jni::{emit_c11_header, emit_jni_c_bridge, emit_jni_java_class};
pub use codegen_js::emit_js_validator;
pub use codegen_rust::emit_rust_module;
pub use codegen_ts::emit_ts_definitions;
pub use consts::{
    PrimType, RuleId, AGQL_HEADER_BYTES, ATTR_BIND, ATTR_MSG, ATTR_MUTATION, ATTR_QUERY,
    ATTR_SUBSCRIPTION, DEFAULT_CELL_PAD_X_PX, DEFAULT_CHAR_WIDTH_PX, DEFAULT_CHIP_ICON_PX,
    DEFAULT_GRID_GAP_PX, DEFAULT_ICON_GAP_PX, DEFAULT_SIDECAR_GAS_LIMIT, DEFAULT_STR_FIELD_BYTES,
    DEFAULT_VIEWPORT_PX, MAAT_BUDGET_PREFIX, MAX_STR_FIELD_BYTES, MIN_GRID_CELL_PX,
    SEO_BANNED_CLAIMS, SEO_DEFAULT_MIN_WORDS, SEO_HTTPS_PREFIX, SEO_MAX_TITLE_LEN,
    SEO_MIN_DESC_LEN, SEO_MIN_H2_COUNT, SEO_MIN_INTERNAL_LINKS, SEO_MIN_TITLE_LEN,
    SEO_OG_REQUIRED, SEO_RASTER_EXTS, SEO_TWITTER_CARDS, TARGET_C11_H, TARGET_JNI_C,
    TARGET_JNI_JAVA, TARGET_JS_VALIDATOR, TARGET_RUST_RS, TARGET_TS_DTS,
};
pub use hygiene_audit::{
    audit_ascii_and_no_clamp, audit_css_hygiene, audit_id_wiring, audit_web_hygiene,
    audit_xss_sinks,
};
pub use parse::parse_schema_text;
pub use seo_scale::audit_seo_site_scale;
pub use types::{
    AppSchema, ContractFinding, FieldSpec, GeneratedTargets, GridBudgetCheck, GridBudgetSpec,
    ModelSpec, OpSpec, SaraswatiError, SidecarSpec,
};
pub use validator::validate_contract;
pub use web_audit::{
    audit_css_and_html_layout, audit_css_grid_budgets, audit_html_seo, audit_layout_overflow,
};

/// Emit all 6 target sources (Rust, C11 ABI, JNI C, JNI Java, Browser JS, TypeScript `.d.ts`) in memory.
pub fn emit_all_targets(schema: &AppSchema) -> GeneratedTargets {
    GeneratedTargets {
        rust_rs: emit_rust_module(schema),
        c11_h: emit_c11_header(schema),
        jni_c: emit_jni_c_bridge(schema, TARGET_C11_H),
        jni_java: emit_jni_java_class(schema),
        js_validator: emit_js_validator(schema),
        ts_dts: emit_ts_definitions(schema),
    }
}

/// Write all 6 generated target files cleanly into `out_dir`.
pub fn write_all_targets(schema: &AppSchema, out_dir: &Path) -> Result<(), SaraswatiError> {
    fs::create_dir_all(out_dir).map_err(|e| SaraswatiError(e.to_string()))?;
    let gen = emit_all_targets(schema);
    let pairs = [
        (TARGET_RUST_RS, &gen.rust_rs),
        (TARGET_C11_H, &gen.c11_h),
        (TARGET_JNI_C, &gen.jni_c),
        (TARGET_JNI_JAVA, &gen.jni_java),
        (TARGET_JS_VALIDATOR, &gen.js_validator),
        (TARGET_TS_DTS, &gen.ts_dts),
    ];
    for (name, body) in pairs {
        fs::write(out_dir.join(name), body.as_bytes()).map_err(|e| SaraswatiError(e.to_string()))?;
    }
    Ok(())
}
