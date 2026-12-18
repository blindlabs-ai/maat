//! Pure Rust E2E Contract Linter (`MAAT-20..MAAT-23`, `#![forbid(unsafe_code)]`, zero `.unwrap()`).
//!
//! Validates model/op parity, fail-closed E2EE sidecar policy, C11/JNI ABI bounds,
//! and exhaustive parity of declarative HTML `data-akasha-*` attributes.

use super::consts::{
    GqlOpKind, PrimType, RuleId, ATTR_BIND, ATTR_MSG, ATTR_MUTATION, ATTR_QUERY,
    ATTR_SUBSCRIPTION, MAX_STR_FIELD_BYTES,
};
use super::types::{AppSchema, ContractFinding};

fn topic_matches(pattern: &str, topic: &str) -> bool {
    pattern == topic
        || pattern
            .strip_suffix('*')
            .is_some_and(|prefix| topic.starts_with(prefix))
}

/// Extract double-quoted attribute values for `attr="..."` cleanly with zero regex crate.
fn extract_attr_values<'a>(html: &'a str, attr_name: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let bytes = html.as_bytes();
    let needle = attr_name.as_bytes();
    let mut i = 0;
    while i + needle.len() < bytes.len() {
        if &bytes[i..i + needle.len()] == needle {
            let mut j = i + needle.len();
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'=' {
                j += 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'"' {
                    let start = j + 1;
                    let mut end = start;
                    while end < bytes.len() && bytes[end] != b'"' {
                        end += 1;
                    }
                    if end < bytes.len() {
                        if let Some(val) = html.get(start..end) {
                            out.push(val.trim());
                        }
                        i = end + 1;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }
    out
}

/// Run all `MAAT-20..MAAT-23` E2E checks across schema and optional HTML views.
pub fn validate_contract(
    schema: &AppSchema,
    html_views: &[(&str, &str)],
) -> Vec<ContractFinding> {
    let mut findings = Vec::new();

    // MAAT-20: Op <-> Model parity
    for op in schema.ops.values() {
        if let Some(in_m) = &op.input_model {
            if !schema.models.contains_key(in_m) {
                findings.push(ContractFinding {
                    rule: RuleId::Maat20SchemaParity,
                    detail: format!("op '{}' references undefined input model '{}'", op.name, in_m),
                    fix: format!("Declare model '{in_m}' in schema.models."),
                });
            }
        }
        if !schema.models.contains_key(&op.output_model) {
            findings.push(ContractFinding {
                rule: RuleId::Maat20SchemaParity,
                detail: format!(
                    "op '{}' references undefined output model '{}'",
                    op.name, op.output_model
                ),
                fix: format!("Declare model '{}' in schema.models.", op.output_model),
            });
        }
        if op.kind == GqlOpKind::Subscription && op.topic.as_deref().unwrap_or("").is_empty() {
            findings.push(ContractFinding {
                rule: RuleId::Maat20SchemaParity,
                detail: format!("subscription '{}' must declare a non-empty topic", op.name),
                fix: "Set topic on every subscription op.".into(),
            });
        }

        // MAAT-21: Fail-closed E2EE sidecar policy
        if schema.sidecar.e2ee_required && op.allow_plaintext && op.audit_reason.is_empty() {
            findings.push(ContractFinding {
                rule: RuleId::Maat21E2eeContract,
                detail: format!(
                    "op '{}' sets allow_plaintext on e2ee_required sidecar without audit_reason",
                    op.name
                ),
                fix: "Remove allow_plaintext or add explicit audit_reason.".into(),
            });
        }
        if let Some(topic) = &op.topic {
            if !schema.sidecar.subscriptions.is_empty()
                && !schema.sidecar.subscriptions.iter().any(|p| topic_matches(p, topic))
            {
                findings.push(ContractFinding {
                    rule: RuleId::Maat21E2eeContract,
                    detail: format!(
                        "op '{}' topic '{}' not authorized by sidecar subscriptions",
                        op.name, topic
                    ),
                    fix: format!("Add '{topic}' or prefix wildcard to sidecar.subscriptions."),
                });
            }
        }
    }

    // MAAT-23: ABI carrier bounds & string ceiling hygiene
    for model in schema.models.values() {
        for fld in &model.fields {
            if let Some((lo, hi)) = fld.kind.int_bounds() {
                if let Some(mn) = fld.min_val {
                    if mn < lo || mn > hi {
                        findings.push(ContractFinding {
                            rule: RuleId::Maat23AbiHygiene,
                            detail: format!(
                                "{}.{} min={} outside {} range [{}..{}]",
                                model.name,
                                fld.name,
                                mn,
                                fld.kind.as_str(),
                                lo,
                                hi
                            ),
                            fix: "Keep min inside the declared integer ABI carrier.".into(),
                        });
                    }
                }
                if let Some(mx) = fld.max_val {
                    if mx < lo || mx > hi {
                        findings.push(ContractFinding {
                            rule: RuleId::Maat23AbiHygiene,
                            detail: format!(
                                "{}.{} max={} outside {} range [{}..{}]",
                                model.name,
                                fld.name,
                                mx,
                                fld.kind.as_str(),
                                lo,
                                hi
                            ),
                            fix: "Keep max inside the declared integer ABI carrier.".into(),
                        });
                    }
                }
                if let (Some(mn), Some(mx)) = (fld.min_val, fld.max_val) {
                    if mn > mx {
                        findings.push(ContractFinding {
                            rule: RuleId::Maat23AbiHygiene,
                            detail: format!("{}.{} min={} > max={}", model.name, fld.name, mn, mx),
                            fix: "Ensure min <= max.".into(),
                        });
                    }
                }
            }
            if fld.kind == PrimType::Str {
                if let Some(ml) = fld.max_len {
                    if ml == 0 || ml > MAX_STR_FIELD_BYTES {
                        findings.push(ContractFinding {
                            rule: RuleId::Maat23AbiHygiene,
                            detail: format!(
                                "{}.{} max_len={} outside 1..={}",
                                model.name, fld.name, ml, MAX_STR_FIELD_BYTES
                            ),
                            fix: "Set valid max_len for C11 fixed-buffer ABI.".into(),
                        });
                    }
                }
            }
        }
    }

    // MAAT-20 & MAAT-22: Declarative HTML `data-akasha-*` parity against schema
    for (view_name, html) in html_views {
        for (attr, expected_kind) in [
            (ATTR_QUERY, GqlOpKind::Query),
            (ATTR_MUTATION, GqlOpKind::Mutation),
            (ATTR_SUBSCRIPTION, GqlOpKind::Subscription),
        ] {
            for val in extract_attr_values(html, attr) {
                match schema.ops.get(val) {
                    None => findings.push(ContractFinding {
                        rule: RuleId::Maat20SchemaParity,
                        detail: format!("{view_name}: {attr}=\"{val}\" is not declared in schema.ops"),
                        fix: format!("Declare {} '{val}' in schema.ops.", expected_kind.as_str()),
                    }),
                    Some(op) if op.kind != expected_kind => findings.push(ContractFinding {
                        rule: RuleId::Maat20SchemaParity,
                        detail: format!(
                            "{view_name}: {attr}=\"{val}\" has kind '{}', expected '{}'",
                            op.kind.as_str(),
                            expected_kind.as_str()
                        ),
                        fix: "Match data-akasha attribute to op kind.".into(),
                    }),
                    Some(_) => {}
                }
            }
        }
        for msg in extract_attr_values(html, ATTR_MSG) {
            if !schema.messages.iter().any(|m| m == msg) {
                findings.push(ContractFinding {
                    rule: RuleId::Maat22ElmExhaustive,
                    detail: format!("{view_name}: {ATTR_MSG}=\"{msg}\" is not in schema.messages"),
                    fix: format!("Add '{msg}' to schema.messages for Elm exhaustiveness."),
                });
            }
        }
        if !schema.signals.is_empty() {
            for sig in extract_attr_values(html, ATTR_BIND) {
                if !schema.signals.iter().any(|s| s == sig) {
                    findings.push(ContractFinding {
                        rule: RuleId::Maat20SchemaParity,
                        detail: format!("{view_name}: {ATTR_BIND}=\"{sig}\" is not in schema.signals"),
                        fix: format!("Declare signal '{sig}' in schema.signals."),
                    });
                }
            }
        }
    }

    findings
}
