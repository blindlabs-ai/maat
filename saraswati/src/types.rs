//! Shared typed IR structs and error enums for Maat Saraswati (`#![forbid(unsafe_code)]`).

use std::collections::BTreeMap;
use std::fmt;

use super::consts::{GqlOpKind, PrimType, RuleId, DEFAULT_STR_FIELD_BYTES};

/// One typed field inside a Saraswati model contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldSpec {
    pub name: String,
    pub kind: PrimType,
    pub required: bool,
    pub min_val: Option<i128>,
    pub max_val: Option<i128>,
    pub max_len: Option<usize>,
}

impl FieldSpec {
    pub fn c_buf_len(&self) -> usize {
        if self.kind == PrimType::Str {
            self.max_len.unwrap_or(DEFAULT_STR_FIELD_BYTES).saturating_add(1)
        } else {
            0
        }
    }
}

/// One structured data model shared across Rust, C11, Android JNI, and JS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelSpec {
    pub name: String,
    pub fields: Vec<FieldSpec>,
}

/// One typed GraphQL/Akasha operation (`query`, `mutation`, or `subscription`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpSpec {
    pub name: String,
    pub kind: GqlOpKind,
    pub input_model: Option<String>,
    pub output_model: String,
    pub topic: Option<String>,
    pub allow_plaintext: bool,
    pub audit_reason: String,
}

/// Declarative microVM sidecar policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SidecarSpec {
    pub subscriptions: Vec<String>,
    pub e2ee_required: bool,
    pub gas_limit: u32,
}

/// Complete single-source-of-truth application contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppSchema {
    pub app_id: String,
    pub version: String,
    pub sidecar: SidecarSpec,
    pub models: BTreeMap<String, ModelSpec>,
    pub ops: BTreeMap<String, OpSpec>,
    pub messages: Vec<String>,
    pub signals: Vec<String>,
}

impl AppSchema {
    /// Deterministic FNV-1a 64-bit contract fingerprint hex string (zero external crypto dep).
    pub fn schema_hash_hex(&self) -> String {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        let mix = |acc: &mut u64, bytes: &[u8]| {
            for &b in bytes {
                *acc ^= u64::from(b);
                *acc = acc.wrapping_mul(0x0100_0000_01b3);
            }
            *acc ^= 0xff;
            *acc = acc.wrapping_mul(0x0100_0000_01b3);
        };
        mix(&mut h, self.app_id.as_bytes());
        mix(&mut h, self.version.as_bytes());
        mix(&mut h, if self.sidecar.e2ee_required { b"1" } else { b"0" });
        for s in &self.sidecar.subscriptions {
            mix(&mut h, s.as_bytes());
        }
        for (mn, m) in &self.models {
            mix(&mut h, mn.as_bytes());
            for f in &m.fields {
                mix(&mut h, f.name.as_bytes());
                mix(&mut h, f.kind.as_str().as_bytes());
            }
        }
        for (on, op) in &self.ops {
            mix(&mut h, on.as_bytes());
            mix(&mut h, op.kind.as_str().as_bytes());
            mix(&mut h, op.output_model.as_bytes());
        }
        for msg in &self.messages {
            mix(&mut h, msg.as_bytes());
        }
        format!("{h:016x}")
    }
}

/// One static contract violation emitted by `validate_contract`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractFinding {
    pub rule: RuleId,
    pub detail: String,
    pub fix: String,
}

impl fmt::Display for ContractFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {} (fix: {})", self.rule.code(), self.detail, self.fix)
    }
}

/// All six generated target files emitted from one `AppSchema`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedTargets {
    pub rust_rs: String,
    pub c11_h: String,
    pub jni_c: String,
    pub jni_java: String,
    pub js_validator: String,
    pub ts_dts: String,
}

/// Exact integer pixel geometry computed by `GridBudgetSpec::evaluate` (`MAAT-24`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GridBudgetCheck {
    pub cell_px: u32,
    pub required_px: u32,
    pub overflow_px: u32,
}

/// Static CSS grid cell-width budget audited by `MAAT-24`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GridBudgetSpec {
    pub view_name: String,
    pub selector: String,
    pub container_px: u32,
    pub columns: u32,
    pub grid_gap_px: u32,
    pub cell_pad_x_px: u32,
    pub icon_px: u32,
    pub icon_gap_px: u32,
    pub char_width_px: u32,
    pub max_label_chars: u32,
}

impl GridBudgetSpec {
    /// Deterministic `u32` pixel budget proof (`None` iff `columns == 0`).
    pub fn evaluate(&self) -> Option<GridBudgetCheck> {
        if self.columns == 0 {
            return None;
        }
        let total_gap_px = self
            .columns
            .saturating_sub(1)
            .saturating_mul(self.grid_gap_px);
        let avail_px = self.container_px.saturating_sub(total_gap_px);
        let cell_px = avail_px / self.columns;
        let icon_slot_px = if self.icon_px > 0 {
            self.icon_px.saturating_add(self.icon_gap_px)
        } else {
            0
        };
        let text_px = self.max_label_chars.saturating_mul(self.char_width_px);
        let required_px = self
            .cell_pad_x_px
            .saturating_mul(2)
            .saturating_add(icon_slot_px)
            .saturating_add(text_px);
        let overflow_px = required_px.saturating_sub(cell_px);
        Some(GridBudgetCheck {
            cell_px,
            required_px,
            overflow_px,
        })
    }
}

/// Error returned on malformed schema definitions or file I/O failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaraswatiError(pub String);

impl fmt::Display for SaraswatiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SaraswatiError {}
