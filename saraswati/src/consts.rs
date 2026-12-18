//! Platonic SSOT constants and ABI enums for Maat Saraswati (`saraswati/`).

/// 4-byte wire magic for compact binary GraphQL frames (`AGQL`).
pub const AGQL_MAGIC: [u8; 4] = *b"AGQL";
/// Current AGQL wire format version.
pub const AGQL_VERSION_V1: u8 = 1;

/// GraphQL operation kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GqlOpKind {
    Query,
    Mutation,
    Subscription,
}

impl GqlOpKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::Mutation => "mutation",
            Self::Subscription => "subscription",
        }
    }
}

/// Classical payload framing tag inside an `AGQL` wire envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CodecTag {
    PlainUtf8 = 0,
    DictRleV1 = 1,
    ZransWrapped = 2,
    E2eeSealed = 3,
}

impl CodecTag {
    pub const fn from_u8(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::PlainUtf8),
            1 => Some(Self::DictRleV1),
            2 => Some(Self::ZransWrapped),
            3 => Some(Self::E2eeSealed),
            _ => None,
        }
    }
}

/// Exact AGQL frame header byte width (`4B magic + 1B ver + 1B codec + 1B flags + 4B orig_len`).
pub const AGQL_HEADER_BYTES: usize = 11;
/// Maximum string field byte length in C11 fixed-buffer ABI.
pub const MAX_STR_FIELD_BYTES: usize = 65_536;
/// Default string field byte length when unspecified.
pub const DEFAULT_STR_FIELD_BYTES: usize = 256;
/// Default gas limit for sidecar scripts.
pub const DEFAULT_SIDECAR_GAS_LIMIT: u32 = 4_096;

/// Bounded parser ceilings (fail-closed DoS / depth-bomb protection).
pub const MAX_SCHEMA_BYTES: usize = 262_144;
pub const MAX_SCHEMA_DEPTH: usize = 16;
pub const MAX_SCHEMA_TOKENS: usize = 16_384;
pub const MAX_IDENT_LEN: usize = 64;
pub const MAX_SCHEMA_MODELS: usize = 256;
pub const MAX_SCHEMA_FIELDS: usize = 128;
pub const MAX_SCHEMA_OPS: usize = 256;
pub const MAX_SCHEMA_MESSAGES: usize = 512;
pub const MAX_SCHEMA_SIGNALS: usize = 512;
pub const MAX_SCHEMA_SUBSCRIPTIONS: usize = 128;
pub const MAX_SCHEMA_STRING_LEN: usize = 1_024;

/// Canonical generated target filenames emitted by `write_all_targets`.
pub const TARGET_RUST_RS: &str = "maat_saraswati_gen.rs";
pub const TARGET_C11_H: &str = "maat_saraswati_abi.h";
pub const TARGET_JNI_C: &str = "maat_saraswati_jni.c";
pub const TARGET_JNI_JAVA: &str = "MaatSaraswati.java";
pub const TARGET_JS_VALIDATOR: &str = "maat-saraswati-schema.js";
pub const TARGET_TS_DTS: &str = "maat-saraswati.d.ts";

/// Parse canonical GraphQL operation kind string (`query` | `mutation` | `subscription`).
pub fn parse_gql_op_kind(name: &str) -> Option<GqlOpKind> {
    match name {
        "query" => Some(GqlOpKind::Query),
        "mutation" => Some(GqlOpKind::Mutation),
        "subscription" => Some(GqlOpKind::Subscription),
        _ => None,
    }
}

/// Canonical declarative HTMX-style DOM attribute names bound by `maat-akasha.js`.
pub const ATTR_QUERY: &str = "data-akasha-query";
pub const ATTR_MUTATION: &str = "data-akasha-mut";
pub const ATTR_SUBSCRIPTION: &str = "data-akasha-sub";
pub const ATTR_BIND: &str = "data-akasha-bind";
pub const ATTR_MSG: &str = "data-akasha-msg";

/// Primitive ABI carrier shared across Rust, C11, Android JNI, and Browser JS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrimType {
    Bool,
    U8,
    U16,
    U32,
    U64,
    I64,
    F64,
    Str,
}

impl PrimType {
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "bool" => Some(Self::Bool),
            "u8" => Some(Self::U8),
            "u16" => Some(Self::U16),
            "u32" => Some(Self::U32),
            "u64" => Some(Self::U64),
            "i64" => Some(Self::I64),
            "f64" => Some(Self::F64),
            "str" => Some(Self::Str),
            _ => None,
        }
    }

    const fn spec(self) -> (&'static str, &'static str, &'static str, &'static str) {
        match self {
            Self::Bool => ("bool", "bool", "uint8_t", "boolean"),
            Self::U8 => ("u8", "u8", "uint8_t", "number"),
            Self::U16 => ("u16", "u16", "uint16_t", "number"),
            Self::U32 => ("u32", "u32", "uint32_t", "number"),
            Self::U64 => ("u64", "u64", "uint64_t", "number"),
            Self::I64 => ("i64", "i64", "int64_t", "number"),
            Self::F64 => ("f64", "f64", "double", "number"),
            Self::Str => ("str", "String", "char", "string"),
        }
    }

    pub const fn as_str(self) -> &'static str {
        self.spec().0
    }

    pub const fn rust_type(self) -> &'static str {
        self.spec().1
    }

    pub const fn c11_type(self) -> &'static str {
        self.spec().2
    }

    pub const fn ts_type(self) -> &'static str {
        self.spec().3
    }

    /// Exact inclusive `(min, max)` bounds for integer ABI carriers (`None` for bool/f64/str).
    pub const fn int_bounds(self) -> Option<(i128, i128)> {
        match self {
            Self::U8 => Some((0, u8::MAX as i128)),
            Self::U16 => Some((0, u16::MAX as i128)),
            Self::U32 => Some((0, u32::MAX as i128)),
            Self::U64 => Some((0, u64::MAX as i128)),
            Self::I64 => Some((i64::MIN as i128, i64::MAX as i128)),
            Self::Bool | Self::F64 | Self::Str => None,
        }
    }
}

/// Default character advance width (`px`) for `MAAT-24` static grid overflow proofs.
pub const DEFAULT_CHAR_WIDTH_PX: u32 = 8;
/// Default grid gap (`px`) assumed when CSS omits explicit `gap`/`column-gap`.
pub const DEFAULT_GRID_GAP_PX: u32 = 8;
/// Default horizontal padding (`px`, per side) assumed when CSS omits explicit cell padding.
pub const DEFAULT_CELL_PAD_X_PX: u32 = 10;
/// Default inline SVG icon width (`px`) inside chip/button grid children.
pub const DEFAULT_CHIP_ICON_PX: u32 = 14;
/// Default gap (`px`) between an inline icon and its label text.
pub const DEFAULT_ICON_GAP_PX: u32 = 6;
/// Default desktop viewport width (`px`) for `MAAT-24` layout audits.
pub const DEFAULT_VIEWPORT_PX: u32 = 1_280;
/// Minimum grid cell width floor (`px`) enforced by `MAAT-24`.
pub const MIN_GRID_CELL_PX: u32 = 56;
/// Prefix token inside CSS comments for declarative `MAAT-24` grid budget proofs.
pub const MAAT_BUDGET_PREFIX: &str = "maat-budget:";

/// `MAAT-01`: Disallowed DOM XSS sink properties, document writers, timers, and URL schemes.
pub const MAAT01_DOM_SINKS: &[&str] = &["innerHTML", "outerHTML", "insertAdjacentHTML", "srcdoc"];
pub const MAAT01_DOC_METHODS: &[&str] = &["write", "writeln"];
pub const MAAT01_TIMER_FNS: &[&str] = &["setTimeout", "setInterval"];
pub const MAAT01_BAD_SCHEMES: &[&str] = &["javascript:", "vbscript:", "data:text/html"];
pub const MAAT01_URL_ATTRS: &[&str] = &["href", "src", "action", "formaction"];

/// `MAAT-04`: DOM query functions scanned for wired control IDs/classes/data-attrs.
pub const MAAT04_SELECTOR_FNS: &[&str] = &[
    "getElementById",
    "querySelector",
    "querySelectorAll",
    "closest",
    "matches",
    "$",
];

/// `MAAT-07`: Disallowed dot-method token (`clamp`) checked without literal embedding.
pub const MAAT07_CLAMP_METHOD: &str = "clamp";

/// `MAAT-11`: Static CSS layout trap thresholds and selector keyword sets.
pub const MAAT11_NEG_MARGIN_FLOOR_PX: f64 = -4.0;
pub const MAAT11_FAB_CLEARANCE_MIN_PX: f64 = 48.0;
pub const MAAT11_NEG_MARGIN_SELECTORS: &[&str] = &[
    "button", "a", "input", "btn", "star", "chip", "tab", "pill", "badge", "link", "action",
    "msg-row", "list-item", "nav-item",
];
pub const MAAT11_FAB_SELECTORS: &[&str] = &[
    "fab",
    "bottom-nav",
    "bottom-bar",
    "tab-bar",
    "sticky-bar",
    "footer-bar",
    "dock",
];
pub const MAAT11_LIST_SCROLL_SELECTORS: &[&str] = &[
    "list", "feed", "inbox", "timeline", "stream", "rows", "threads", "messages",
];
pub const MAAT11_OVERLAY_SCROLL_SELECTORS: &[&str] = &[
    "drawer", "modal", "dialog", "overlay", "compose", "editor", "sheet", "popover",
];

/// HTML5 void tags that do not push onto the DOM nesting stack.
pub const HTML_VOID_TAGS: &[&str] = &[
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
    "track", "wbr",
];

/// Public web page SEO / social preview card bounds enforced by `MAAT-25`.
pub const SEO_MIN_TITLE_LEN: usize = 8;
pub const SEO_MAX_TITLE_LEN: usize = 120;
pub const SEO_MIN_DESC_LEN: usize = 24;
pub const SEO_HTTPS_PREFIX: &str = "https://";
pub const SEO_RASTER_EXTS: &[&str] = &[".png", ".jpg", ".jpeg", ".webp"];
pub const SEO_TWITTER_CARDS: &[&str] = &["summary_large_image", "summary"];
pub const SEO_OG_REQUIRED: &[&str] = &[
    "og:title",
    "og:description",
    "og:type",
    "og:url",
    "og:image",
];

/// Anti-doorway SEO scale quality bounds & banned claims enforced by `MAAT-26`.
pub const SEO_DEFAULT_MIN_WORDS: usize = 280;
pub const SEO_MIN_H2_COUNT: usize = 2;
pub const SEO_MIN_INTERNAL_LINKS: usize = 2;
pub const SEO_BANNED_CLAIMS: &[&str] = &["5 devices", "phones later"];

/// Static E2E contract lint rule identifiers (`MAAT-01..MAAT-26`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleId {
    Maat01XssSink,
    Maat04IdWiring,
    Maat07AsciiNoClamp,
    Maat11CssClip,
    Maat20SchemaParity,
    Maat21E2eeContract,
    Maat22ElmExhaustive,
    Maat23AbiHygiene,
    Maat24LayoutOverflow,
    Maat25MetaSeo,
    Maat26SeoScaleQuality,
}

impl RuleId {
    pub const fn code(self) -> &'static str {
        const CODES: [&str; 11] = [
            "MAAT-01", "MAAT-04", "MAAT-07", "MAAT-11", "MAAT-20", "MAAT-21", "MAAT-22", "MAAT-23",
            "MAAT-24", "MAAT-25", "MAAT-26",
        ];
        CODES[self as usize]
    }
}
