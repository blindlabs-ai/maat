# Maat

Standalone zero-dependency, Feather-of-Truth UI & verification substrate named for the Egyptian goddess of truth, balance, and order: `28 KB` (`28,436` bytes minified) Safe-DOM, linear-time Safe-Markdown, and unified Web/Desktop/Mobile capability bridge (`Maat.bridge` / `Maat.setTransport`), `16 KB` (`16,347` bytes minified) component kit & intrinsics (`bindTactileList`, `pillSelect`, `paramField`, `railCard`, `stepTracker`, `mountSafe`), `6 KB` (`6,127` bytes minified) storefront components (`Maat.store.*`), `8 KB` (`8,109` bytes minified) DOM/SVG layout & overlap linter, `4 KB` (`4,092` bytes) obsidian design token stylesheet (`--maat-*`, `.maat-*`, `.mk-*`) plus `4 KB` (`4,071` bytes) standalone Daylight storefront stylesheet (`maat-storefront.css`), deterministic minifier (`build_maat.py`), self-immune static validator (`MAAT-01..MAAT-19`), non-blocking perceptual harmony & five-stage mirror (`maat_mirror.py`), single-bundle app synthesizer (`maat_forge.py`), and dual Web/GPU-SDF `Maat-IR` compiler (`maat_native_gen.py`) by [Blind Labs](https://blindlabs.ai).

| Property | Specification |
| :--- | :--- |
| **Website** | https://blindlabs.ai |
| **Repository** | https://github.com/blindlabs-ai/maat |
| **Core Bundle** | `28,436` bytes (`maat.min.js`, verified `< 28 KB` / `28,672 B` hard budget) |
| **Component Kit** | `16,347` bytes (`maat-kit.min.js`, verified `<= 16 KB` / `16,384 B` hard budget) |
| **Storefront Kit** | `<= 6,144` bytes (`maat-store.min.js`, verified `<= 6 KB` / `6,144 B` hard budget) |
| **Layout Linter** | `8,109` bytes (`maat-layout-lint.min.js`, verified `<= 8 KB` / `8,192 B` hard budget) |
| **Design Tokens** | `4,092` bytes (`maat-tokens.css`, `<= 4,096 B`) + `<= 4,096` bytes (`maat-storefront.css`) |
| **Runtime Dependencies** | `0` `npm` packages, `0` `pip` packages (pure ES2020 + Python 3 stdlib) |
| **Hard Harm Gate** | Strict allowlists, `O(n)` Safe-Markdown, `MAAT-01..MAAT-19` (`MAAT-16 --self`) |
| **Soft Harmony Mirror** | `maat_mirror.py` (strictly non-blocking exit-0 APCA / modular-scale / PNG 2D spectral / `--surface storefront` five-stage diagnostics) |
| **Dual Compilers** | `maat_forge.py` (5 strict-CSP web archetypes incl. `storefront`) + `maat_native_gen.py` (`Maat-IR` -> Web Safe-DOM + Native GLSL/WGSL SDF + C11 ABI + Android `ExploreByTouchHelper`) |
| **License** | PolyForm Noncommercial License 1.0.0 ([LICENSE](LICENSE) & [NOTICE](NOTICE)) |

---

## The Feather-of-Truth Philosophy

Every Maat artifact is weighed against strict deterministic budgets before shipping, cleanly partitioning **Hard Harm Gates** (blocking) from **Soft Harmony Diagnostics** (non-blocking mirror):

- **Featherweight Byte Ceilings:** Core runtime `< 28 KB`, component kit `<= 16 KB`, DOM/SVG layout linter `<= 8 KB`, and obsidian tokens `<= 4 KB` -- deterministically minified and verified via `build_maat.py`.
- **Synchronous Frame-1 Boot (`< 15 ms`):** No `async` boot waterfalls or blocking network/crypto calls before first paint (`MAAT-12`).
- **Safe-DOM & Unified Capability Bridge (`MAAT-01`, `MAAT-14`, `MAAT-17`):** Allowlisted `Maat.h`, `Maat.svg`, `Maat.md`, `Maat.mountSafe`, `Maat.sanitizeUrl`, and `Maat.bridge` eliminate XSS sinks, external CDNs/iframes, query-string `?cap=` leaks, and unauthenticated desktop/mobile IPC mutations.
- **Legibility, Motion & Tactile Safety (`MAAT-11`, `MAAT-15`, `MAAT-18`):** Enforces mobile `flex-shrink: 0` + swipe containment, collision-free SVG pill labels, `APCA` perceptual contrast floors (`|L^c| >= 60` body / `>= 45` display), and `@media (prefers-reduced-motion: reduce)` guards whenever `@keyframes` is declared.
- **Self-Immune Verification (`MAAT-16`):** `python3 maat_check.py --self` audits all core Maat JS/CSS/Python sources, bundle budgets, and all five `maat_forge.py` archetypes (including `storefront` with `MAAT-19`).

---

## Default JavaScript / TypeScript SDK (`maat-akasha.mjs` + `maat-akasha.d.ts`)

Import one zero-dependency ES Module directly in Browsers, React/Next.js, Vite, Cloudflare Workers, Deno, or Node.js 22+ with full TypeScript types out of the box:

```ts
import {
  createDataClient,
  createBlindClient,
  createRealtimeClient,
  createEphemeralClient,
  defineContract
} from "https://blindlabs.ai/cdn/maat-akasha.mjs";

// 1. Declare typed token formats, allowed UI messages, and slot ownership checks
const contract = defineContract({
  tokens: { apiKey: { prefix: "key_", minLength: 16, maxLength: 72 } },
  messages: ["REFRESH", "SAVE"],
  writers: { "#resultsTable": "resultsView" },
  e2eeRequired: true
});

// 2. End-to-end encrypted query where only this client can decrypt the answer
const blind = createBlindClient({
  url: "https://blindlabs.ai/ai/api/blind",
  vaultSecret: myLocalDeviceSecret,
  vaultNamespace: "workspace-1"
});
await blind.upsertZeroKeyDoc("personal_kb", "doc-1", { title: "Launch Notes", content: "Private text" });
const reply = await blind.askEncrypted("Summarize my launch notes");

// 3. Full SQL, BlindJSONB, BlindOpaque, Assets & automatic HTTP 402 payment handling
const data = createDataClient({
  baseUrl: "https://api.blindlabs.ai",
  token: process.env.API_TOKEN
});
const rows = await data.queryJson("SELECT COUNT(*) FROM events");
```

Classic script-tag bundles (`maat-akasha.min.js` + `adapters/maat-akasha-{blind,core,react,realtime,upstash}.js`) remain available for zero-build HTML pages.

---

## Quickstart (Safe-DOM UI Kit)

Load `maat.min.js` alongside `maat-tokens.css`, `maat-kit.min.js`, and `maat-layout-lint.min.js`:

```html
<link rel="stylesheet" href="./maat-tokens.css">
<div id="app"></div>
<script src="./maat.min.js"></script>
<script src="./maat-kit.min.js"></script>
<script src="./maat-layout-lint.min.js"></script>
<script>
  const { h, md, bindAction, kit, lintLayout } = window.Maat;

  const main = h(
    "div",
    { className: "maat-col" },
    kit.kpiStrip([
      { label: "Core Bundle", value: "28,436 B", tone: "ok", sub: "< 28 KB budget" },
      { label: "Kit Bundle", value: "16,347 B", tone: "ok", sub: "<= 16 KB budget" },
      { label: "Layout Linter", value: "8,109 B", tone: "ok", sub: "<= 8 KB budget" },
      { label: "CSS Tokens", value: "4,092 B", tone: "ok", sub: "<= 4 KB budget" }
    ]),
    h(
      "section",
      { className: "maat-card" },
      h("h2", null, "Feather-Verified Workspace"),
      md("Verified **Safe-DOM** rendering with `0` unsafe HTML sinks."),
      h("button", { id: "verify-btn", className: "maat-btn maat-btn-primary", type: "button" }, "Verify Layout")
    )
  );

  kit.shell({
    mount: document.getElementById("app"),
    surface: "developers",
    main,
    footer: "Powered by Maat"
  });

  bindAction("verify-btn", () => console.log("Findings:", lintLayout(document.body).length));
</script>
```

### App Forge (`maat_forge.py`) & Dual Native Compiler (`maat_native_gen.py`)

```bash
# Synthesize & self-verify a strict-CSP single-bundle workspace app
PYTHONDONTWRITEBYTECODE=1 python3 maat_forge.py \
  --spec examples/app-forge/workspace_spec.json \
  --out /tmp/maat-workspace --verify --json

# Compile one Maat-IR spec into Web Safe-DOM + Native GLSL/WGSL SDF + C11 64B ABI + Android TalkBack helper
PYTHONDONTWRITEBYTECODE=1 python3 maat_native_gen.py \
  --ir examples/native-cockpit/blindvpn_cockpit.ir.json \
  --out /tmp/maat-cockpit --json

# Synthesize & self-verify a Daylight + Obsidian-Membrane storefront (BlindVPN reference)
PYTHONDONTWRITEBYTECODE=1 python3 maat_forge.py \
  --spec examples/storefront/blindvpn.spec.json \
  --out /tmp/maat-storefront --verify --json

# Run strictly non-blocking perceptual harmony + Five-Stage Storefront diagnostics (always exits 0)
PYTHONDONTWRITEBYTECODE=1 python3 maat_mirror.py \
  --surface storefront --ui /tmp/maat-storefront/index.html --json
```

### Public Runtime Surface (`window.Maat`)

| Export | Purpose |
| :--- | :--- |
| `h(tag, props, ...children)` | Construct allowlisted HTML elements with safe attributes, styles, datasets, and listeners |
| `svg(tag, props, ...children)` | Construct allowlisted vector graphics (`svg`, `g`, `path`, `rect`, `circle`, `line`, `polygon`, ...) |
| `sanitizeUrl(url, options?)` | Validate `https:` and header-safe `mailto:` URLs (plus opt-in `allowRelative` / `allowDownloadBlob`) |
| `md(markdownText)` | Render untrusted Markdown in `O(n)` time into a safe `DocumentFragment` |
| `bindMdEditor(opts)` / `notionEditor(el, opts)` | Safe-Markdown textarea + block-structured interactive editor (`focusAtPoint`, `getActiveRow`) |
| `modal(id, opts?)` | Accessible modal / docked panel / mobile-sheet state machine (`open`, `close`, `dock`, `expand`) |
| `bindAction(id, fn)` / `bindGroup(sel, fn)` | Event binding & delegation verified statically by `MAAT-04` |
| `defineRoutes(map)` / `api(route, opts?)` | Typed schema-checked client route execution |
| `setTransport(fn)` / `bridge(opts?)` | Unified Web `fetch`, Desktop `#cap=` + `X-Blind-Cap` (with Frame-1 scrub), and Mobile zero-port native IPC (`BlindNative` / `webkit.messageHandlers`) |
| `kit.*` | Fourteen Safe-DOM primitives & intrinsics (`icon`, `shell`, `kpiStrip`, `stepRail`, `keyCard`, `codeBlock`, `statusPill`, `tryItPanel`, `bindTactileList`, `pillSelect`, `paramField`, `railCard`, `stepTracker`, `mountSafe`) |
| `lintLayout(root?, opts?)` | Live DOM/SVG geometry auditor (`LINT-FLEX-SHRINK-CLIP`, `LINT-SIBLING-OVERLAP`, `LINT-SVG-TEXT-OVERLAP`, `LINT-TEXT-CLIPPED`, `LINT-VIEWPORT-BLEED-X`) |

### Static Validator & E2E Rules (`MAAT-01..MAAT-28`)

| Rule | Check |
| :--- | :--- |
| `MAAT-01..10` | XSS sinks, duplicate hoisted functions, JS syntax, unwired controls, route parity, user-facing jargon, ASCII/no-dot-clamp, key-safety, bundle parity, CSP headers |
| `MAAT-11` | Static CSS layout traps (flex-scroll shrink-clip, negative margins, fixed bottom nav/FAB clearance) |
| `MAAT-12` | No async boot waterfall (`await` before frame-1 `render()`, max 2 module scripts & 2 stylesheets) |
| `MAAT-13` | No third-party vendor trademark color-combo or SVG path clones |
| `MAAT-14` | Strict CSP portability (no `<iframe src=...>`, no non-`data:` `<img src=...>`, no external CDN/font URLs or CSS `@import`, and no executable inline `<script>` on `--surface storefront`) |
| `MAAT-15` | Tactile mobile & SVG safety (pill/offset SVG midpoint text, mobile row `flex-shrink: 0`, swipe container containment) |
| `MAAT-16` | Self-immune audit (`python3 maat_check.py --self`) verifying core Maat sources, `maat_e2e/*.py` (`< 40 KiB`), bundle budgets, and all 5 forged archetypes |
| `MAAT-17` | Native/loopback bridge hygiene (zero `?cap=` query leaks, `#cap=` Frame-1 scrub, authenticated mutators, Prominent Disclosure on `--surface vpn`) |
| `MAAT-18` | Objective legibility & motion safety (`APCA` `|L^c| >= 60` body / `>= 45` display + `prefers-reduced-motion: reduce` guard for `@keyframes`) |
| `MAAT-19` | Storefront integrity (`--surface storefront`, `MAAT-19a..g`): 1 `.st-act` per `[data-st]`, `#st-offer` single price/refund source, `.st-membrane` retail jargon boundary, zero cold-load/background motion, `[data-st="3"]` `.st-ba`/`.st-bars` + `.st-limit`, `[data-claim]` ceiling vs `#st-measured`, and largest price == actual charge |
| `MAAT-20` | Provisioning, ref-link binding, direct email delivery, and partner sync payload parity (`MAAT-20a..d` + `--api-e2e`) |
| `MAAT-21` | Cross-language polyglot wire-shape parity (`MAAT-21a..d`): nested vs top-level body keys, phantom response reads, enum domain drift, and FastAPI/Flask/Express/Hono/Axum/Actix/Go route matching (`--upstream`) |
| `MAAT-22` | Resource lifecycle completeness & safety (`MAAT-22a..c`): no opaque credential dead-ends, armed destructive actions, and unpaid webhook settlement guard |
| `MAAT-23` | Zero-trust auth, taint & error propagation (`MAAT-23a..c`): mutating route auth guards, raw secret/PII sink taint, and silent upstream HTTP status swallow guard |
| `MAAT-25` | Double-submit & race safety (`MAAT-25a..c`): in-flight button/form locks, non-empty mutating fetch `.catch(...)`, and billing `Idempotency-Key` checks |
| `MAAT-26` | Integer-only money & zero-decimal currency safety (`MAAT-26a..c`): no float math on `*_cents`/`*_bps`, webhook `currency` checks, and `JPY`/`KRW`/`VND`/`CLP` `x100` guard |
| `MAAT-27` | Deterministic WCAG 2.2 AA (`MAAT-27a..d`): labeled form controls, escape/closeable labeled `<dialog>`, keyboard-accessible interactive elements, and explicit `<button type="...">` inside `<form>` |
| `MAAT-28` | Zero-Hardcoding Contract & Action Checks (`MAAT-28a..e`): inferred or page-declared (`data-maat-*`, `<script type="application/maat+json">`, HTML5 `pattern`, `--contract` / `maat.contract.json`) token length vs. `<input maxlength>`, producer-to-consumer token & `#hash` closure (`--consumer`), split-writer DOM container/table collision detection, client adapter contracts (`--adapter`), and interactive Copy/Action feedback visibility & phantom-sink closure |

### Full-Stack E2E, SARIF 2.1.0, Diff & Codemod CLI

```bash
# Audit any Vanilla/React/FastAPI/Express/Axum/Go app + declarative data-maat-* attributes or maat.contract.json + SARIF 2.1.0
PYTHONDONTWRITEBYTECODE=1 python3 maat_check.py \
  --ui app/index.html --server app/server.py --upstream services/payments.rs \
  --consumer web/index.html --adapter adapters/ --contract maat.contract.json \
  --sarif --receipt /tmp/maat-receipt.json

# Run declarative cross-app E2E spec with DOM input/action shadow probes + 6-way counterfactual knockouts
PYTHONDONTWRITEBYTECODE=1 python3 maat_check.py \
  --e2e-spec maat.e2e.dropin.json --api-e2e-url http://127.0.0.1:8787 \
  --consumer-url http://127.0.0.1:8099 --knockouts --receipt /tmp/e2e-receipt.json

# Incremental pre-commit diff check + safe HTML/Python codemod (--fix adds missing type="button" inside <form>)
PYTHONDONTWRITEBYTECODE=1 python3 maat_check.py --ui app/index.html --diff HEAD --fix
```

---

## Repository Layout

```text
maat.js / maat.min.js                         # Core ES2020 Safe-DOM, Safe-Markdown, editor, modal, API & bridge runtime (28,436 B)
maat-kit.js / maat-kit.min.js                 # Standardized 14-primitive component kit & intrinsics (16,347 B)
maat-store.js / maat-store.min.js             # Daylight + Obsidian-Membrane storefront Safe-DOM components (<= 6,144 B)
maat-layout-lint.js / maat-layout-lint.min.js # Runtime DOM/SVG layout & overlap auditor (8,109 B)
maat-tokens.css                               # Obsidian design token & component utility stylesheet (4,092 B)
maat-storefront.css                           # Standalone Daylight + Obsidian-Membrane storefront stylesheet (<= 4,096 B)
build_maat.py                                 # Zero-dependency deterministic ES2020 minifier & bundle verifier
maat_check.py                                 # Static security, route-parity, layout, bridge, APCA & E2E validator (MAAT-01..27)
maat_e2e/                                     # Zero-dep stdlib MAAT-21..27 analyzers, declarative E2E knockout runner & SARIF 2.1.0 CLI
maat.e2e.blindops.json                        # Reference declarative E2E & 5-way knockout contract for ops provisioning
maat_mirror.py                                # Strictly non-blocking perceptual harmony, 2D spectrum & Five-Stage Mirror
maat_forge.py                                 # Zero-dependency 5-archetype strict-CSP single-bundle app & storefront synthesizer
maat_native_gen.py                            # Maat-IR dual compiler (Web Safe-DOM + Native GLSL/WGSL SDF + C11 ABI + Android TalkBack)
examples/app-forge/                           # Bad legacy app vs. forged workspace demo & spec
examples/storefront/                          # BlindVPN Daylight storefront reference spec (blindvpn.spec.json)
examples/layout-linter/                       # Broken vs. fixed mobile inbox HTML demo & Playwright runner
examples/native-cockpit/                      # Maat-IR 64B StateAtom64 dual-backend cockpit spec
tests/                                        # Node, Python, Playwright browser, Forge, Storefront, Native-Gen & Intrinsics test suites
LICENSE / NOTICE                              # PolyForm Noncommercial License 1.0.0 & attribution notice
```

---

## Verification & Test Suite

```bash
# 1. Verify deterministic minified bundles and byte budgets
PYTHONDONTWRITEBYTECODE=1 python3 build_maat.py --check --require-node

# 2. Run MAAT-16 self-immune audit across all 9 Maat sources, bundles, and 4 forge archetypes
PYTHONDONTWRITEBYTECODE=1 python3 maat_check.py --self

# 3. Run Node.js core, kit, layout linter, and intrinsics suites
node tests/test_maat.mjs
node --test tests/test_maat_kit.mjs tests/test_maat_layout_lint.mjs tests/test_maat_intrinsics.mjs

# 4. Run all Python static rules, App Forge, Mirror, and Native-Gen suites
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -p "test_maat*.py"

# 5. Run interactive browser counterfactual demos (requires Playwright + Chromium)
PYTHONDONTWRITEBYTECODE=1 python3 examples/layout-linter/run_lint_demo.py
PYTHONDONTWRITEBYTECODE=1 python3 examples/app-forge/run_forge_demo.py
PYTHONDONTWRITEBYTECODE=1 python3 tests/test_maat_browser.py
```

---

## Acknowledgments

Special thanks and a public shoutout to the **Ripwire** team for building zero-dependency static code analysis, AST lint checks, structural clone detection, and ranked symbol mapping tooling. Ripwire's commitment to structural clarity and zero-bloat engineering helped keep Maat's runtime, component kit, minifier, app forge, native compiler, and static security gate small and auditable.

---

## License

Licensed under the PolyForm Noncommercial License 1.0.0 ([LICENSE](LICENSE) and [NOTICE](NOTICE)). Commercial use requires a separate license from Blind Labs (https://blindlabs.ai).
Copyright 2026 Blind Labs (https://blindlabs.ai).

---

## Live Blind Labs Ecosystem

- **Blind Labs Platform:** [https://blindlabs.ai/](https://blindlabs.ai/) | [Drop-In Engine](https://blindlabs.ai/dropin/) | [Managed Hosting](https://blindlabs.ai/host/) | [Engineering Blog](https://blindlabs.ai/blog/)
- **BlindVPN (Powered by Zero-Dependency Rust):** [https://blindvpn.lol/](https://blindvpn.lol/) | [Guides & Benchmarks](https://blindvpn.lol/guides/) | [Linux VPN](https://blindvpn.lol/guides/linux-vpn/) | [Post-Quantum VPN](https://blindvpn.lol/guides/post-quantum-vpn/) | [WASM Lab](https://blindvpn.lol/lab)
