#!/usr/bin/env python3
"""Unit & Counterfactual Tests for MAAT-28 (Zero-Hardcoding Ben L. Titzer IR,
In-Page Natural Ontology, Client Contract Specs, MAAT-28a..e Closure Laws,
and Live Wizard DOM Input/Action Shadow Probes).

Pure Python 3 stdlib, 100% 7-bit ASCII.
"""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict

HERE = Path(__file__).resolve().parents[1]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import maat_check  # noqa: E402
from maat_e2e.contract_ir import (  # noqa: E402
    build_contract_ir,
    check_maat_28,
    discover_contract_spec,
    extract_page_contract_spec,
    load_contract_spec,
    run_dom_action_probe,
    run_dom_input_probe,
)
from maat_e2e.contract_runner import load_e2e_spec, run_e2e_contract  # noqa: E402

USERLAND = HERE.parent
BLINDOPS = USERLAND / "blindops" / "blindops"
BLINDVPN = USERLAND / "blindvpn"
ADAPTERS = HERE / "adapters"


def _subrules(findings: list[dict[str, str]]) -> set[str]:
    return {f["subrule"] for f in findings}


class TestMaat28ContractIR(unittest.TestCase):
    def test_zero_product_hardcoding_in_public_maat_e2e_modules(self) -> None:
        forbidden = (
            "_DEFAULT_TOKEN_SEEDS",
            "bp1_",
            "bl_live_",
            "bl_test_",
            "bvml_",
            "BVPN-",
            "blindpass",
            "createEphemeralClient",
            "mountMaatOnboard",
            "showPassResult",
        )
        for mod_name in ("contract_ir.py", "ontology_spec.py", "action_probes.py", "taint_lifecycle.py"):
            src = (HERE / "maat_e2e" / mod_name).read_text("utf-8")
            for needle in forbidden:
                self.assertNotIn(needle, src, f"Public {mod_name} must not hardcode product token/symbol {needle!r}")

    def test_in_page_natural_ontology_html5_pattern_data_attrs_and_json_island(self) -> None:
        # Tier 1: Pure standard HTML5 <input pattern maxlength> requires zero JS, zero server, zero spec file
        html5_bad = (
            '<!doctype html><html><body>'
            '<input id="inpTok" type="text" maxlength="20" pattern="^tok_[0-9a-f]{32}$">'
            '</body></html>'
        )
        html5_ok = html5_bad.replace('maxlength="20"', 'maxlength="64"')
        f_h5_bad = check_maat_28(html5_bad, "page.html", [], [])
        f_h5_ok = check_maat_28(html5_ok, "page.html", [], [])
        self.assertIn("MAAT-28a", _subrules(f_h5_bad))
        self.assertTrue(any("36" in f["detail"] for f in f_h5_bad))
        self.assertEqual(f_h5_ok, [])

        # Tier 2: Natural in-page data-maat-* attributes + inert <script type="application/maat+json">
        page_bad = (
            '<!doctype html><html><head>'
            '<script type="application/maat+json">{"version":1,"tokens":[{"prefix":"acme_","min_len":48,"max_len":48,"role":"api_key"}]}</script>'
            '</head><body>'
            '<input id="inpKey" type="text" maxlength="32" data-maat-accepts="acme_">'
            '<div id="step2" hidden><div id="hiddenStatus"></div></div>'
            '<div id="step3">'
            '<button id="btnCopy" type="button" data-maat-action="copy" data-maat-feedback="#hiddenStatus">Copy</button>'
            '</div>'
            '</body></html>'
        )
        spec = extract_page_contract_spec(page_bad, "page.html")
        self.assertEqual(spec.errors, ())
        self.assertEqual(spec.tokens[0]["prefix"], "acme_")
        self.assertEqual(spec.actions[0]["button_id"], "btnCopy")

        f_page_bad = check_maat_28(page_bad, "page.html", [], [])
        self.assertIn("MAAT-28a", _subrules(f_page_bad))
        self.assertIn("MAAT-28e", _subrules(f_page_bad))

        # Verify inert application/maat+json is allowed under MAAT-14 strict CSP (is_js == False)
        scripts = maat_check.extract_scripts(page_bad)
        self.assertEqual(len(scripts), 1)
        self.assertFalse(scripts[0]["is_js"])

        # Counterfactual fix: raise maxlength + move feedback inside #step3 -> 0 findings
        page_ok = (
            '<!doctype html><html><head>'
            '<script type="application/maat+json">{"version":1,"tokens":[{"prefix":"acme_","min_len":48,"max_len":48,"role":"api_key"}]}</script>'
            '</head><body>'
            '<input id="inpKey" type="text" maxlength="64" data-maat-accepts="acme_">'
            '<div id="step3">'
            '<button id="btnCopy" type="button" data-maat-action="copy" data-maat-feedback="#visStatus">Copy</button>'
            '<div id="visStatus"></div>'
            '</div>'
            '</body></html>'
        )
        self.assertEqual(check_maat_28(page_ok, "page.html", [], []), [])

    def test_client_contract_file_interface_and_sibling_autodiscovery(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            contract = root / "maat.contract.json"
            contract.write_text(json.dumps({
                "version": 1,
                "tokens": [{"prefix": "sk_acme_", "min_len": 72, "max_len": 72, "role": "api_key"}],
                "dom_sinks": ["paintGrid"],
                "delegates": ["dispatchGrid"],
                "adapter_markers": ["AcmeClient"],
            }), encoding="utf-8")
            ui_file = root / "index.html"
            ui_file.write_text(
                '<!doctype html><html><body>'
                '<input id="inpAcme" type="text" maxlength="64" placeholder="sk_acme_...">'
                '<div id="grid"></div>'
                '</body></html>',
                encoding="utf-8",
            )
            discovered = discover_contract_spec(ui_file)
            self.assertIsNotNone(discovered)
            loaded = load_contract_spec(contract)
            self.assertEqual(loaded.errors, ())

            js_bad = [
                ("a.js", 'function loadA(){ paintGrid(el("grid"), rows); }\n'),
                ("b.js", 'function loadB(){ paintGrid(el("grid"), rows); }\n'),
                ("client.js", 'export function AcmeClient(k){ return fetch("/api?api_key=" + k); }\n'),
            ]
            f_bad = check_maat_28(ui_file.read_text("utf-8"), str(ui_file), js_bad, [], contract_spec=discovered)
            self.assertEqual(_subrules(f_bad), {"MAAT-28a", "MAAT-28c", "MAAT-28d"})

            js_ok = [
                ("a.js", 'function loadA(){ dispatchGrid(); paintGrid(el("grid"), rows); }\n'),
                ("b.js", 'function loadB(){ paintGrid(el("grid"), rows); }\n'),
                ("client.js", 'export function AcmeClient(k){ return fetch("/api", { headers: { Authorization: "Bearer " + k } }); }\n'),
            ]
            ok_html = ui_file.read_text("utf-8").replace('maxlength="64"', 'maxlength="128"')
            self.assertEqual(check_maat_28(ok_html, str(ui_file), js_ok, [], contract_spec=discovered), [])

    def test_maat28a_infers_multilang_tokens_and_catches_maxlength_truncation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rs_backend = root / "store_tokens.rs"
            rs_backend.write_text(
                'let Some(mac_hex) = clean.strip_prefix("tok1_") else { return Err("bad"); };\n'
                'if mac_hex.len() != 64 { return Err("bad"); }\n',
                encoding="utf-8",
            )
            bad_html = (
                '<!doctype html><html><body>'
                '<label for="inpKey">Pass Key (tok1_...)</label>'
                '<input id="inpKey" type="text" maxlength="64" placeholder="1234-..., tok1_...">'
                '<label for="inpDrop">API key</label>'
                '<input id="inpDrop" type="text" maxlength="64" placeholder="sk_live_...">'
                '</body></html>'
            )
            good_html = bad_html.replace('maxlength="64"', 'maxlength="160"')
            js_dropin = [("onboard.js", 'const KEY_RE = /^sk_live_[0-9a-f]{64}$/;\n')]

            f_bad = check_maat_28(bad_html, "index.html", js_dropin, [rs_backend])
            f_good = check_maat_28(good_html, "index.html", js_dropin, [rs_backend])
            self.assertEqual(len(f_good), 0, f"Clean HTML had unexpected findings: {f_good}")
            self.assertIn("MAAT-28a", _subrules(f_bad))
            self.assertGreaterEqual(len(f_bad), 2)
            self.assertTrue(any("69" in f["detail"] for f in f_bad))
            self.assertTrue(any("72" in f["detail"] for f in f_bad))

            # Catches maxlength=64 even when placeholder omits prefix but JS binds it to #inpKey
            stealth_html = (
                '<!doctype html><html><body>'
                '<input id="inpKey" type="text" maxlength="64" placeholder="Account or Code">'
                '</body></html>'
            )
            js_bound = [("share.js", 'const el = $("inpKey"); const ok = raw.startsWith("tok1_");\n')]
            f_stealth = check_maat_28(stealth_html, "index.html", js_bound, [rs_backend])
            self.assertIn("MAAT-28a", _subrules(f_stealth))

    def test_maat28b_producer_consumer_closure_catches_unaccepted_token_and_missing_hash(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            prod = root / "issuer.py"
            prod.write_text(
                'def msg(code):\n'
                '    return "Activation Key (tok1_...): " + code + "\\nhttps://example.test/#activate"\n',
                encoding="utf-8",
            )
            cons_html_bad = root / "consumer.html"
            cons_html_bad.write_text('<!doctype html><html><body><input id="inp" maxlength="160"></body></html>', encoding="utf-8")
            cons_js_bad = root / "consumer.js"
            cons_js_bad.write_text('export function classify(v){ return v.includes("@") ? "email" : "invalid"; }\n', encoding="utf-8")

            f_bad = check_maat_28("<html></html>", "ops.html", [], [prod], consumer_files=[cons_html_bad, cons_js_bad])
            self.assertIn("MAAT-28b", _subrules(f_bad))
            self.assertGreaterEqual(len(f_bad), 2)

            cons_js_ok = root / "consumer_ok.js"
            cons_js_ok.write_text(
                'if (location.hash === "#activate") openModal();\n'
                'export function classify(v){ return v.startsWith("tok1_") ? "pass" : "invalid"; }\n',
                encoding="utf-8",
            )
            f_ok = check_maat_28("<html></html>", "ops.html", [], [prod], consumer_files=[cons_html_bad, cons_js_ok])
            self.assertEqual(len(f_ok), 0, f"Closed producer->consumer should have 0 findings: {f_ok}")

    def test_maat28c_single_writer_dom_ownership_tables_and_replace_children(self) -> None:
        js_conflict = [
            ("views.js", 'function loadA(){ renderTable(el("listBox"), ["ID"], rows); }\n'),
            ("other.js", 'function loadB(){ el("listBox").replaceChildren(node); }\n'),
        ]
        f_bad = check_maat_28("<html><div id='listBox'></div></html>", "ui.html", js_conflict, [])
        self.assertIn("MAAT-28c", _subrules(f_bad))

        js_delegated = [
            ("views.js", 'function loadA(){ if (state.tabLoaders.list) { state.tabLoaders.list(); return; } renderTable(el("listBox"), [], []); }\n'),
            ("other.js", 'function loadB(){ el("listBox").replaceChildren(node); }\n'),
        ]
        f_ok = check_maat_28("<html><div id='listBox'></div></html>", "ui.html", js_delegated, [])
        self.assertEqual(len(f_ok), 0, f"Delegated single-writer should have 0 findings: {f_ok}")

    def test_maat28d_client_adapters_real_clean_and_mutated_counterfactuals(self) -> None:
        real_adapters = sorted(ADAPTERS.glob("maat-akasha-*.js"))
        self.assertGreaterEqual(len(real_adapters), 3)
        f_real = check_maat_28("<html></html>", "dropin.html", [], [], adapter_files=real_adapters)
        self.assertEqual(len(f_real), 0, f"Real drop-in adapters should pass MAAT-28d: {f_real}")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bad_adap = root / "bad_adapter.js"
            bad_adap.write_text(
                'function createClient(token){\n'
                '  const ws = new WebSocket("wss://example.test/ws?api_key=" + token);\n'
                '  async function query(){ const res = await fetch("/api/v1/sql"); if (!res.ok) return []; return res.json(); }\n'
                '  return { query, ws };\n'
                '}\n',
                encoding="utf-8",
            )
            f_bad = check_maat_28("<html></html>", "dropin.html", [], [], adapter_files=[bad_adap])
            self.assertEqual(len(f_bad), 3, f"Expected all 3 MAAT-28d defects, got: {f_bad}")
            self.assertEqual(_subrules(f_bad), {"MAAT-28d"})

    def test_maat28e_catches_phantom_lookup_and_hidden_scope_copy_feedback(self) -> None:
        html = (
            '<!doctype html><html><body>'
            '<div id="step2" hidden><div id="verifyStatus"></div></div>'
            '<div id="step3" hidden>'
            '  <span id="activeVal">tok_1234</span>'
            '  <button type="button" id="btnCopyVal">Copy</button>'
            '  <div id="step3Status"></div>'
            '  <details id="adv"><summary>Advanced</summary><div id="advStatus"></div></details>'
            '</div>'
            '</body></html>'
        )
        broken_js = [(
            "ctrl.js",
            'async function copyToClip(t, el, m){ try { await navigator.clipboard.writeText(t); if (el) el.textContent = m; } catch {} }\n'
            'export function mount(){\n'
            '  const ids = ["verifyStatus", "activeVal", "btnCopyVal"];\n'
            '  const ui = Object.fromEntries(ids.map((id) => [id, document.getElementById(id)]));\n'
            '  if (ui.btnCopyVal) ui.btnCopyVal.addEventListener("click", () => {\n'
            '    copyToClip(ui.activeVal.textContent, ui.advStatus || ui.verifyStatus, "Copied.");\n'
            '  });\n'
            '}\n',
        )]
        f_bad = check_maat_28(html, "index.html", broken_js, [])
        self.assertIn("MAAT-28e", _subrules(f_bad))
        self.assertTrue(any("phantom lookup" in f["detail"] for f in f_bad), f_bad)
        self.assertTrue(any("zero visible feedback" in f["detail"] for f in f_bad), f_bad)

        # Even if advStatus is added to ids, it is inside collapsed <details #adv> -> still caught!
        collapsed_js = [(
            "ctrl.js",
            'async function copyToClip(t, el, m){ try { await navigator.clipboard.writeText(t); if (el) el.textContent = m; } catch {} }\n'
            'export function mount(){\n'
            '  const ids = ["advStatus", "activeVal", "btnCopyVal"];\n'
            '  const ui = Object.fromEntries(ids.map((id) => [id, document.getElementById(id)]));\n'
            '  if (ui.btnCopyVal) ui.btnCopyVal.addEventListener("click", () => {\n'
            '    copyToClip(ui.activeVal.textContent, ui.advStatus, "Copied.");\n'
            '  });\n'
            '}\n',
        )]
        f_det = check_maat_28(html, "index.html", collapsed_js, [])
        self.assertIn("MAAT-28e", _subrules(f_det))
        self.assertTrue(any("collapsed <details" in f["detail"] for f in f_det), f_det)

        # Fixed: visible #step3Status in same scope + button flash -> 0 findings!
        fixed_js = [(
            "ctrl.js",
            'async function copyToClip(t, el, m, btn){ try { await navigator.clipboard.writeText(t); if (el) el.textContent = m; if (btn) btn.textContent = "Copied!"; } catch {} }\n'
            'export function mount(){\n'
            '  const ids = ["step3Status", "activeVal", "btnCopyVal"];\n'
            '  const ui = Object.fromEntries(ids.map((id) => [id, document.getElementById(id)]));\n'
            '  if (ui.btnCopyVal) ui.btnCopyVal.addEventListener("click", () => {\n'
            '    copyToClip(ui.activeVal.textContent, ui.step3Status, "Copied.", ui.btnCopyVal);\n'
            '  });\n'
            '}\n',
        )]
        self.assertEqual(check_maat_28(html, "index.html", fixed_js, []), [])

    def test_live_wizard_dom_input_and_action_probes_and_truncated_knockout(self) -> None:
        live_pass = "bp1_" + "24d39963b3deef1374a4c1be994138ba16eb95803b8c9a1b2c3d4e5f6a7b8c9d"
        vpn_html = BLINDVPN / "web_vpn" / "index.html"
        vpn_share_js = BLINDVPN / "web_vpn" / "account_share_ui.js"
        vpn_refund_js = BLINDVPN / "web_vpn" / "refund_ui.js"
        if not (vpn_html.is_file() and vpn_share_js.is_file() and vpn_refund_js.is_file()):
            self.skipTest("storefront web_vpn fixtures not present")

        # 1) Real storefront HTML + JS passes dom_input_check
        ok_real, detail_real = run_dom_input_probe(
            {
                "html_file": str(vpn_html),
                "input_id": "inpAccountNumber",
                "assert_truncated_rejected": True,
                "js_classifier": {"file": str(vpn_share_js), "fn": "classifySmartInput", "expect_kind": "blindpass"},
            },
            live_pass,
            HERE,
        )
        self.assertTrue(ok_real, f"Real storefront failed input shadow probe: {detail_real}")

        # 2) Real storefront Step 3 Copy button passes live Wizard dom_action_check + clipboard-reject knockout
        ok_act, detail_act = run_dom_action_probe(
            {
                "html_file": str(vpn_html),
                "button_id": "btnCopyActiveAccount",
                "module_file": str(vpn_refund_js),
                "mount_fn": "createCryptoCheckoutController",
                "unhide_ids": ["offerModal", "checkoutStep3", "blindPassActiveBox"],
                "seed_text": {
                    "activeAccountNumber": "Active Pass (30d left)",
                    "activeBlindPassToken": live_pass,
                },
                "expect_clipboard": live_pass,
                "assert_visible_feedback": True,
                "assert_fallback_on_reject": True,
            },
            HERE,
        )
        self.assertTrue(ok_act, f"Real storefront Copy button failed Wizard dom_action_check: {detail_act}")

        # 3) Counterfactual: reverting Step 3 Copy feedback to hidden #cryptoVerifyStatus fails Wizard probe!
        with tempfile.TemporaryDirectory() as td:
            broken_mod = Path(td) / "broken_copy.js"
            broken_mod.write_text(
                'export function createCryptoCheckoutController(){\n'
                '  const b = document.getElementById("btnCopyActiveAccount");\n'
                '  const h = document.getElementById("cryptoVerifyStatus");\n'
                '  const t = document.getElementById("activeBlindPassToken");\n'
                '  if (b) b.addEventListener("click", async () => {\n'
                '    try { await navigator.clipboard.writeText(t.textContent); if (h) h.textContent = "Copied."; } catch {}\n'
                '  });\n'
                '}\n',
                encoding="utf-8",
            )
            ok_broken_act, detail_broken_act = run_dom_action_probe(
                {
                    "html_file": str(vpn_html),
                    "button_id": "btnCopyActiveAccount",
                    "module_file": str(broken_mod),
                    "mount_fn": "createCryptoCheckoutController",
                    "unhide_ids": ["offerModal", "checkoutStep3", "blindPassActiveBox"],
                    "seed_text": {"activeBlindPassToken": live_pass},
                    "expect_clipboard": live_pass,
                },
                HERE,
            )
            self.assertFalse(ok_broken_act)
            self.assertIn("ZERO visible feedback", detail_broken_act)

        # 4) Live 2-server cross-app contract with dom_input_check + dom_action_check + truncated_token knockout
        state = {"revoked": False, "accept_truncated_bug": False}

        class _CrossAppHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _send(self, code: int, obj: Dict[str, Any]) -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self) -> None:
                ln = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(ln).decode("utf-8") or "{}") if ln else {}
                if self.path == "/api/v1/free-passes":
                    if self.headers.get("X-Ops-Local-Key") != "secret-tok":
                        self._send(401, {"ok": False})
                        return
                    self._send(200, {"ok": True, "order_id": "bvpn_op_test1234", "one_time_code": live_pass, "ref_code": "partner1"})
                    return
                if self.path == "/vpn/api/account/lookup":
                    tok = str(body.get("blindpass") or "")
                    if state["accept_truncated_bug"] and tok.startswith("bp1_"):
                        self._send(200, {"ok": True, "active": True, "auth_kind": "blindpass", "ref_code": "partner1"})
                        return
                    if tok == live_pass and not state["revoked"]:
                        self._send(200, {"ok": True, "active": True, "auth_kind": "blindpass", "ref_code": "partner1"})
                    else:
                        self._send(401, {"ok": False, "error": "invalid_pass"})
                    return
                self._send(404, {"ok": False})

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _CrossAppHandler)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            spec_obj = {
                "version": 1,
                "name": "cross_app_test",
                "auth_header": "X-Ops-Local-Key",
                "variables": {"ref_handle": "partner1"},
                "steps": [
                    {
                        "id": "mint",
                        "method": "POST",
                        "path": "/api/v1/free-passes",
                        "body": {"plan": "monthly"},
                        "expect_status": [200],
                        "capture": {"code": "one_time_code"},
                    },
                    {
                        "id": "dom_check",
                        "kind": "dom_input_check",
                        "html_file": str(vpn_html),
                        "input_id": "inpAccountNumber",
                        "token": "{{code}}",
                        "js_classifier": {"file": str(vpn_share_js), "fn": "classifySmartInput", "expect_kind": "blindpass"},
                    },
                    {
                        "id": "copy_check",
                        "kind": "dom_action_check",
                        "html_file": str(vpn_html),
                        "button_id": "btnCopyActiveAccount",
                        "module_file": str(vpn_refund_js),
                        "mount_fn": "createCryptoCheckoutController",
                        "unhide_ids": ["offerModal", "checkoutStep3", "blindPassActiveBox"],
                        "seed_text": {"activeAccountNumber": "Active Pass (30d left)", "activeBlindPassToken": "{{code}}"},
                        "expect_clipboard": "{{code}}",
                    },
                    {
                        "id": "redeem",
                        "target": "consumer",
                        "method": "POST",
                        "path": "/vpn/api/account/lookup",
                        "mutating": False,
                        "body": {"blindpass": "{{code}}"},
                        "expect_status": [200],
                        "expect_json": {"ok": True, "active": True, "ref_code": "partner1"},
                    },
                ],
                "knockouts": {
                    "auth_missing": True,
                    "truncated_token": [
                        {
                            "token_var": "code",
                            "truncate_to": 64,
                            "probe_step": {
                                "target": "consumer",
                                "method": "POST",
                                "path": "/vpn/api/account/lookup",
                                "body": {"blindpass": "{{code}}"},
                            },
                            "expect_status": [401],
                        }
                    ],
                },
            }
            with tempfile.TemporaryDirectory() as td:
                sp = Path(td) / "cross.e2e.json"
                sp.write_text(json.dumps(spec_obj), encoding="utf-8")
                loaded = load_e2e_spec(sp)
                url = f"http://127.0.0.1:{port}"
                rep_ok = run_e2e_contract(loaded, url, auth_token="secret-tok", consumer_url=url, run_knockouts=True)
                self.assertTrue(rep_ok["ok"], f"Clean cross-app contract failed: {rep_ok}")
                state["accept_truncated_bug"] = True
                rep_bug = run_e2e_contract(loaded, url, auth_token="secret-tok", consumer_url=url, run_knockouts=True)
                self.assertFalse(rep_bug["ok"])
                self.assertTrue(any(f["subrule"] == "knockout:truncated_token" for f in rep_bug["findings"]))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_real_specs_validate_and_pure_source_inference_on_real_apps(self) -> None:
        s1 = load_e2e_spec(HERE / "maat.e2e.blindops.json")
        s2 = load_e2e_spec(HERE / "maat.e2e.dropin.json")
        self.assertIn("truncated_token", s1["knockouts"])
        self.assertIn("truncated_token", s2["knockouts"])
        if (BLINDOPS / "console_html.py").is_file() and (BLINDVPN / "web_vpn" / "index.html").is_file():
            ir = build_contract_ir(
                (BLINDVPN / "web_vpn" / "index.html").read_text("utf-8"),
                str(BLINDVPN / "web_vpn" / "index.html"),
                [(str(BLINDVPN / "web_vpn" / "account_share_ui.js"), (BLINDVPN / "web_vpn" / "account_share_ui.js").read_text("utf-8"))],
                [BLINDOPS / "lifecycle.py", BLINDVPN / "src" / "payments" / "store_refunds.rs"],
                consumer_files=[
                    BLINDVPN / "web_vpn" / "index.html",
                    BLINDVPN / "web_vpn" / "account_share_ui.js",
                    BLINDVPN / "web_vpn" / "checkout_ui.js",
                    BLINDVPN / "src" / "payments" / "store_accounts.rs",
                ],
            )
            # Inferred purely from source (zero hardcoded seeds!)
            self.assertEqual(ir.tokens["bp1_"].max_len, 68)
            self.assertEqual(ir.tokens["BVPN-"].max_len, 14)


if __name__ == "__main__":
    unittest.main()
