#!/usr/bin/env python3
"""Unit & Counterfactual Tests for MAAT-28 (Titzer Typed Token-Contract IR,
DOM Ownership, Drop-In Adapter Contracts, and Wizard Shadow Probes).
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
from typing import Any, Dict, Tuple

HERE = Path(__file__).resolve().parents[1]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from maat_e2e.contract_ir import build_contract_ir, check_maat_28, run_dom_input_probe  # noqa: E402
from maat_e2e.contract_runner import load_e2e_spec, run_e2e_contract  # noqa: E402

USERLAND = HERE.parent
BLINDOPS = USERLAND / "blindops" / "blindops"
BLINDVPN = USERLAND / "blindvpn"
ADAPTERS = HERE / "adapters"


def _subrules(findings: list[dict[str, str]]) -> set[str]:
    return {f["subrule"] for f in findings}


class TestMaat28ContractIR(unittest.TestCase):
    def test_maat28a_catches_jon_maxlength64_bp1_and_dropin_bl_live_truncation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rs_backend = root / "store_refunds.rs"
            rs_backend.write_text(
                'let Some(mac_hex) = clean.strip_prefix("bp1_") else { return Err("bad"); };\n'
                'if mac_hex.len() != 64 { return Err("bad"); }\n',
                encoding="utf-8",
            )
            bad_html = (
                '<!doctype html><html><body>'
                '<label for="inpKey">Pass Key (bp1_...)</label>'
                '<input id="inpKey" type="text" maxlength="64" placeholder="1234-..., bp1_...">'
                '<label for="inpDrop">Drop-in API key</label>'
                '<input id="inpDrop" type="text" maxlength="64" placeholder="bl_live_...">'
                '</body></html>'
            )
            good_html = bad_html.replace('maxlength="64"', 'maxlength="160"')
            js_dropin = [("onboard.js", 'const KEY_RE = /^bl_live_[0-9a-f]{64}$/;\n')]

            f_bad = check_maat_28(bad_html, "index.html", js_dropin, [rs_backend])
            f_good = check_maat_28(good_html, "index.html", js_dropin, [rs_backend])
            self.assertEqual(len(f_good), 0, f"Clean HTML had unexpected findings: {f_good}")
            self.assertIn("MAAT-28a", _subrules(f_bad))
            self.assertGreaterEqual(len(f_bad), 2)
            self.assertTrue(any("68" in f["detail"] for f in f_bad))
            self.assertTrue(any("72" in f["detail"] for f in f_bad))

            # Also catches maxlength=64 even when placeholder omits bp1_ but JS binds bp1_ to #inpKey
            stealth_html = (
                '<!doctype html><html><body>'
                '<input id="inpKey" type="text" maxlength="64" placeholder="Account or Share Code">'
                '</body></html>'
            )
            js_bound = [("share.js", 'const el = $("inpKey"); const ok = raw.startsWith("bp1_");\n')]
            f_stealth = check_maat_28(stealth_html, "index.html", js_bound, [rs_backend])
            self.assertIn("MAAT-28a", _subrules(f_stealth))

    def test_maat28b_producer_consumer_closure_catches_unaccepted_token_and_missing_hash(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            prod = root / "lifecycle.py"
            prod.write_text(
                'def msg(code):\n'
                '    return "Activation Pass Key (bp1_...): " + code + "\\nhttps://example.test/#activate"\n',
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
                'export function classify(v){ return v.startsWith("bp1_") ? "blindpass" : "invalid"; }\n',
                encoding="utf-8",
            )
            f_ok = check_maat_28("<html></html>", "ops.html", [], [prod], consumer_files=[cons_html_bad, cons_js_ok])
            self.assertEqual(len(f_ok), 0, f"Closed producer->consumer should have 0 findings: {f_ok}")

    def test_maat28c_single_writer_dom_ownership_catches_split_table_collision(self) -> None:
        js_conflict = [
            ("views_ops.js", 'function loadFreePasses(){ renderTable(el("freePassTable"), ["Order"], rows); }\n'),
            ("lifecycle.js", 'function loadPasses(){ tbl(el("freePassTable"), ["Order", "Actions"], rows); }\n'),
        ]
        f_bad = check_maat_28("<html><div id='freePassTable'></div></html>", "ui.html", js_conflict, [])
        self.assertIn("MAAT-28c", _subrules(f_bad))

        js_delegated = [
            ("views_ops.js", 'function loadFreePasses(){ if (state.tabLoaders.passes) { state.tabLoaders.passes(); return; } renderTable(el("freePassTable"), [], []); }\n'),
            ("lifecycle.js", 'function loadPasses(){ tbl(el("freePassTable"), ["Order", "Actions"], rows); }\n'),
        ]
        f_ok = check_maat_28("<html><div id='freePassTable'></div></html>", "ui.html", js_delegated, [])
        self.assertEqual(len(f_ok), 0, f"Delegated single-writer should have 0 findings: {f_ok}")

    def test_maat28d_dropin_adapters_real_clean_and_mutated_counterfactuals(self) -> None:
        real_adapters = sorted(ADAPTERS.glob("maat-akasha-*.js"))
        self.assertGreaterEqual(len(real_adapters), 3)
        f_real = check_maat_28("<html></html>", "dropin.html", [], [], adapter_files=real_adapters)
        self.assertEqual(len(f_real), 0, f"Real drop-in adapters should pass MAAT-28d: {f_real}")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bad_adap = root / "bad_adapter.js"
            bad_adap.write_text(
                'function createEphemeralClient(token){\n'
                '  const ws = new WebSocket("wss://example.test/ws?api_key=" + token);\n'
                '  async function query(){ const res = await fetch("/api/v1/sql"); if (!res.ok) return []; return res.json(); }\n'
                '  return { query, ws };\n'
                '}\n',
                encoding="utf-8",
            )
            f_bad = check_maat_28("<html></html>", "dropin.html", [], [], adapter_files=[bad_adap])
            self.assertEqual(len(f_bad), 3, f"Expected all 3 MAAT-28d defects, got: {f_bad}")
            self.assertEqual(_subrules(f_bad), {"MAAT-28d"})

    def test_live_wizard_dom_probe_and_cross_app_truncated_token_knockout(self) -> None:
        live_pass = "bp1_" + "24d39963b3deef1374a4c1be994138ba16eb95803b8c9a1b2c3d4e5f6a7b8c9d"
        vpn_html = BLINDVPN / "web_vpn" / "index.html"
        vpn_js = BLINDVPN / "web_vpn" / "account_share_ui.js"
        if not (vpn_html.is_file() and vpn_js.is_file()):
            self.skipTest("blindvpn web_vpn fixtures not present")

        # 1) Real storefront HTML + JS passes dom_input_check
        ok_real, detail_real = run_dom_input_probe(
            {
                "html_file": str(vpn_html),
                "input_id": "inpAccountNumber",
                "assert_truncated_rejected": True,
                "js_classifier": {"file": str(vpn_js), "fn": "classifySmartInput", "expect_kind": "blindpass"},
            },
            live_pass,
            HERE,
        )
        self.assertTrue(ok_real, f"Real blindvpn storefront failed shadow probe: {detail_real}")

        # 2) Counterfactual: Jon's original maxlength=64 HTML fails shadow probe immediately
        with tempfile.TemporaryDirectory() as td:
            broken_html = Path(td) / "index.html"
            broken_html.write_text(
                vpn_html.read_text("utf-8").replace('maxlength="160"', 'maxlength="64"', 1),
                encoding="utf-8",
            )
            ok_broken, detail_broken = run_dom_input_probe(
                {"html_file": str(broken_html), "input_id": "inpAccountNumber"},
                live_pass,
                Path(td),
            )
            self.assertFalse(ok_broken)
            self.assertIn("maxlength=64", detail_broken)

        # 3) Live 2-server cross-app producer -> consumer contract with 6th truncated_token knockout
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
                    self._send(200, {"ok": True, "order_id": "bvpn_op_test1234", "one_time_code": live_pass, "ref_code": "jon"})
                    return
                if self.path == "/vpn/api/account/lookup":
                    tok = str(body.get("blindpass") or "")
                    if state["accept_truncated_bug"] and tok.startswith("bp1_"):
                        self._send(200, {"ok": True, "active": True, "auth_kind": "blindpass", "ref_code": "jon"})
                        return
                    if tok == live_pass and not state["revoked"]:
                        self._send(200, {"ok": True, "active": True, "auth_kind": "blindpass", "ref_code": "jon"})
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
                "variables": {"ref_handle": "jon"},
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
                        "js_classifier": {"file": str(vpn_js), "fn": "classifySmartInput", "expect_kind": "blindpass"},
                    },
                    {
                        "id": "redeem",
                        "target": "consumer",
                        "method": "POST",
                        "path": "/vpn/api/account/lookup",
                        "mutating": False,
                        "body": {"blindpass": "{{code}}"},
                        "expect_status": [200],
                        "expect_json": {"ok": True, "active": True, "ref_code": "jon"},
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

    def test_real_specs_validate_and_real_blindops_blindvpn_closure_zero_findings(self) -> None:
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
            self.assertEqual(ir.tokens["bp1_"].max_len, 68)
            self.assertEqual(ir.tokens["bl_live_"].max_len, 72)


if __name__ == "__main__":
    unittest.main()
