"""Unit, Polyglot Parity, Performance & Counterfactual Mutation Tests for MAAT-21."""

from __future__ import annotations

import glob
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from maat_e2e.wire_parity import check_maat_21, extract_polyglot_routes

USERLAND_ROOT = ROOT.parent
OPS_DIR = USERLAND_ROOT / "blindops" / "blindops"
VPN_SRC = USERLAND_ROOT / "blindvpn" / "src"

_FORBIDDEN_SINKS = (
    "inner" + "HTML",
    "outer" + "HTML",
    "insertAdjacent" + "HTML",
    "document." + "write",
    "document." + "writeln",
)
_CLAMP_NEEDLE = "." + "cl" + "amp("


def _assert_finding_schema(tc: unittest.TestCase, findings: list) -> None:
    required = ("rule", "subrule", "detail", "suggested_fix", "file", "line")
    for item in findings:
        tc.assertEqual(set(item.keys()), set(required))
        tc.assertEqual(item["rule"], "MAAT-21")
        tc.assertIn(item["subrule"], ("MAAT-21a", "MAAT-21b", "MAAT-21c", "MAAT-21d"))
        for key in required:
            tc.assertIsInstance(item[key], str)
        tc.assertTrue(item["detail"])
        tc.assertTrue(item["line"].isdigit() and int(item["line"]) >= 1)


class TestMaat21WireParity(unittest.TestCase):
    def test_module_hygiene_and_tissue_budget(self) -> None:
        for mod_name in ("wire_extractors.py", "wire_parity.py"):
            p = ROOT / "maat_e2e" / mod_name
            raw = p.read_bytes()
            self.assertLess(len(raw), 36000, f"{mod_name} exceeded 36 KB budget: {len(raw)}")
            self.assertLess(len(raw), 40960, f"{mod_name} exceeded 40 KiB tissue ceiling: {len(raw)}")
            self.assertEqual(max(raw) <= 127, True, f"{mod_name} contains non-ASCII")
            txt = raw.decode("ascii")
            self.assertNotIn(_CLAMP_NEEDLE, txt)
            for sink in _FORBIDDEN_SINKS:
                self.assertNotIn(sink, txt)
            self.assertNotRegex(txt, r"\bBlind[A-Z]\w*")

    def test_real_production_corpus_zero_fp_and_latency(self) -> None:
        if not OPS_DIR.is_dir() or not VPN_SRC.is_dir():
            self.skipTest("blindops/blindvpn production fixtures not present")
        js_paths = sorted(glob.glob(str(OPS_DIR / "static" / "**" / "*.js"), recursive=True))
        frontend_js = [(p, Path(p).read_text("utf-8")) for p in js_paths]
        server_files = [
            OPS_DIR / "console_html.py",
            OPS_DIR / "server.py",
            OPS_DIR / "lifecycle.py",
        ]
        upstream_files = [
            VPN_SRC / "payments" / "store_partners.rs",
            VPN_SRC / "payments" / "store_ops.rs",
            VPN_SRC / "payments" / "store_webhooks.rs",
            VPN_SRC / "whitelabel" / "verify.rs",
        ]
        t0 = time.perf_counter()
        findings = check_maat_21(frontend_js, server_files, upstream_files)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self.assertEqual(findings, [], f"Unexpected MAAT-21 FPs: {findings}")
        self.assertLess(elapsed_ms, 200.0, f"MAAT-21 exceeded 200 ms budget: {elapsed_ms:.2f} ms")

        with_gateway = upstream_files + [
            VPN_SRC / "live_gateway" / "routes.rs",
            VPN_SRC / "live_gateway" / "billing.rs",
        ]
        findings_gw = check_maat_21(frontend_js, server_files, with_gateway)
        self.assertEqual(findings_gw, [], f"Unexpected MAAT-21 FPs with gateway: {findings_gw}")

    def test_real_production_mutated_counterfactual(self) -> None:
        if not OPS_DIR.is_dir() or not VPN_SRC.is_dir():
            self.skipTest("blindops/blindvpn production fixtures not present")
        js_paths = sorted(glob.glob(str(OPS_DIR / "static" / "**" / "*.js"), recursive=True))
        frontend_js = [(p, Path(p).read_text("utf-8")) for p in js_paths]
        srv_text = (OPS_DIR / "server.py").read_text("utf-8")
        sp_text = (VPN_SRC / "payments" / "store_partners.rs").read_text("utf-8")
        vr_text = (VPN_SRC / "whitelabel" / "verify.rs").read_text("utf-8")

        old_call = (
            '            up_status, _up = self.collector.post_json("blindvpn", "/vpn/api/ops/partners", {\n'
            '                "entity": "partner",\n'
            '                "partner_id": rec.partner_id,\n'
            '                "slug": rec.slug,\n'
            '                "brand_name": rec.wordmark,\n'
            '                "wordmark": rec.wordmark,\n'
            '                "accent_hex": rec.accent_hex,\n'
            '                "default_ref": rec.slug,\n'
            '                "partner_bps": rec.commission_bps,\n'
            '                "commission_bps": rec.commission_bps,\n'
            '                "payout_rail": rec.payout_rail,\n'
            '                "payout_address": rec.payout_address,\n'
            '                "active": True,\n'
            '                "public_manifest": manifest,\n'
            '                "partner_record": rec_dict,\n'
            '            })'
        )
        new_call = (
            '            up_status, _up = self.collector.post_json("blindvpn", "/vpn/api/ops/partners", {\n'
            '                "entity": "partner",\n'
            '                "payout_rail": "base",\n'
            '                "partner_record": {"partner_id": rec.partner_id, "brand_name": rec.wordmark},\n'
            '            })'
        )
        self.assertIn(old_call, srv_text)

        old_rail_fn = (
            'pub fn is_valid_payout_rail(rail: &str) -> bool {\n'
            '    matches!(\n'
            '        rail,\n'
            '        "base_usdc"\n'
            '            | "solana_usdc"'
        )
        self.assertIn(old_rail_fn, vr_text)

        with tempfile.TemporaryDirectory() as td:
            tp = Path(td)
            mut_srv = tp / "server.py"
            mut_srv.write_text(srv_text.replace(old_call, new_call), encoding="utf-8")

            mut_sp = tp / "store_partners.rs"
            mut_sp.write_text(
                sp_text.replace('root.get("partner_record").unwrap_or(&root)', "&root"),
                encoding="utf-8",
            )

            mut_vr = tp / "verify.rs"
            start_idx = vr_text.index("pub fn is_valid_payout_rail")
            end_idx = vr_text.index("\npub fn is_valid_payout_address", start_idx)
            mut_vr.write_text(
                vr_text[:start_idx]
                + 'pub fn is_valid_payout_rail(rail: &str) -> bool {\n    matches!(rail, "base_usdc" | "solana_usdc")\n}\n'
                + vr_text[end_idx:],
                encoding="utf-8",
            )

            findings = check_maat_21(
                frontend_js,
                [OPS_DIR / "console_html.py", mut_srv, OPS_DIR / "lifecycle.py"],
                [
                    VPN_SRC / "live_gateway" / "routes.rs",
                    VPN_SRC / "live_gateway" / "billing.rs",
                    mut_sp,
                    VPN_SRC / "payments" / "store_ops.rs",
                    VPN_SRC / "payments" / "store_webhooks.rs",
                    mut_vr,
                ],
            )
            _assert_finding_schema(self, findings)
            subs = {f["subrule"] for f in findings}
            self.assertIn("MAAT-21a", subs)
            self.assertIn("MAAT-21c", subs)

    def test_maat21a_nested_trap_and_top_level_counterfactual(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td)
            srv_py = tp / "api.py"
            srv_py.write_text(
                "from fastapi import FastAPI\n"
                "app = FastAPI()\n"
                "@app.post('/api/v1/partners')\n"
                "async def upsert_partner(body: dict):\n"
                "    pid = body.get('partner_id')\n"
                "    name = body.get('brand_name')\n"
                "    if not pid:\n"
                "        return {'ok': False}\n"
                "    return {'ok': True, 'partner_id': pid, 'brand_name': name}\n",
                encoding="utf-8",
            )
            clean_js = [(
                "ui.js",
                "fetch('/api/v1/partners', {\n"
                "  method: 'POST',\n"
                "  body: JSON.stringify({ partner_id: 'p1', brand_name: 'Acme' })\n"
                "});\n",
            )]
            self.assertEqual(check_maat_21(clean_js, [srv_py]), [])

            trapped_js = [(
                "ui.js",
                "fetch('/api/v1/partners', {\n"
                "  method: 'POST',\n"
                "  body: JSON.stringify({ partner_record: { partner_id: 'p1', brand_name: 'Acme' } })\n"
                "});\n",
            )]
            findings = check_maat_21(trapped_js, [srv_py])
            _assert_finding_schema(self, findings)
            self.assertTrue(any(f["subrule"] == "MAAT-21a" for f in findings))

            # Express receiver with top-level destructuring also flips 0 -> >=1
            srv_js = tp / "express_srv.js"
            srv_js.write_text(
                "app.post('/api/v1/partners', function (req, res) {\n"
                "  const { partner_id, brand_name } = req.body;\n"
                "  if (!partner_id) { return res.status(400).json({ ok: false }); }\n"
                "  res.json({ ok: true });\n"
                "});\n",
                encoding="utf-8",
            )
            self.assertEqual(check_maat_21(clean_js, [srv_js]), [])
            findings_js = check_maat_21(trapped_js, [srv_js])
            _assert_finding_schema(self, findings_js)
            self.assertTrue(any(f["subrule"] == "MAAT-21a" for f in findings_js))

    def test_maat21b_phantom_read_and_dynamic_passthrough(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td)
            srv_lit = tp / "srv_lit.py"
            srv_lit.write_text(
                "from fastapi import FastAPI\n"
                "app = FastAPI()\n"
                "@app.get('/api/v1/item')\n"
                "def get_item():\n"
                "    return {'ok': True, 'item_id': 'x1'}\n",
                encoding="utf-8",
            )
            clean_js = [(
                "app.js",
                "apiGet('/api/v1/item').then(function (res) {\n"
                "  console.log(res.data.item_id);\n"
                "});\n",
            )]
            self.assertEqual(check_maat_21(clean_js, [srv_lit]), [])

            phantom_js = [(
                "app.js",
                "apiGet('/api/v1/item').then(function (res) {\n"
                "  console.log(res.data.ghost_field);\n"
                "});\n",
            )]
            findings = check_maat_21(phantom_js, [srv_lit])
            _assert_finding_schema(self, findings)
            self.assertEqual([f["subrule"] for f in findings], ["MAAT-21b"])
            self.assertIn("ghost_field", findings[0]["detail"])

            # Dynamic **rec pass-through stays strictly 0 findings even with ghost_field read
            srv_dyn = tp / "srv_dyn.py"
            srv_dyn.write_text(
                "from fastapi import FastAPI\n"
                "app = FastAPI()\n"
                "@app.get('/api/v1/item')\n"
                "def get_item():\n"
                "    rec = fetch_dynamic()\n"
                "    return {'ok': True, **rec}\n",
                encoding="utf-8",
            )
            self.assertEqual(check_maat_21(phantom_js, [srv_dyn]), [])

            # Express ...spread passthrough also stays strictly 0
            srv_js_dyn = tp / "srv_dyn.js"
            srv_js_dyn.write_text(
                "app.get('/api/v1/item', function (req, res) {\n"
                "  const rec = loadRec();\n"
                "  res.json({ ok: true, ...rec });\n"
                "});\n",
                encoding="utf-8",
            )
            self.assertEqual(check_maat_21(phantom_js, [srv_js_dyn]), [])

    def test_maat21c_cross_service_enum_drift(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td)
            py_caller = tp / "caller.py"
            rust_srv = tp / "gateway.rs"

            rust_srv.write_text(
                "fn route(path: &str, method: &str, body: &str) -> (&'static str, String) {\n"
                "    match (path, method) {\n"
                "        (\"/vpn/api/ops/payout\", \"POST\") => handle_payout(body),\n"
                "        _ => (\"404 Not Found\", \"{}\".to_owned()),\n"
                "    }\n"
                "}\n"
                "fn handle_payout(body: &str) -> (&'static str, String) {\n"
                "    let root = parse(body);\n"
                "    let rail = root.get(\"rail\").and_then(as_str).unwrap_or(\"\");\n"
                "    if !matches!(rail, \"base_usdc\" | \"solana_usdc\") {\n"
                "        return (\"400 Bad Request\", \"{\\\"ok\\\":false}\".to_owned());\n"
                "    }\n"
                "    (\"200 OK\", \"{\\\"ok\\\":true}\".to_owned())\n"
                "}\n",
                encoding="utf-8",
            )

            py_caller.write_text(
                "def push(client):\n"
                "    return client.post('/vpn/api/ops/payout', json={'rail': 'base_usdc'})\n",
                encoding="utf-8",
            )
            self.assertEqual(check_maat_21([], [py_caller], [rust_srv]), [])

            py_caller.write_text(
                "def push(client):\n"
                "    return client.post('/vpn/api/ops/payout', json={'rail': 'base'})\n",
                encoding="utf-8",
            )
            findings = check_maat_21([], [py_caller], [rust_srv])
            _assert_finding_schema(self, findings)
            self.assertEqual([f["subrule"] for f in findings], ["MAAT-21c"])
            self.assertIn("base", findings[0]["detail"])

            # JS caller against Python receiver enum allow-set
            py_srv = tp / "srv_enum.py"
            py_srv.write_text(
                "from fastapi import FastAPI\n"
                "app = FastAPI()\n"
                "RAILS = ('base_usdc', 'solana_usdc')\n"
                "@app.post('/api/v1/payout')\n"
                "def payout(body: dict):\n"
                "    rail = body.get('rail')\n"
                "    if rail not in RAILS:\n"
                "        return {'ok': False}\n"
                "    return {'ok': True}\n",
                encoding="utf-8",
            )
            clean_js = [("ui.js", "apiPost('/api/v1/payout', { rail: 'solana_usdc' });\n")]
            drift_js = [("ui.js", "apiPost('/api/v1/payout', { rail: 'base' });\n")]
            self.assertEqual(check_maat_21(clean_js, [py_srv]), [])
            f_js = check_maat_21(drift_js, [py_srv])
            _assert_finding_schema(self, f_js)
            self.assertEqual([f["subrule"] for f in f_js], ["MAAT-21c"])

    def test_maat21d_polyglot_routes_extraction_and_parity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td)

            fastapi_f = tp / "srv_fastapi.py"
            fastapi_f.write_text(
                "from fastapi import APIRouter, FastAPI\n"
                "router = APIRouter(prefix='/api/v1')\n"
                "@router.get('/fast')\n"
                "async def get_fast():\n"
                "    return {'ok': True}\n",
                encoding="utf-8",
            )

            flask_f = tp / "srv_flask.py"
            flask_f.write_text(
                "from flask import Blueprint\n"
                "bp = Blueprint('bp', __name__, url_prefix='/api/v1')\n"
                "@bp.route('/flask', methods=['POST'])\n"
                "def post_flask():\n"
                "    return {'ok': True}\n",
                encoding="utf-8",
            )

            stdlib_f = tp / "srv_stdlib.py"
            stdlib_f.write_text(
                "class Handler:\n"
                "    def do_GET(self):\n"
                "        if self.path == '/api/v1/stdlib':\n"
                "            return self._handle_std()\n"
                "    def _handle_std(self):\n"
                "        return {'ok': True}\n",
                encoding="utf-8",
            )

            express_f = tp / "srv_express.js"
            express_f.write_text(
                "app.get('/api/v1/express', listItems);\n"
                "honoApp.post('/api/v1/hono', createHono);\n",
                encoding="utf-8",
            )

            rust_f = tp / "srv_rust.rs"
            rust_f.write_text(
                "fn build_router() {\n"
                "    Router::new().route(\"/api/v1/axum\", post(axum_handler));\n"
                "}\n"
                "#[actix_web::get(\"/api/v1/actix\")]\n"
                "async fn actix_handler() {}\n",
                encoding="utf-8",
            )

            go_f = tp / "srv_go.go"
            go_f.write_text(
                "package main\n"
                "func register(mux *http.ServeMux) {\n"
                "    mux.HandleFunc(\"POST /api/v1/go\", handleGo)\n"
                "}\n"
                "func handleGo(w http.ResponseWriter, r *http.Request) {}\n",
                encoding="utf-8",
            )

            expected = [
                (fastapi_f, "GET", "/api/v1/fast", "fastapi"),
                (flask_f, "POST", "/api/v1/flask", "flask"),
                (stdlib_f, "GET", "/api/v1/stdlib", "python_stdlib"),
                (express_f, "GET", "/api/v1/express", "express"),
                (express_f, "POST", "/api/v1/hono", "hono"),
                (rust_f, "POST", "/api/v1/axum", "axum"),
                (rust_f, "GET", "/api/v1/actix", "actix"),
                (go_f, "POST", "/api/v1/go", "go_http"),
            ]
            for fpath, meth, rpath, fw in expected:
                rts = extract_polyglot_routes(fpath)
                self.assertTrue(
                    any(r["method"] == meth and r["path"] == rpath and r["framework"] == fw for r in rts),
                    f"Missing {(meth, rpath, fw)} in {rts}",
                )

            ok_js = [(
                "frontend.js",
                "apiGet('/api/v1/fast');\n"
                "apiPost('/api/v1/flask', {});\n"
                "apiGet('/api/v1/stdlib');\n"
                "apiGet('/api/v1/express');\n"
                "apiPost('/api/v1/hono', {});\n"
                "apiPost('/api/v1/axum', {});\n"
                "apiGet('/api/v1/actix');\n"
                "apiPost('/api/v1/go', {});\n",
            )]
            srvs = [fastapi_f, flask_f, stdlib_f, express_f, rust_f, go_f]
            self.assertEqual(check_maat_21(ok_js, srvs), [])

            bad_js = [(
                "frontend.js",
                ok_js[0][1] + "apiPost('/api/v1/missing_polyglot', {});\n",
            )]
            findings = check_maat_21(bad_js, srvs)
            _assert_finding_schema(self, findings)
            self.assertEqual([f["subrule"] for f in findings], ["MAAT-21d"])
            self.assertIn("/api/v1/missing_polyglot", findings[0]["detail"])

    def test_rust_method_first_match_and_and_then_enum_counterfactual(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td)
            rust_srv = tp / "method_first.rs"
            rust_srv.write_text(
                "fn route(method: &str, path: &str, body: &str) -> (&'static str, String) {\n"
                "    match (method, path) {\n"
                "        (\"POST\" | \"PUT\", \"/api/v1/plans\") => handle_plan(body),\n"
                "        _ => (\"404 Not Found\", \"{}\".to_owned()),\n"
                "    }\n"
                "}\n"
                "fn handle_plan(body: &str) -> (&'static str, String) {\n"
                "    let payload = parse(body);\n"
                "    let Some(plan_id) = payload.get(\"plan_id\").and_then(|v| v.as_str()) else {\n"
                "        return (\"400 Bad Request\", \"{\\\"ok\\\":false}\".to_owned());\n"
                "    };\n"
                "    let tier = payload.get(\"tier\").and_then(|v| v.as_str()).unwrap_or(\"\");\n"
                "    if !matches!(tier, \"free\" | \"pro\") {\n"
                "        return (\"400 Bad Request\", \"{\\\"ok\\\":false}\".to_owned());\n"
                "    }\n"
                "    (\"200 OK\", format!(\"{{\\\"ok\\\":true,\\\"plan_id\\\":\\\"{}\\\"}}\", plan_id))\n"
                "}\n",
                encoding="utf-8",
            )

            rts = extract_polyglot_routes(rust_srv)
            self.assertEqual(
                {(r["method"], r["path"], r["handler"]) for r in rts},
                {("POST", "/api/v1/plans", "handle_plan"), ("PUT", "/api/v1/plans", "handle_plan")},
            )

            clean_js = [("ui.js", "apiPost('/api/v1/plans', { plan_id: 'p1', tier: 'pro' });\n")]
            self.assertEqual(check_maat_21(clean_js, [rust_srv]), [])

            bad_js = [(
                "ui.js",
                "apiPost('/api/v1/plans', { plan_wrap: { plan_id: 'p1' }, tier: 'enterprise' });\n",
            )]
            findings = check_maat_21(bad_js, [rust_srv])
            _assert_finding_schema(self, findings)
            subs = {f["subrule"] for f in findings}
            self.assertIn("MAAT-21a", subs)
            self.assertIn("MAAT-21c", subs)


if __name__ == "__main__":
    unittest.main()
