"""Counterfactual & Zero-FP Tests for MAAT-22 and MAAT-23."""

from __future__ import annotations

import glob
from pathlib import Path
import re
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from maat_e2e.taint_lifecycle import check_maat_22, check_maat_23

USERLAND_ROOT = ROOT.parent
OPS_DIR = USERLAND_ROOT / "blindops" / "blindops"
VPN_WEBHOOKS = USERLAND_ROOT / "blindvpn" / "src" / "payments" / "store_webhooks.rs"


def _assert_finding_schema(test: unittest.TestCase, findings: list) -> None:
    required = ("rule", "subrule", "detail", "suggested_fix", "file", "line")
    for item in findings:
        for key in required:
            test.assertIn(key, item)
            test.assertIsInstance(item[key], str)
        test.assertTrue(item["line"].isdigit() and int(item["line"]) >= 1)


class TestMaat22And23(unittest.TestCase):
    def test_real_production_zero_false_positives(self) -> None:
        if not OPS_DIR.is_dir():
            self.skipTest("ops fixture directory not present")
        html = (OPS_DIR / "console_html.py").read_text("utf-8")
        js_paths = sorted(glob.glob(str(OPS_DIR / "static" / "**" / "*.js"), recursive=True))
        js_files = [(Path(p).name, Path(p).read_text("utf-8")) for p in js_paths]
        srv_files = [OPS_DIR / "server.py", OPS_DIR / "lifecycle.py"]
        if VPN_WEBHOOKS.is_file():
            srv_files.append(VPN_WEBHOOKS)

        f22 = check_maat_22(html, js_files, srv_files)
        f23 = check_maat_23(js_files, srv_files)
        self.assertEqual(f22, [], f"Unexpected MAAT-22 FPs: {f22}")
        self.assertEqual(f23, [], f"Unexpected MAAT-23 FPs: {f23}")

    def test_maat22a_opaque_artifact_dead_end_counterfactual(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p_bad = Path(td) / "srv_bad.py"
            p_bad.write_text(
                "class H:\n"
                "    def do_GET(self):\n"
                "        if path == '/api/v1/tokens':\n"
                "            return {'tokens': []}\n"
                "    def do_POST(self):\n"
                "        if path == '/api/v1/tokens':\n"
                "            return {'api_key': 'tok_123'}\n",
                encoding="utf-8",
            )
            bad_findings = check_maat_22("", [], [p_bad])
            _assert_finding_schema(self, bad_findings)
            self.assertTrue(any(f["subrule"] == "MAAT-22a" for f in bad_findings))

            p_reveal = Path(td) / "srv_reveal.py"
            p_reveal.write_text(
                "class H:\n"
                "    def do_GET(self):\n"
                "        if path == '/api/v1/tokens':\n"
                "            return {'tokens': []}\n"
                "    def do_POST(self):\n"
                "        if path == '/api/v1/tokens':\n"
                "            return {'api_key': 'tok_123'}\n"
                "        if path == '/api/v1/tokens/rotate':\n"
                "            return {'api_key': 'tok_456'}\n",
                encoding="utf-8",
            )
            self.assertEqual(check_maat_22("", [], [p_reveal]), [])

            p_once = Path(td) / "srv_once.py"
            p_once.write_text(
                "class H:\n"
                "    def do_GET(self):\n"
                "        if path == '/api/v1/tokens':\n"
                "            return {'tokens': []}\n"
                "    def do_POST(self):\n"
                "        # maat-once-only: api_key shown once at creation\n"
                "        if path == '/api/v1/tokens':\n"
                "            return {'api_key': 'tok_123'}\n",
                encoding="utf-8",
            )
            self.assertEqual(check_maat_22("", [], [p_once]), [])

            if (OPS_DIR / "server.py").is_file():
                raw_srv = (OPS_DIR / "server.py").read_text("utf-8")
                mutated = raw_srv.replace('"/api/v1/free-passes/reveal"', '"/api/v1/disabled-r"')
                mutated = mutated.replace('"/api/v1/free-passes/email"', '"/api/v1/disabled-e"')
                p_mut = Path(td) / "server_mut.py"
                p_mut.write_text(mutated, encoding="utf-8")
                mut_f = check_maat_22("", [], [p_mut, OPS_DIR / "lifecycle.py"])
                self.assertTrue(any(f["subrule"] == "MAAT-22a" for f in mut_f))

    def test_maat22b_armed_destructive_action_counterfactual(self) -> None:
        bad_js = (
            "app.js",
            "el('delBtn').addEventListener('click', function () {\n"
            "  apiPost('/api/v1/items', { action: 'delete', id: 42 });\n"
            "});\n",
        )
        bad_f = check_maat_22("", [bad_js], [])
        _assert_finding_schema(self, bad_f)
        self.assertTrue(any(f["subrule"] == "MAAT-22b" for f in bad_f))

        good_confirm = (
            "app.js",
            "el('delBtn').addEventListener('click', function () {\n"
            "  if (!confirm('Delete item?')) { return; }\n"
            "  apiPost('/api/v1/items', { action: 'delete', id: 42 });\n"
            "});\n",
        )
        self.assertEqual(check_maat_22("", [good_confirm], []), [])

        good_armed = (
            "app.js",
            "slot.appendChild(armedIconBtn('revoke', 'Revoke', 'Confirm', function (done) {\n"
            "  lcPost('/api/v1/passes', { action: 'revoke', id: 7 }, done);\n"
            "}));\n",
        )
        self.assertEqual(check_maat_22("", [good_armed], []), [])

    def test_maat22c_async_webhook_unpaid_guard_counterfactual(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            py_bad = Path(td) / "wh_bad.py"
            py_bad.write_text(
                "def handle_webhook(ev):\n"
                "    if ev['type'] == 'checkout.session.completed':\n"
                "        mint_pass(ev['order_id'])\n",
                encoding="utf-8",
            )
            bad_f = check_maat_22("", [], [py_bad])
            _assert_finding_schema(self, bad_f)
            self.assertTrue(any(f["subrule"] == "MAAT-22c" for f in bad_f))

            py_good = Path(td) / "wh_good.py"
            py_good.write_text(
                "def handle_webhook(ev):\n"
                "    if ev['type'] == 'checkout.session.completed':\n"
                "        if ev.get('payment_status') == 'unpaid':\n"
                "            return {'pending': True}\n"
                "        mint_pass(ev['order_id'])\n",
                encoding="utf-8",
            )
            self.assertEqual(check_maat_22("", [], [py_good]), [])

            if VPN_WEBHOOKS.is_file():
                rs_src = VPN_WEBHOOKS.read_text("utf-8")
                rs_mut = rs_src.replace('eq_ignore_ascii_case("unpaid")', 'eq_ignore_ascii_case("ignored_tag")')
                rs_mut = rs_mut.replace("payment_status", "ignored_field")
                p_rs = Path(td) / "store_webhooks_mut.rs"
                p_rs.write_text(rs_mut, encoding="utf-8")
                rs_f = check_maat_22("", [], [p_rs])
                self.assertTrue(any(f["subrule"] == "MAAT-22c" for f in rs_f))

    def test_maat23a_mutating_auth_guard_counterfactual(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p_bad = Path(td) / "srv_noauth.py"
            p_bad.write_text(
                "class H:\n"
                "    def do_POST(self):\n"
                "        if path == '/api/v1/admin/purge':\n"
                "            self.store.append_audit('purge', 'anon', 'none', {})\n"
                "            return\n",
                encoding="utf-8",
            )
            bad_f = check_maat_23([], [p_bad])
            _assert_finding_schema(self, bad_f)
            self.assertTrue(any(f["subrule"] == "MAAT-23a" for f in bad_f))

            p_after = Path(td) / "srv_late_auth.py"
            p_after.write_text(
                "class H:\n"
                "    def do_POST(self):\n"
                "        if path == '/api/v1/admin/purge':\n"
                "            self.store.append_audit('purge', 'anon', 'none', {})\n"
                "            self._auth('POST', path, b'', 'admin')\n"
                "            return\n",
                encoding="utf-8",
            )
            late_f = check_maat_23([], [p_after])
            self.assertTrue(any(f["subrule"] == "MAAT-23a" for f in late_f))

            p_good = Path(td) / "srv_good.py"
            p_good.write_text(
                "class H:\n"
                "    def do_POST(self):\n"
                "        if path == '/api/v1/admin/purge':\n"
                "            self._auth('POST', path, b'', 'admin')\n"
                "            self.store.append_audit('purge', 'ops', 'root', {})\n"
                "            return\n"
                "        if path == '/api/v1/webhook':\n"
                "            # maat-public: signature verified inside handler\n"
                "            self.store.append_audit('wh', 'stripe', 'sys', {})\n"
                "            return\n",
                encoding="utf-8",
            )
            self.assertEqual(check_maat_23([], [p_good]), [])

            if (OPS_DIR / "server.py").is_file():
                srv_mut = (OPS_DIR / "server.py").read_text("utf-8").replace(
                    'principal = self._auth("POST", path, raw_body, "iam.roles.write")',
                    "principal = None",
                    1,
                )
                p_srv_mut = Path(td) / "ops_srv_noauth.py"
                p_srv_mut.write_text(srv_mut, encoding="utf-8")
                self.assertTrue(any(f["subrule"] == "MAAT-23a" for f in check_maat_23([], [p_srv_mut])))

    def test_maat23b_pii_secret_taint_counterfactual(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p_bad = Path(td) / "taint_bad.py"
            p_bad.write_text(
                "import logging\n"
                "def handle(store, body):\n"
                "    email = body.get('email')\n"
                "    one_time_code = body.get('one_time_code')\n"
                "    audit_data = {'email': email}\n"
                "    store.append_audit('ev', 'op', 'root', audit_data)\n"
                "    logging.info('code=%s', one_time_code)\n"
                "    print('secret', body['api_key'])\n"
                "    url = f'https://x.test/reset?token={body[\"token\"]}'\n"
                "    return url\n",
                encoding="utf-8",
            )
            bad_js = ("leak.js", "fetch('/reset?email=' + encodeURIComponent(em));\n")
            bad_f = check_maat_23([bad_js], [p_bad])
            _assert_finding_schema(self, bad_f)
            subrules = [f for f in bad_f if f["subrule"] == "MAAT-23b"]
            self.assertGreaterEqual(len(subrules), 5)

            p_safe = Path(td) / "taint_safe.py"
            p_safe.write_text(
                "import hashlib, hmac, logging\n"
                "def handle(store, key, email, one_time_code, token):\n"
                "    email_hmac = hmac.new(key, email.encode(), hashlib.sha256).hexdigest()\n"
                "    token_hash = hashlib.sha256(token.encode()).hexdigest()\n"
                "    code_len = len(one_time_code)\n"
                "    audit_data = {'email_hmac': email_hmac, 'token_hash': token_hash, 'has_code': bool(one_time_code), 'code_len': code_len}\n"
                "    store.append_audit('ev', 'op', 'root', audit_data)\n"
                "    logging.info('hash=%s has=%s', token_hash, bool(one_time_code))\n"
                "    return f'https://x.test/reset?token_hash={token_hash}'\n",
                encoding="utf-8",
            )
            self.assertEqual(check_maat_23([("ok.js", "fetch('/reset?token_hash=' + th);")], [p_safe]), [])

            if (OPS_DIR / "lifecycle.py").is_file():
                lc_mut = (OPS_DIR / "lifecycle.py").read_text("utf-8").replace(
                    '"email_hmac": email_hmac,',
                    '"email": email,',
                    1,
                )
                p_lc_mut = Path(td) / "ops_lc_taint.py"
                p_lc_mut.write_text(lc_mut, encoding="utf-8")
                self.assertTrue(any(f["subrule"] == "MAAT-23b" for f in check_maat_23([], [p_lc_mut])))

    def test_maat23c_silent_upstream_swallow_counterfactual(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p_bad = Path(td) / "swallow_bad.py"
            p_bad.write_text(
                "class App:\n"
                "    def sync_partner(self, body):\n"
                "        _, _up = self.collector.post_json('up', '/partners', body)\n"
                "        return {'ok': True, 'saved': True}\n"
                "    def sync_unchecked(self, body):\n"
                "        up_st, _up = self.collector.post_json('up', '/partners', body)\n"
                "        return {'ok': True}\n"
                "    def sync_tuple(self, body):\n"
                "        _, _up = self.collector.post_json('up', '/partners', body)\n"
                "        return (200, {'ok': True, 'saved': True})\n"
                "    def sync_tuple_rev(self, body):\n"
                "        up_st, _up = self.collector.post_json('up', '/partners', body)\n"
                "        return {'ok': True}, 200\n",
                encoding="utf-8",
            )
            bad_f = check_maat_23([], [p_bad])
            _assert_finding_schema(self, bad_f)
            c_findings = [f for f in bad_f if f["subrule"] == "MAAT-23c"]
            self.assertEqual(len(c_findings), 4)

            p_good = Path(td) / "swallow_good.py"
            p_good.write_text(
                "class App:\n"
                "    def sync_surfaced(self, body):\n"
                "        up_st, _up = self.collector.post_json('up', '/partners', body)\n"
                "        return {'ok': True, 'upstream_status': up_st}\n"
                "    def sync_tuple_surfaced(self, body):\n"
                "        up_st, _up = self.collector.post_json('up', '/partners', body)\n"
                "        return (200, {'ok': True, 'upstream_status': up_st})\n"
                "    def sync_checked(self, body):\n"
                "        up_st, _up = self.collector.post_json('up', '/partners', body)\n"
                "        if not (200 <= up_st < 300):\n"
                "            raise RuntimeError('upstream_failed')\n"
                "        return {'ok': True}\n",
                encoding="utf-8",
            )
            self.assertEqual(check_maat_23([], [p_good]), [])

            if (OPS_DIR / "server.py").is_file():
                srv_mut = (OPS_DIR / "server.py").read_text("utf-8").replace(
                    'up_status, _up = self.collector.post_json("blindvpn", "/vpn/api/ops/partners", {',
                    '_, _up = self.collector.post_json("blindvpn", "/vpn/api/ops/partners", {',
                    1,
                ).replace('"upstream_status": up_status,', '"upstream_status": 200,', 1)
                p_srv_sw = Path(td) / "ops_srv_swallow.py"
                p_srv_sw.write_text(srv_mut, encoding="utf-8")
                self.assertTrue(any(f["subrule"] == "MAAT-23c" for f in check_maat_23([], [p_srv_sw])))

    def test_module_hygiene_invariants(self) -> None:
        mod_path = ROOT / "maat_e2e" / "taint_lifecycle.py"
        raw = mod_path.read_bytes()
        self.assertLess(len(raw), 40960)
        self.assertTrue(all(b <= 0x7F for b in raw))
        text = raw.decode("ascii")
        self.assertIsNone(re.search(r"\." + "cl" + r"amp\s*\(", text))
        low = text.lower()
        for sink in ("inner" + "html", "outer" + "html", "insertadjacent" + "html", "document." + "write"):
            self.assertNotIn(sink, low)
        self.assertIsNone(re.search(r"\bBlind[A-Z]\w*", text))


if __name__ == "__main__":
    unittest.main()
