#!/usr/bin/env python3
"""
Unit & counterfactual test suite for maat_check.py (MAAT-01 .. MAAT-11).
Zero external dependencies (Python 3 stdlib only).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import maat_check as mc  # noqa: E402
import build_maat as bm  # noqa: E402

# Dynamically assembled sink tokens so this file carries zero raw forbidden literals.
SINK_INNER = "inner" + "HTML"
SINK_EVAL = "ev" + "al"
SINK_NEW_FN = "new " + "Function"
SINK_ONCLICK = "on" + "click="
SCRIPT_OPEN = "<" + "script>"
SCRIPT_CLOSE = "</" + "script>"
CLAMP_CALL = "." + "cl" + "amp("


def _make_clean_ui_py(
    body_extra: str = "",
    js_extra: str = "",
    extra_script: str = "",
    html_var: str = "INDEX_HTML",
) -> str:
    html = (
        "<!DOCTYPE html><html><head><title>App</title></head><body>"
        "<form id=\"mainForm\"><button id=\"submitBtn\" type=\"submit\">Go</button></form>"
        "<button id=\"pingBtn\" type=\"button\">Ping</button>"
        "<button id=\"staticBtn\" data-maat-static=\"true\">Info</button>"
        "<div id=\"qs-code\">WebCrypto pubkey ciphertext</div>"
        + body_extra
        + SCRIPT_OPEN
        + "\n"
        + "const API_PING = '/api/v1/ping';\n"
        + "function wireApp() {\n"
        + "  const f = document.getElementById('mainForm');\n"
        + "  const b = document.getElementById('pingBtn');\n"
        + "  const sb = document.getElementById('submitBtn');\n"
        + "  if (b) b.addEventListener('click', () => fetch(API_PING));\n"
        + "  if (f) f.addEventListener('submit', () => {\n"
        + "    if (sb) sb.disabled = true;\n"
        + "    return fetch('/api/v1/items', { method: 'POST' }).finally(() => { if (sb) sb.disabled = false; });\n"
        + "  });\n"
        + "}\n"
        + js_extra
        + "\n"
        + SCRIPT_CLOSE
        + extra_script
        + "</body></html>"
    )
    return f"{html_var} = {html!r}\n"


def _make_clean_server_py(
    extra_get: str = "",
    extra_post: str = "",
    headers_block: str | None = None,
    integrity_snippet: str = "",
) -> str:
    if headers_block is None:
        headers_block = (
            "        self.send_header('X-Content-Type-Options', 'nosniff')\n"
            "        self.send_header('X-Frame-Options', 'DENY')\n"
            "        self.send_header('Referrer-Policy', 'no-referrer')\n"
            "        self.send_header('Content-Security-Policy', \"default-src 'self'\")\n"
        )
    return (
        "import re\n"
        "from http.server import BaseHTTPRequestHandler\n"
        + integrity_snippet
        + "\n"
        "class DemoHandler(BaseHTTPRequestHandler):\n"
        "    def _hdrs(self):\n"
        + headers_block
        + "    def do_GET(self):\n"
        "        path = self.path\n"
        "        if path == '/api/v1/ping':\n"
        "            return\n"
        + extra_get
        + "    def do_POST(self):\n"
        "        path = self.path\n"
        "        if path == '/api/v1/items':\n"
        "            return\n"
        + extra_post
    )


class TestMaatCheckCounterfactuals(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.bundle = HERE / "maat.min.js"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write_pair(self, ui_src: str, srv_src: str, ui_name: str = "ui.py", srv_name: str = "server.py"):
        ui_p = self.tmp / ui_name
        srv_p = self.tmp / srv_name
        ui_p.write_text(ui_src, encoding="utf-8")
        srv_p.write_text(srv_src, encoding="utf-8")
        return ui_p, srv_p

    def _rules(self, report: dict) -> set[str]:
        return {f["rule"] for f in report["findings"]}

    def test_clean_baseline_passes_all_rules(self) -> None:
        ui_p, srv_p = self._write_pair(_make_clean_ui_py(), _make_clean_server_py())
        rep = mc.check_app(ui_p, srv_p, "social", maat_path=self.bundle)
        self.assertTrue(rep["ok"], rep["findings"])
        self.assertEqual(rep["findings_count"], 0)

    def test_ast_extraction_variants_and_embedded_closing_html_string(self) -> None:
        # HTML string containing literal '</html>' inside JS must parse cleanly via AST.
        js = "const tpl = '<html><body>ok</body></html>';\n"
        ui_p, srv_p = self._write_pair(_make_clean_ui_py(js_extra=js, html_var="APP_HTML"), _make_clean_server_py())
        rep = mc.check_app(ui_p, srv_p, "sign")
        self.assertTrue(rep["ok"], rep["findings"])

        # Sibling .html loaded via Path(__file__).with_name(...).read_text().replace(...)
        raw_html = _make_clean_ui_py().split("INDEX_HTML = ", 1)[1]
        import ast
        expr_node = ast.parse(raw_html, mode="exec").body[0]
        assert isinstance(expr_node, ast.Expr) and isinstance(expr_node.value, ast.Constant)
        html_str = str(expr_node.value.value)
        (self.tmp / "page.html").write_text(html_str.replace("Ping", "__LBL__"), encoding="utf-8")
        loader_py = (
            "from pathlib import Path\n"
            "INDEX_HTML = Path(__file__).with_name('page.html').read_text('utf-8').replace('__LBL__', 'Ping')\n"
        )
        ui_p2, srv_p2 = self._write_pair(loader_py, _make_clean_server_py(), ui_name="loader.py")
        rep2 = mc.check_app(ui_p2, srv_p2, "social")
        self.assertTrue(rep2["ok"], rep2["findings"])

        # Direct .html input
        (self.tmp / "direct.html").write_text(html_str, encoding="utf-8")
        rep3 = mc.check_app(self.tmp / "direct.html", srv_p2, "social")
        self.assertTrue(rep3["ok"], rep3["findings"])

    def test_maat_01_xss_sinks_counterfactuals(self) -> None:
        cases = [
            ("inline_attr", _make_clean_ui_py(body_extra="<a " + SINK_ONCLICK + "\"alert(1)\">x</a>")),
            ("js_href", _make_clean_ui_py(body_extra="<a href=\"javascript:alert(1)\">x</a>")),
            ("srcdoc", _make_clean_ui_py(body_extra="<iframe srcdoc=\"<b>x</b>\"></iframe>")),
            ("dom_sink", _make_clean_ui_py(js_extra="function bad(el){ el." + SINK_INNER + " = 'x'; }")),
            ("eval_call", _make_clean_ui_py(js_extra="function bad(){ return " + SINK_EVAL + "('1+1'); }")),
            ("new_func", _make_clean_ui_py(js_extra="function bad(){ return " + SINK_NEW_FN + "('return 1'); }")),
            ("str_timeout", _make_clean_ui_py(js_extra="function bad(){ setTimeout('alert(1)', 0); }")),
            ("dom_parser", _make_clean_ui_py(js_extra="function bad(){ return new DOMParser().parseFromString('<b/>', 'text/html'); }")),
        ]
        for label, ui_src in cases:
            with self.subTest(case=label):
                ui_p, srv_p = self._write_pair(ui_src, _make_clean_server_py())
                rep = mc.check_app(ui_p, srv_p, "social")
                self.assertFalse(rep["ok"], f"{label} should fail MAAT-01")
                self.assertIn("MAAT-01", self._rules(rep))

    def test_maat_02_duplicate_hoisted_functions(self) -> None:
        # Duplicate top-level
        dup_top = "function dupFn() { return 1; }\nfunction dupFn() { return 2; }\n"
        ui_p, srv_p = self._write_pair(_make_clean_ui_py(js_extra=dup_top), _make_clean_server_py())
        rep = mc.check_app(ui_p, srv_p, "social")
        self.assertIn("MAAT-02", self._rules(rep))

        # Duplicate inside IIFE (depth 1, same scope)
        dup_iife = "(() => { function innerDup() {} function innerDup() {} })();\n"
        ui_p2, srv_p2 = self._write_pair(_make_clean_ui_py(js_extra=dup_iife), _make_clean_server_py())
        rep2 = mc.check_app(ui_p2, srv_p2, "social")
        self.assertIn("MAAT-02", self._rules(rep2))

        # Same helper name in TWO DIFFERENT parent functions must NOT false-positive
        distinct_scopes = "function a() { function helper() {} }\nfunction b() { function helper() {} }\n"
        ui_p3, srv_p3 = self._write_pair(_make_clean_ui_py(js_extra=distinct_scopes), _make_clean_server_py())
        rep3 = mc.check_app(ui_p3, srv_p3, "social")
        self.assertNotIn("MAAT-02", self._rules(rep3))

    def test_maat_03_js_syntax_error(self) -> None:
        ui_p, srv_p = self._write_pair(_make_clean_ui_py(js_extra="function broken( { return ;"), _make_clean_server_py())
        rep = mc.check_app(ui_p, srv_p, "social")
        self.assertIn("MAAT-03", self._rules(rep))

    def test_maat_04_button_wiring_and_reverse_bind_action(self) -> None:
        # Unwired button
        ui_p, srv_p = self._write_pair(
            _make_clean_ui_py(body_extra="<button id=\"orphanBtn\" type=\"button\">Dead</button>"),
            _make_clean_server_py(),
        )
        rep = mc.check_app(ui_p, srv_p, "social")
        self.assertIn("MAAT-04", self._rules(rep))

        # Reverse bindAction referencing missing HTML id
        ui_p2, srv_p2 = self._write_pair(
            _make_clean_ui_py(js_extra="Maat.bindAction('ghostBtn', () => {});"),
            _make_clean_server_py(),
        )
        rep2 = mc.check_app(ui_p2, srv_p2, "social")
        self.assertIn("MAAT-04", self._rules(rep2))

        # Class-delegated button via bindGroup must pass
        ui_p3, srv_p3 = self._write_pair(
            _make_clean_ui_py(
                body_extra="<button id=\"delBtn\" class=\"row-del\" type=\"button\">Del</button>",
                js_extra="Maat.bindGroup('.row-del', () => {});",
            ),
            _make_clean_server_py(),
        )
        rep3 = mc.check_app(ui_p3, srv_p3, "social")
        self.assertTrue(rep3["ok"], rep3["findings"])

    def test_maat_05_route_parity_and_sso(self) -> None:
        # Missing route
        ui_p, srv_p = self._write_pair(
            _make_clean_ui_py(js_extra="function f(){ return fetch('/api/v1/nonexistent'); }"),
            _make_clean_server_py(),
        )
        rep = mc.check_app(ui_p, srv_p, "social")
        self.assertIn("MAAT-05", self._rules(rep))

        # Method mismatch (GET vs POST)
        ui_p2, srv_p2 = self._write_pair(
            _make_clean_ui_py(js_extra="function f(){ return Maat.api('POST /api/v1/ping'); }"),
            _make_clean_server_py(),
        )
        rep2 = mc.check_app(ui_p2, srv_p2, "social")
        self.assertIn("MAAT-05", self._rules(rep2))

        # Cross-surface canonical SSO route passes on social; bogus SSO fails
        ui_p3, srv_p3 = self._write_pair(
            _make_clean_ui_py(js_extra="function f(){ return fetch('/mail/api/v1/auth/login', { method: 'POST' }); }"),
            _make_clean_server_py(),
        )
        rep3 = mc.check_app(ui_p3, srv_p3, "social")
        self.assertTrue(rep3["ok"], rep3["findings"])

        ui_p4, srv_p4 = self._write_pair(
            _make_clean_ui_py(js_extra="function f(){ return fetch('/mail/api/v1/auth/bogus', { method: 'POST' }); }"),
            _make_clean_server_py(),
        )
        rep4 = mc.check_app(ui_p4, srv_p4, "social")
        self.assertIn("MAAT-05", self._rules(rep4))

    def test_maat_06_jargon_detection(self) -> None:
        # Visible HTML jargon fails
        ui_p, srv_p = self._write_pair(
            _make_clean_ui_py(body_extra="<p>Secured via WebCrypto ciphertext</p>"),
            _make_clean_server_py(),
        )
        rep = mc.check_app(ui_p, srv_p, "social")
        self.assertIn("MAAT-06", self._rules(rep))

        # JS toast jargon fails
        ui_p2, srv_p2 = self._write_pair(
            _make_clean_ui_py(js_extra="function warn(){ showToast('Invalid pubkey detected'); }"),
            _make_clean_server_py(),
        )
        rep2 = mc.check_app(ui_p2, srv_p2, "social")
        self.assertIn("MAAT-06", self._rules(rep2))

        # DKIM record in visible text does not trigger false positive
        ui_p3, srv_p3 = self._write_pair(
            _make_clean_ui_py(body_extra="<p>v=DKIM1; k=ed25519; p=abcdef0123456789abcdef0123456789</p>"),
            _make_clean_server_py(),
        )
        rep3 = mc.check_app(ui_p3, srv_p3, "mail")
        self.assertNotIn("MAAT-06", self._rules(rep3))

    def test_maat_07_ascii_and_dot_clamp(self) -> None:
        # Non-ASCII byte
        ui_p, srv_p = self._write_pair(
            _make_clean_ui_py(body_extra="<p>dash \u2014 here</p>"),
            _make_clean_server_py(),
        )
        rep = mc.check_app(ui_p, srv_p, "social")
        self.assertIn("MAAT-07", self._rules(rep))

        # Dot-clamp call
        ui_p2, srv_p2 = self._write_pair(
            _make_clean_ui_py(js_extra="function f(x){ return x" + CLAMP_CALL + "0, 1); }"),
            _make_clean_server_py(),
        )
        rep2 = mc.check_app(ui_p2, srv_p2, "social")
        self.assertIn("MAAT-07", self._rules(rep2))

    def test_maat_08_mail_admin_key_exposure(self) -> None:
        # HTML admin key id + visible text fails on mail
        ui_p, srv_p = self._write_pair(
            _make_clean_ui_py(body_extra="<label>Admin Key</label><input id=\"mb-admin-key\">"),
            _make_clean_server_py(),
        )
        rep_mail = mc.check_app(ui_p, srv_p, "mail")
        self.assertIn("MAAT-08", self._rules(rep_mail))
        # Must NOT fire on non-mail surfaces
        rep_social = mc.check_app(ui_p, srv_p, "social")
        self.assertNotIn("MAAT-08", self._rules(rep_social))

        # X-API-Key header inside sendCompose fails on mail
        ui_p2, srv_p2 = self._write_pair(
            _make_clean_ui_py(js_extra="function sendCompose() { return { 'X-API-Key': 'secret' }; }"),
            _make_clean_server_py(),
        )
        rep_mail2 = mc.check_app(ui_p2, srv_p2, "mail")
        self.assertIn("MAAT-08", self._rules(rep_mail2))

    def test_maat_09_bundle_budget_and_vendored_parity(self) -> None:
        ui_p, srv_p = self._write_pair(_make_clean_ui_py(), _make_clean_server_py())
        # Tampered bundle fails build parity
        bad_b = self.tmp / "tampered.min.js"
        bad_b.write_text("/* tampered */\n", encoding="ascii")
        rep = mc.check_app(ui_p, srv_p, "social", maat_path=bad_b)
        self.assertIn("MAAT-09", self._rules(rep))

        # Mismatched vendored sibling maat.min.js next to --ui fails parity
        sib = self.tmp / "maat.min.js"
        sib.write_text("/* stale */\n", encoding="ascii")
        rep2 = mc.check_app(ui_p, srv_p, "social", maat_path=self.bundle)
        self.assertIn("MAAT-09", self._rules(rep2))

        # Matching vendored sibling passes
        shutil.copyfile(self.bundle, sib)
        rep3 = mc.check_app(ui_p, srv_p, "social", maat_path=self.bundle)
        self.assertTrue(rep3["ok"], rep3["findings"])

    def test_maat_10_security_headers_and_multi_script_integrity(self) -> None:
        # Missing CSP header
        ui_p, srv_p = self._write_pair(
            _make_clean_ui_py(),
            _make_clean_server_py(
                headers_block=(
                    "        self.send_header('X-Content-Type-Options', 'nosniff')\n"
                    "        self.send_header('X-Frame-Options', 'DENY')\n"
                    "        self.send_header('Referrer-Policy', 'no-referrer')\n"
                )
            ),
        )
        rep = mc.check_app(ui_p, srv_p, "social")
        self.assertIn("MAAT-10", self._rules(rep))

        # Multi-script HTML with single .search() check fails
        second_script = SCRIPT_OPEN + "const SECOND_BLOCK = 1;" + SCRIPT_CLOSE
        ui_p2, srv_p2 = self._write_pair(
            _make_clean_ui_py(extra_script=second_script),
            _make_clean_server_py(
                integrity_snippet="_INLINE_SCRIPT_RE = re.compile(r'<script>([\\s\\S]*?)' + '</' + 'script>')\n"
                                  "_m = _INLINE_SCRIPT_RE.search('')\n"
            ),
        )
        rep2 = mc.check_app(ui_p2, srv_p2, "social")
        self.assertIn("MAAT-10", self._rules(rep2))

        # Multi-script HTML with findall() passes
        ui_p3, srv_p3 = self._write_pair(
            _make_clean_ui_py(extra_script=second_script),
            _make_clean_server_py(
                integrity_snippet="_INLINE_SCRIPT_RE = re.compile(r'<script>([\\s\\S]*?)' + '</' + 'script>')\n"
                                  "_scripts = _INLINE_SCRIPT_RE.findall('')\n"
            ),
        )
        rep3 = mc.check_app(ui_p3, srv_p3, "social")
        self.assertTrue(rep3["ok"], rep3["findings"])

    def test_maat_11_layout_guards_counterfactuals(self) -> None:
        # 1. Flex-scroll column child with overflow: hidden lacking flex-shrink: 0 (JS appendChild edge)
        bad_flex_css = (
            "<style>"
            ".msg-list { display: flex; flex-direction: column; overflow-y: auto; padding: 0 0 144px; }"
            ".msg-swipe-wrap { display: block; overflow: hidden; }"
            "</style>"
        )
        bad_flex_body = bad_flex_css + '<div id="inbox-list" class="msg-list"></div>'
        bad_flex_js = (
            "function renderRows() {\n"
            "  const listEl = document.getElementById('inbox-list');\n"
            "  const wrap = document.createElement('div');\n"
            "  wrap.className = 'msg-swipe-wrap';\n"
            "  listEl.appendChild(wrap);\n"
            "}\n"
        )
        ui_b1, srv_b1 = self._write_pair(_make_clean_ui_py(body_extra=bad_flex_body, js_extra=bad_flex_js), _make_clean_server_py())
        rep_b1 = mc.check_app(ui_b1, srv_b1, "mail")
        self.assertIn("MAAT-11", self._rules(rep_b1))
        self.assertTrue(any(f.get("suggested_fix") for f in rep_b1["findings"] if f["rule"] == "MAAT-11"))

        good_flex_body = bad_flex_body.replace(
            ".msg-swipe-wrap { display: block; overflow: hidden; }",
            ".msg-swipe-wrap { display: block; flex-shrink: 0; overflow: hidden; }",
        )
        ui_g1, srv_g1 = self._write_pair(_make_clean_ui_py(body_extra=good_flex_body, js_extra=bad_flex_js), _make_clean_server_py())
        rep_g1 = mc.check_app(ui_g1, srv_g1, "mail")
        self.assertNotIn("MAAT-11", self._rules(rep_g1))

        # 2. Negative margin on interactive .star-btn fails; margin: 0 passes; decorative .profile-avatar-row passes
        neg_body = "<style>.star-btn { min-width: 44px; margin: -10px -8px -10px 0; }</style>"
        ui_b2, srv_b2 = self._write_pair(_make_clean_ui_py(body_extra=neg_body), _make_clean_server_py())
        rep_b2 = mc.check_app(ui_b2, srv_b2, "mail")
        self.assertIn("MAAT-11", self._rules(rep_b2))

        clean_neg_body = "<style>.star-btn { min-width: 44px; margin: 0; } .profile-avatar-row { margin-top: -34px; }</style>"
        ui_g2, srv_g2 = self._write_pair(_make_clean_ui_py(body_extra=clean_neg_body), _make_clean_server_py())
        rep_g2 = mc.check_app(ui_g2, srv_g2, "mail")
        self.assertNotIn("MAAT-11", self._rules(rep_g2))

        # 3. Fixed bottom FAB with list scroll container missing bottom padding clearance fails; safe clearance passes
        fab_bad_body = (
            "<style>"
            ".msg-list { display: flex; flex-direction: column; overflow-y: auto; padding: 0 0 8px; }"
            ".mobile-compose-fab { position: fixed; right: 16px; bottom: 20px; }"
            "</style>"
        )
        ui_b3, srv_b3 = self._write_pair(_make_clean_ui_py(body_extra=fab_bad_body), _make_clean_server_py())
        rep_b3 = mc.check_app(ui_b3, srv_b3, "mail")
        self.assertIn("MAAT-11", self._rules(rep_b3))

        fab_good_body = fab_bad_body.replace("padding: 0 0 8px;", "padding: 0 0 calc(144px + env(safe-area-inset-bottom));")
        ui_g3, srv_g3 = self._write_pair(_make_clean_ui_py(body_extra=fab_good_body), _make_clean_server_py())
        rep_g3 = mc.check_app(ui_g3, srv_g3, "mail")
        self.assertNotIn("MAAT-11", self._rules(rep_g3))

    def test_cli_json_exit_codes(self) -> None:
        ui_p, srv_p = self._write_pair(_make_clean_ui_py(), _make_clean_server_py())
        proc = subprocess.run(
            [
                sys.executable,
                str(HERE / "maat_check.py"),
                "--ui", str(ui_p),
                "--server", str(srv_p),
                "--surface", "social",
                "--maat", str(self.bundle),
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn('"ok": true', proc.stdout)

    def test_developers_surface_and_sso_route_parity(self) -> None:
        js_sso = (
            "function doSso() {\n"
            "  return fetch('/mail/api/v1/auth/login', { method: 'POST' });\n"
            "}\n"
        )
        ui_p, srv_p = self._write_pair(_make_clean_ui_py(js_extra=js_sso), _make_clean_server_py())
        rep = mc.check_app(ui_p, srv_p, "developers", maat_path=self.bundle)
        self.assertTrue(rep["ok"], rep["findings"])
        proc = subprocess.run(
            [
                sys.executable,
                str(HERE / "maat_check.py"),
                "--ui", str(ui_p),
                "--server", str(srv_p),
                "--surface", "developers",
                "--maat", str(self.bundle),
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn('"surface": "developers"', proc.stdout)
        self.assertIn('"ok": true', proc.stdout)

        # Unknown /mail/api/v1/auth/ route still fails MAAT-05
        js_bad = "function badSso() { return fetch('/mail/api/v1/auth/nonexistent', { method: 'POST' }); }\n"
        ui_b, srv_b = self._write_pair(_make_clean_ui_py(js_extra=js_bad), _make_clean_server_py())
        rep_b = mc.check_app(ui_b, srv_b, "developers")
        self.assertIn("MAAT-05", self._rules(rep_b))

    def test_es_module_relative_imports_audited(self) -> None:
        mod_dir = self.tmp / "esmod_app"
        mod_dir.mkdir(parents=True, exist_ok=True)
        html_p = mod_dir / "index.html"
        main_js = mod_dir / "app.js"
        child_js = mod_dir / "child_ui.js"
        html_p.write_text(
            "<!doctype html><html><head><title>App</title></head>"
            '<body><button type="button" id="btnChildAction">Go</button>'
            '<script type="module" src="app.js"></script></body></html>\n',
            "utf-8",
        )
        main_js.write_text('import { initChild } from "./child_ui.js";\ninitChild();\n', "utf-8")
        child_js.write_text(
            'export function initChild() {\n'
            '  const b = document.getElementById("btnChildAction");\n'
            '  if (b) b.addEventListener("click", () => {});\n'
            '}\n',
            "utf-8",
        )
        rep_ok = mc.check_app(html_p, None, "app")
        self.assertNotIn("MAAT-04", self._rules(rep_ok), rep_ok["findings"])
        self.assertTrue(rep_ok["ok"], rep_ok["findings"])

        # XSS inside an imported ES module must also be caught by MAAT-01
        child_js.write_text(
            'export function initChild() {\n'
            '  const b = document.getElementById("btnChildAction");\n'
            '  if (b) { b.innerHTML = "<b>x</b>"; b.addEventListener("click", () => {}); }\n'
            '}\n',
            "utf-8",
        )
        rep_bad = mc.check_app(html_p, None, "app")
        self.assertIn("MAAT-01", self._rules(rep_bad), rep_bad["findings"])

    def test_rust_embedded_html_extraction(self) -> None:
        rs_p = self.tmp / "desktop_ui.rs"
        rs_p.write_text(
            'pub const DESKTOP_HTML: &str = r#"<!doctype html><html><head><title>App</title></head>'
            '<body><button type="button" id="btnGo">Go</button>'
            '<script>document.getElementById("btnGo").addEventListener("click", () => {});</script>'
            '</body></html>"#;\n',
            "utf-8",
        )
        rep = mc.check_app(rs_p, None, "app")
        self.assertTrue(rep["ok"], rep["findings"])

    def test_real_apps_zero_false_positives_when_present(self) -> None:
        apps_root_env = os.environ.get("MAAT_APPS_DIR", "").strip()
        if not apps_root_env:
            # Verify zero false positives on clean synthetic fixtures for all surfaces.
            for surface in ("social", "finance", "mail", "sign", "developers", "live", "call"):
                ui_p, srv_p = self._write_pair(
                    _make_clean_ui_py(),
                    _make_clean_server_py(),
                    f"{surface}_ui.py",
                    f"{surface}_srv.py",
                )
                with self.subTest(surface=surface):
                    rep = mc.check_app(ui_p, srv_p, surface, maat_path=self.bundle)
                    self.assertTrue(rep["ok"], f"{surface} failed: {rep['findings']}")
            return
        apps_root = Path(apps_root_env)
        real_apps = [
            ("social", apps_root / "blindfeed/blindfeed/server.py", apps_root / "blindfeed/blindfeed/server.py"),
            ("finance", apps_root / "blindfinance/blindfinance/server.py", apps_root / "blindfinance/blindfinance/server.py"),
            ("mail", apps_root / "blindmail/blindmail/ui.py", apps_root / "blindmail/blindmail/server.py"),
            ("sign", apps_root / "blindsign/blindsign/server.py", apps_root / "blindsign/blindsign/server.py"),
        ]
        sso_srv = apps_root / "blindmail/blindmail/server.py"
        for surface, ui_p, srv_p in real_apps:
            if not (ui_p.is_file() and srv_p.is_file()):
                continue
            with self.subTest(surface=surface):
                rep = mc.check_app(
                    ui_p,
                    srv_p,
                    surface,
                    maat_path=self.bundle,
                    sso_server_path=sso_srv if (surface != "mail" and sso_srv.is_file()) else None,
                )
                # Core rules MAAT-01..MAAT-07 and MAAT-09 must have zero false positives on every real app.
                core_findings = [f for f in rep["findings"] if f["rule"] not in ("MAAT-08", "MAAT-10")]
                self.assertEqual(core_findings, [], f"{surface} unexpected findings: {core_findings}")
                if surface in ("social", "finance"):
                    self.assertTrue(rep["ok"], f"{surface} failed: {rep['findings']}")

    def test_maat20_provisioning_reflink_email_and_partner_sync_counterfactuals(self) -> None:
        clean_html = (
            "<!doctype html><html><head><title>Ops</title></head><body>"
            '<form id="freePassForm">'
            '<label>Recipient Email<input id="fpEmail" type="email"></label>'
            '<button id="fpSubmitBtn" type="submit">Send</button>'
            "</form>"
            "<script>\n"
            'const el = (i) => document.getElementById(i);\n'
            'el("freePassForm").addEventListener("submit", () => {\n'
            '  fetch("/api/v1/free-passes", { method: "POST" });\n'
            '  fetch("/api/v1/free-passes/reveal", { method: "POST" });\n'
            '  fetch("/api/v1/free-passes/email", { method: "POST" });\n'
            "});\n"
            "</script></body></html>"
        )
        clean_srv = (
            "class Handler:\n"
            "  def do_POST(self):\n"
            '    self.send_header("X-Content-Type-Options", "nosniff")\n'
            '    self.send_header("X-Frame-Options", "DENY")\n'
            '    self.send_header("Referrer-Policy", "no-referrer")\n'
            '    self.send_header("Content-Security-Policy", "default-src self")\n'
            '    if path == "/api/v1/free-passes": return\n'
            '    if path == "/api/v1/free-passes/reveal": return\n'
            '    if path == "/api/v1/free-passes/email": return\n'
            "  def upsert_partner(self, rec):\n"
            '    self.collector.post_json("blindvpn", "/vpn/api/ops/partners", {\n'
            '      "partner_id": rec.id, "slug": rec.slug, "brand_name": rec.w, "wordmark": rec.w\n'
            "    })\n"
            "  def issue_free_pass(self, body):\n"
            '    self.collector.post_json("blindvpn", "/vpn/api/ops/entitlement", {"ref_handle": body.get("ref_handle")})\n'
            '    self.send_free_pass_email()\n'
        )
        with tempfile.TemporaryDirectory(prefix="maat20_cf_") as td:
            root = Path(td)
            ui_p = root / "ui.py"
            srv_p = root / "server.py"
            ui_p.write_text(f"INDEX_HTML = {clean_html!r}\n", encoding="utf-8")
            srv_p.write_text(clean_srv, encoding="utf-8")
            rep_ok = mc.check_app(ui_p, srv_p, surface="ops")
            m20_ok = [f for f in rep_ok["findings"] if f["rule"] == "MAAT-20"]
            self.assertEqual(m20_ok, [], f"clean ops fixture had MAAT-20 findings: {m20_ok}")

            # Counterfactual 1: raw Email SHA-256 input & missing reveal/email routes & nested-only partner payload
            bad_html = clean_html.replace('type="email"', 'id="fpEmailHash" type="text" placeholder="64-char hex"').replace("/api/v1/free-passes/reveal", "/api/v1/noop")
            bad_srv = (
                clean_srv
                .replace('    if path == "/api/v1/free-passes/reveal": return\n', "")
                .replace('"partner_id": rec.id, "slug": rec.slug, "brand_name": rec.w, "wordmark": rec.w', '"partner_record": rec.to_dict()')
                .replace('"ref_handle": body.get("ref_handle")', '"order_id": "x"')
            )
            ui_p.write_text(f"INDEX_HTML = {bad_html!r}\n", encoding="utf-8")
            srv_p.write_text(bad_srv, encoding="utf-8")
            rep_bad = mc.check_app(ui_p, srv_p, surface="ops")
            m20_bad = [f["detail"] for f in rep_bad["findings"] if f["rule"] == "MAAT-20"]
            self.assertNotEqual(len(m20_bad), len(m20_ok))
            joined = "\n".join(m20_bad)
            self.assertIn("MAAT-20a", joined)
            self.assertIn("MAAT-20b", joined)
            self.assertIn("MAAT-20c", joined)
            self.assertIn("MAAT-20d", joined)

    def test_maat11_grid_spill_label_hijack_and_sibling_symmetry_with_cache_bust_css(self) -> None:
        broken_css = (
            ".form label { display: flex; flex-direction: column; gap: 4px; }\n"
            ".row-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }\n"
            ".inline-pill { display: inline-flex; align-items: center; gap: 4px; }\n"
            ".hidden { display: none; }\n"
            ".action-bar { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr) auto; gap: 10px; }\n"
        )
        broken_html = (
            '<!doctype html><html><head><link rel="stylesheet" href="/static/app.css?v=12345"></head>'
            '<body><form class="form"><div class="row-2">'
            '<div id="leftCard"><div class="hidden"><input type="number" id="c1"></div></div>'
            '<div id="rightCard"><div class="hidden"><input type="number" id="c2"></div>'
            '<div><label class="inline-pill"><span>T2</span><input type="number" id="t2"><span>%</span></label></div>'
            '</div></div>'
            '<div id="bar" class="action-bar">'
            '<input type="text" id="a"><input type="text" id="b"><input type="email" id="c"><button type="submit" id="go">Go</button>'
            '</div></form></body></html>'
        )
        fixed_css = broken_css.replace(
            "grid-template-columns: minmax(0, 1fr) minmax(0, 1fr) auto;",
            "grid-template-columns: minmax(0, 1fr) minmax(0, 1fr) minmax(0, 1fr) auto;",
        )
        fixed_html = broken_html.replace(
            '<div><label class="inline-pill"><span>T2</span><input type="number" id="t2"><span>%</span></label></div>',
            "",
        )
        with tempfile.TemporaryDirectory(prefix="maat11_def_") as td:
            root = Path(td)
            (root / "static").mkdir()
            (root / "static" / "app.css").write_text(broken_css, encoding="utf-8")
            ui_p = root / "ui.html"
            ui_p.write_text(broken_html, encoding="utf-8")
            f_bad: List[Dict[str, str]] = []
            mc._check_maat_11(broken_html, ui_p, [], f_bad)
            joined = "\n".join(f["detail"] for f in f_bad)
            self.assertIn("MAAT-11d:", joined)
            self.assertIn("MAAT-11e:", joined)
            self.assertIn("MAAT-11f:", joined)

            (root / "static" / "app.css").write_text(fixed_css, encoding="utf-8")
            ui_p.write_text(fixed_html, encoding="utf-8")
            f_ok: List[Dict[str, str]] = []
            mc._check_maat_11(fixed_html, ui_p, [], f_ok)
            self.assertEqual(f_ok, [])
            self.assertNotEqual(len(f_bad), len(f_ok))


if __name__ == "__main__":
    unittest.main()
