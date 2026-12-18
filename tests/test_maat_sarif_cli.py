"""Unit and counterfactual tests for maat_e2e/__init__.py, sarif_cli.py, and maat.e2e.blindops.json."""

from __future__ import annotations

import ast
import http.server
import json
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from html.parser import HTMLParser
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

import maat_check  # noqa: E402
from maat_e2e import MAAT_E2E_VERSION, make_finding  # noqa: E402
from maat_e2e.sarif_cli import (  # noqa: E402
    SARIF_SCHEMA_URL,
    apply_safe_fixes,
    build_receipt,
    findings_to_sarif,
    list_git_changed_files,
)


class _MissingFormButtonTypeCounter(HTMLParser):
    """Minimal deterministic HTMLParser counterfactual check for MAAT-27d."""

    def __init__(self) -> None:
        super().__init__()
        self.form_depth = 0
        self.missing = 0

    def handle_starttag(self, tag: str, attrs) -> None:
        t = tag.lower()
        if t == "form":
            self.form_depth += 1
        elif t == "button" and self.form_depth > 0:
            if not any((k or "").lower() == "type" for k, _ in attrs):
                self.missing += 1

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form" and self.form_depth > 0:
            self.form_depth -= 1


def _count_missing_form_button_types(html: str) -> int:
    p = _MissingFormButtonTypeCounter()
    p.feed(html)
    p.close()
    return p.missing


class TestMaatSarifCli(unittest.TestCase):
    def test_make_finding_canonical_schema(self) -> None:
        self.assertEqual(MAAT_E2E_VERSION, "2.0.0")
        f1 = make_finding(
            "MAAT-21",
            "MAAT-21a",
            "Missing top-level partner_id",
            suggested_fix="Lift partner_id to root",
            file="server.py",
            line="1851",
        )
        self.assertEqual(
            set(f1.keys()),
            {"rule", "subrule", "detail", "suggested_fix", "file", "line"},
        )
        self.assertEqual(f1["line"], "1851")
        f2 = make_finding("MAAT-27", "MAAT-27d", "Missing type", line=0)
        self.assertEqual(f2["line"], "1")

    def test_findings_to_sarif_schema_and_counterfactual(self) -> None:
        clean_rep = {"ok": True, "surface": "ops", "ui": "ui.py", "findings": []}
        sarif_clean = findings_to_sarif(clean_rep)
        self.assertEqual(sarif_clean["$schema"], SARIF_SCHEMA_URL)
        self.assertEqual(sarif_clean["version"], "2.1.0")
        self.assertEqual(len(sarif_clean["runs"]), 1)
        drv = sarif_clean["runs"][0]["tool"]["driver"]
        self.assertEqual(drv["name"], "Maat")
        self.assertEqual(drv["rules"], [])
        self.assertEqual(sarif_clean["runs"][0]["results"], [])

        injected_rep = {
            "ok": False,
            "surface": "ops",
            "ui": "app/ui.py",
            "findings": [
                make_finding(
                    "MAAT-21",
                    "MAAT-21a",
                    "Nested wrapper only",
                    suggested_fix="Pass top-level keys",
                    file="app/server.py",
                    line="42",
                ),
                {
                    "rule": "MAAT-04",
                    "detail": "script[0]@L27: Unwired button #go",
                    "suggested_fix": "Bind click handler",
                },
            ],
        }
        sarif_bad = findings_to_sarif(injected_rep)
        self.assertNotEqual(sarif_clean, sarif_bad)
        run = sarif_bad["runs"][0]
        self.assertEqual([r["id"] for r in run["tool"]["driver"]["rules"]], ["MAAT-04", "MAAT-21a"])
        res0, res1 = run["results"]
        self.assertEqual(res0["ruleId"], "MAAT-21a")
        self.assertEqual(res0["level"], "error")
        self.assertIn("Fix: Pass top-level keys", res0["message"]["text"])
        loc0 = res0["locations"][0]["physicalLocation"]
        self.assertEqual(loc0["artifactLocation"]["uri"], "app/server.py")
        self.assertEqual(loc0["region"]["startLine"], 42)
        loc1 = res1["locations"][0]["physicalLocation"]
        self.assertEqual(loc1["artifactLocation"]["uri"], "app/ui.py")
        self.assertEqual(loc1["region"]["startLine"], 27)

    def test_build_receipt_determinism_and_counterfactual(self) -> None:
        rep_a = {
            "ok": True,
            "surface": "ops",
            "findings_count": 0,
            "by_rule": {},
            "findings": [],
            "elapsed_ms": 12.4,
            "e2e": {
                "spec_name": "ops_free_pass_lifecycle_e2e",
                "step_verdicts": [{"id": "mint_pass", "ok": True, "status": 200}],
                "knockout_verdicts": [{"kind": "auth_missing", "ok": True, "detail": "401"}],
                "receipt_sha256": "abc123",
            },
        }
        rep_b = dict(rep_a, elapsed_ms=987.6)
        rcpt_a = build_receipt(rep_a)
        rcpt_b = build_receipt(rep_b)
        self.assertEqual(rcpt_a["receipt_sha256"], rcpt_b["receipt_sha256"])
        self.assertEqual(len(rcpt_a["receipt_sha256"]), 64)

        rep_bad = dict(
            rep_a,
            ok=False,
            findings_count=1,
            by_rule={"MAAT-21": 1},
            findings=[make_finding("MAAT-21", "MAAT-21c", "Enum mismatch", file="s.py", line="9")],
        )
        rcpt_bad = build_receipt(rep_bad)
        self.assertNotEqual(rcpt_a["receipt_sha256"], rcpt_bad["receipt_sha256"])

    def test_apply_safe_fixes_dry_run_vs_apply_counterfactual(self) -> None:
        with tempfile.TemporaryDirectory(prefix="maat_fix_") as td:
            root = Path(td)
            html_p = root / "form.html"
            py_p = root / "ui.py"
            md_p = root / "note.md"

            html_before = (
                "<!doctype html><html><body>"
                '<form id="f"><button id="bad">Go</button>'
                '<button id="good" type="submit">Send</button></form>'
                '<button id="outside">Outside</button>'
                "</body></html>\n"
            )
            py_before = (
                'INDEX_HTML = """<form><button id="pyBad">Save</button></form>"""\n'
            )
            md_before = "Status \u2014 OK \u2192 done.\n"

            html_p.write_text(html_before, encoding="utf-8")
            py_p.write_text(py_before, encoding="utf-8")
            md_p.write_text(md_before, encoding="utf-8")

            self.assertEqual(_count_missing_form_button_types(html_before), 1)
            dry_res = apply_safe_fixes([html_p, py_p, md_p], dry_run=True, normalize_ascii=True)
            self.assertEqual(dry_res["files_changed"], 3)
            self.assertEqual(dry_res["changes_count"], 3)
            self.assertEqual(html_p.read_text("utf-8"), html_before)
            self.assertEqual(py_p.read_text("utf-8"), py_before)
            self.assertEqual(md_p.read_text("utf-8"), md_before)

            apply_res = apply_safe_fixes([html_p, py_p, md_p], dry_run=False, normalize_ascii=True)
            self.assertEqual(apply_res["files_changed"], 3)
            html_after = html_p.read_text("utf-8")
            py_after = py_p.read_text("utf-8")
            md_after = md_p.read_text("utf-8")

            self.assertEqual(_count_missing_form_button_types(html_after), 0)
            self.assertIn('<button type="button" id="bad">', html_after)
            self.assertIn('<button id="good" type="submit">', html_after)
            self.assertIn('<button id="outside">', html_after)
            ast.parse(py_after)
            self.assertIn('type="button"', py_after)
            self.assertEqual(md_after, "Status -- OK -> done.\n")

            # Idempotent on second run
            again = apply_safe_fixes([html_p, py_p, md_p], dry_run=False, normalize_ascii=True)
            self.assertEqual(again["changes_count"], 0)

    def test_list_git_changed_files_and_flag_injection_guard(self) -> None:
        with self.assertRaises(ValueError):
            list_git_changed_files(_ROOT, "--upload-pack=bad")

        with tempfile.TemporaryDirectory(prefix="maat_git_") as td:
            repo = Path(td)
            subprocess.run(["git", "-C", str(repo), "init"], check=True, capture_output=True)
            subprocess.run(
                ["git", "-C", str(repo), "config", "user.email", "ci@example.invalid"],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["git", "-C", str(repo), "config", "user.name", "CI"],
                check=True,
                capture_output=True,
            )
            f_a = repo / "a.py"
            f_b = repo / "b.html"
            f_a.write_text("x = 1\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "a.py"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)

            self.assertEqual(list_git_changed_files(repo, "HEAD"), [])
            f_a.write_text("x = 2\n", encoding="utf-8")
            f_b.write_text("<p>hi</p>\n", encoding="utf-8")
            changed = list_git_changed_files(repo, "HEAD")
            self.assertEqual([p.name for p in changed], ["a.py", "b.html"])

    def test_blindops_e2e_spec_valid_and_template_closed(self) -> None:
        spec_path = _ROOT / "maat.e2e.blindops.json"
        raw = spec_path.read_bytes()
        self.assertLessEqual(max(raw), 127)
        spec = json.loads(raw.decode("ascii"))
        self.assertEqual(spec["version"], 1)
        self.assertEqual(spec["auth_header"], "X-Ops-Local-Key")
        self.assertGreaterEqual(len(spec["steps"]), 3)
        knocks = spec["knockouts"]
        for key in ("auth_missing", "concurrent_replay", "post_terminate", "canary_taint", "upstream_chaos"):
            self.assertIn(key, knocks)
        self.assertGreaterEqual(len(spec["cleanup"]), 1)

        known_vars = set(spec.get("variables", {}).keys())
        for step in spec["steps"]:
            known_vars.update((step.get("capture") or {}).keys())
        used_vars = set(re.findall(r"\{\{([a-zA-Z0-9_]+)\}\}", raw.decode("ascii")))
        self.assertTrue(used_vars.issubset(known_vars), f"Unbound vars: {used_vars - known_vars}")

    def test_cli_check_app_rules_sarif_receipt_upstream_diff_fix_and_e2e(self) -> None:
        with tempfile.TemporaryDirectory(prefix="maat_cli_e2e_") as td:
            root = Path(td)
            subprocess.run(["git", "-C", str(root), "init"], check=True, capture_output=True)
            subprocess.run(
                ["git", "-C", str(root), "config", "user.email", "ci@example.invalid"],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["git", "-C", str(root), "config", "user.name", "CI"],
                check=True,
                capture_output=True,
            )

            ui_p = root / "index.html"
            srv_p = root / "server.py"
            up_p = root / "upstream.rs"
            rcpt_p = root / "out" / "receipt.json"
            spec_p = root / "e2e.json"

            clean_html = (
                "<!doctype html><html><head><title>App</title></head><body>"
                '<form id="f"><label for="emailIn">Email</label>'
                '<input id="emailIn" type="email">'
                '<button id="goBtn" type="submit">Go</button></form>'
                "<script>\n"
                'const b = document.getElementById("goBtn");\n'
                'document.getElementById("f").addEventListener("submit", () => {\n'
                "  if (b) b.disabled = true;\n"
                '  return fetch("/api/v1/items", { method: "POST" }).finally(() => { if (b) b.disabled = false; });\n'
                "});\n"
                "</script></body></html>\n"
            )
            clean_srv = (
                "from http.server import BaseHTTPRequestHandler\n"
                "class H(BaseHTTPRequestHandler):\n"
                "    def do_POST(self):\n"
                '        self.send_header("X-Content-Type-Options", "nosniff")\n'
                '        self.send_header("X-Frame-Options", "DENY")\n'
                '        self.send_header("Referrer-Policy", "no-referrer")\n'
                '        self.send_header("Content-Security-Policy", "default-src \'self\'")\n'
                '        if self.path == "/api/v1/items":\n'
                "            self._auth()\n"
                "            self.append_audit()\n"
                "            return\n"
            )
            clean_up = (
                'pub fn handle_item(rail: &str) -> bool { matches!(rail, "base_usdc" | "solana_usdc") }\n'
            )
            ui_p.write_text(clean_html, encoding="utf-8")
            srv_p.write_text(clean_srv, encoding="utf-8")
            up_p.write_text(clean_up, encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "."], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root), "commit", "-m", "clean"], check=True, capture_output=True)

            # 1. Clean baseline + --diff HEAD (0 changed files) -> SARIF 2.1.0 + receipt
            proc_clean = subprocess.run(
                [
                    sys.executable,
                    str(_ROOT / "maat_check.py"),
                    "--ui", str(ui_p),
                    "--server", str(srv_p),
                    "--upstream", str(up_p),
                    "--diff", "HEAD",
                    "--sarif",
                    "--receipt", str(rcpt_p),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_clean.returncode, 0, proc_clean.stderr)
            sarif_clean = json.loads(proc_clean.stdout)
            self.assertEqual(sarif_clean["version"], "2.1.0")
            self.assertEqual(sarif_clean["runs"][0]["results"], [])
            rcpt_clean = json.loads(rcpt_p.read_text("utf-8"))
            self.assertEqual(len(rcpt_clean["receipt_sha256"]), 64)

            # 2. Mutate inline <script> (unlocked submit -> MAAT-25a, bogus route -> MAAT-21d) + missing button type (MAAT-27d) + float money (MAAT-26a)
            bad_html = (
                "<!doctype html><html><head><title>App</title></head><body>"
                '<form id="f"><label for="emailIn">Email</label>'
                '<input id="emailIn" type="email">'
                '<button id="goBtn">Go</button></form>'
                "<script>\n"
                'document.getElementById("f").addEventListener("submit", () => {\n'
                '  return fetch("/api/v1/missing", { method: "POST" });\n'
                "});\n"
                "</script></body></html>\n"
            )
            bad_srv = clean_srv + "\ndef calc():\n    payout_cents = float(10) * 0.5\n    return payout_cents\n"
            ui_p.write_text(bad_html, encoding="utf-8")
            srv_p.write_text(bad_srv, encoding="utf-8")

            proc_bad = subprocess.run(
                [
                    sys.executable,
                    str(_ROOT / "maat_check.py"),
                    "--ui", str(ui_p),
                    "--server", str(srv_p),
                    "--upstream", str(up_p),
                    "--sarif",
                    "--receipt", str(rcpt_p),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_bad.returncode, 1)
            sarif_bad = json.loads(proc_bad.stdout)
            rule_ids = {r["ruleId"] for r in sarif_bad["runs"][0]["results"]}
            self.assertIn("MAAT-21d", rule_ids)
            self.assertIn("MAAT-25a", rule_ids)
            self.assertIn("MAAT-26a", rule_ids)
            self.assertIn("MAAT-27d", rule_ids)
            rcpt_bad = json.loads(rcpt_p.read_text("utf-8"))
            self.assertNotEqual(rcpt_bad["receipt_sha256"], rcpt_clean["receipt_sha256"])

            # 3. CLI --diff HEAD --fix removes MAAT-27d missing-type finding
            proc_fix = subprocess.run(
                [
                    sys.executable,
                    str(_ROOT / "maat_check.py"),
                    "--ui", str(ui_p),
                    "--server", str(srv_p),
                    "--diff", "HEAD",
                    "--fix",
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            rep_fix = json.loads(proc_fix.stdout)
            self.assertGreaterEqual(rep_fix["fix"]["changes_count"], 1)
            subrules_after_fix = {f.get("subrule") for f in rep_fix["findings"]}
            self.assertNotIn("MAAT-27d", subrules_after_fix)

            # 4. Live loopback server + --e2e-spec + --knockouts + --sarif + --receipt
            class _H(http.server.BaseHTTPRequestHandler):
                def log_message(self, fmt, *a):
                    return

                def do_POST(self):
                    if self.headers.get("X-Test-Key") != "tok_ok":
                        self.send_response(401)
                        self.end_headers()
                        self.wfile.write(b'{"ok":false}')
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"ok":true,"token":"t_1"}')

            srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _H)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                spec_p.write_text(
                    json.dumps(
                        {
                            "version": 1,
                            "name": "cli_e2e_smoke",
                            "auth_header": "X-Test-Key",
                            "steps": [
                                {
                                    "id": "ping",
                                    "method": "POST",
                                    "path": "/api/ping",
                                    "mutating": True,
                                    "body": {"k": "v"},
                                    "expect_status": [200],
                                    "expect_json": {"ok": True},
                                }
                            ],
                            "knockouts": {"auth_missing": True},
                            "cleanup": [],
                        }
                    ),
                    encoding="utf-8",
                )
                rcpt_e2e = root / "e2e_receipt.json"
                proc_e2e = subprocess.run(
                    [
                        sys.executable,
                        str(_ROOT / "maat_check.py"),
                        "--e2e-spec", str(spec_p),
                        "--api-e2e-url", f"http://127.0.0.1:{port}",
                        "--api-e2e-token", "tok_ok",
                        "--knockouts",
                        "--sarif",
                        "--receipt", str(rcpt_e2e),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc_e2e.returncode, 0, proc_e2e.stderr)
                e2e_sarif = json.loads(proc_e2e.stdout)
                self.assertEqual(e2e_sarif["version"], "2.1.0")
                self.assertEqual(e2e_sarif["runs"][0]["results"], [])
                e2e_rcpt = json.loads(rcpt_e2e.read_text("utf-8"))
                self.assertTrue(e2e_rcpt["ok"])
                self.assertEqual(len(e2e_rcpt["receipt_sha256"]), 64)
            finally:
                srv.shutdown()
                srv.server_close()

            # 5. Verify MAAT-16 self-audit discovers all 10 maat_e2e/*.py files
            self_rep = maat_check.run_self_audit(_ROOT)
            self.assertTrue(self_rep["ok"], self_rep["findings"])
            e2e_checked = [f for f in self_rep["checked_files"] if f.startswith("maat_e2e/")]
            self.assertEqual(len(e2e_checked), 10, e2e_checked)


if __name__ == "__main__":
    unittest.main()
