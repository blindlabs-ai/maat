#!/usr/bin/env python3
"""
Unit & Counterfactual Mutation Tests for MAAT-25, MAAT-26, and MAAT-27.
Zero external dependencies (Python 3 stdlib only), 100% 7-bit ASCII.
"""

from __future__ import annotations

import re
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from maat_e2e.race_money_a11y import check_maat_25, check_maat_26, check_maat_27  # noqa: E402

BLINDOPS_ROOT = HERE.parent / "blindops"
BLINDOPS_PKG = BLINDOPS_ROOT / "blindops"
STORE_WEBHOOKS_RS = HERE.parent / "blindvpn" / "src" / "payments" / "store_webhooks.rs"

EXPECTED_FINDING_KEYS = frozenset({"rule", "subrule", "detail", "suggested_fix", "file", "line"})


def _assert_finding_schema(tc: unittest.TestCase, findings: list[dict[str, str]], rule: str) -> None:
    for f in findings:
        tc.assertEqual(set(f.keys()), EXPECTED_FINDING_KEYS)
        tc.assertEqual(f["rule"], rule)
        tc.assertTrue(f["subrule"].startswith(rule))
        tc.assertTrue(len(f["detail"]) > 0)
        tc.assertTrue(f["line"].isdigit() and int(f["line"]) >= 1, msg=f"Bad line: {f}")


def _clean_html() -> str:
    return (
        "<!DOCTYPE html><html><head><title>Clean</title></head><body>\n"
        "<form id=\"payForm\">\n"
        "  <label>Email <input id=\"emailIn\" type=\"email\"></label>\n"
        "  <label for=\"planSel\">Plan</label>\n"
        "  <select id=\"planSel\"><option value=\"m\">Monthly</option></select>\n"
        "  <textarea id=\"noteIn\" aria-label=\"Order notes\"></textarea>\n"
        "  <input id=\"csrfTok\" type=\"hidden\" value=\"abc\">\n"
        "  <button id=\"paySubmitBtn\" type=\"submit\">Submit</button>\n"
        "  <button id=\"cancelBtn\" type=\"button\">Cancel</button>\n"
        "</form>\n"
        "<dialog id=\"confirmDlg\" aria-labelledby=\"confirmTitle\">\n"
        "  <h2 id=\"confirmTitle\">Confirm Action</h2>\n"
        "  <button id=\"dlgClose\" type=\"button\">Close</button>\n"
        "</dialog>\n"
        "</body></html>\n"
    )


def _clean_js() -> list[tuple[str, str]]:
    return [(
        "app.js",
        "function sendPass(btn) {\n"
        "  if (btn) { btn.disabled = true; }\n"
        "  apiPost('/api/v1/passes', { days: 30 }).then(function (r) {\n"
        "    if (btn) { btn.disabled = false; }\n"
        "  }).catch(function (err) {\n"
        "    if (btn) { btn.disabled = false; }\n"
        "    showErr(err);\n"
        "  });\n"
        "}\n"
        "el('payForm').addEventListener('submit', function (ev) {\n"
        "  ev.preventDefault();\n"
        "  var b = el('paySubmitBtn');\n"
        "  if (b) { b.disabled = true; }\n"
        "  fetch('/api/v1/pay', { method: 'POST', body: '{}' }).catch(function (e) {\n"
        "    showErr(e);\n"
        "  });\n"
        "});\n"
        "el('quickBtn').addEventListener('click', function () {\n"
        "  sendPass(el('quickBtn'));\n"
        "});\n"
        "el('busyBtn').addEventListener('click', function () {\n"
        "  var b = el('busyBtn');\n"
        "  b.setAttribute('aria-busy', 'true');\n"
        "  post('/api/v1/ping', { ok: 1 });\n"
        "});\n"
        "el('copyBtn').addEventListener('click', function () {\n"
        "  navigator.clipboard.writeText('code').catch(function () {});\n"
        "});\n"
        "function formatMoney(cents) {\n"
        "  var display = '$' + (cents / 100).toFixed(2);\n"
        "  return display;\n"
        "}\n",
    )]


def _clean_py_server() -> str:
    return (
        "import requests\n\n"
        "def create_checkout(order_id, amount_cents, currency):\n"
        "    idem = f'chk-{order_id}'\n"
        "    if currency.upper() == 'JPY':\n"
        "        unit_amount = amount_cents\n"
        "    else:\n"
        "        unit_amount = amount_cents\n"
        "    return requests.post(\n"
        "        'https://api.stripe.com/v1/checkout/sessions',\n"
        "        headers={'Idempotency-Key': idem},\n"
        "        data={'unit_amount': unit_amount},\n"
        "    )\n\n"
        "def compute_commission(net_cents, bps):\n"
        "    earned_cents = (net_cents * bps) // 10000\n"
        "    return earned_cents\n\n"
        "def handle_stripe_webhook(event):\n"
        "    obj = event['data']['object']\n"
        "    currency = obj.get('currency', 'usd').lower()\n"
        "    if currency != 'usd':\n"
        "        return 0\n"
        "    return int(obj.get('amount_total', 0))\n"
    )


class TestMaat252627(unittest.TestCase):
    def test_clean_baseline_zero_findings(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            srv = Path(td) / "server.py"
            srv.write_text(_clean_py_server(), encoding="utf-8")
            js_path = Path(td) / "ui.js"
            js_path.write_text(_clean_js()[0][1], encoding="utf-8")

            self.assertEqual(check_maat_25(_clean_html(), _clean_js(), [srv]), [])
            self.assertEqual(check_maat_26([srv, js_path]), [])
            self.assertEqual(check_maat_27(_clean_html(), _clean_js()), [])

    def test_maat25a_double_submit_lock_counterfactual(self) -> None:
        # Clean passes
        self.assertEqual(check_maat_25(_clean_html(), _clean_js(), ()), [])

        # Mutate: direct unlocked POST on click + indirect unlocked helper
        mut_js = [(
            "bad.js",
            "function doMint() {\n"
            "  apiPost('/api/v1/free-passes', { days: 30 });\n"
            "}\n"
            "el('quickPass30Btn').addEventListener('click', function () {\n"
            "  doMint();\n"
            "});\n"
            "el('saveForm').addEventListener('submit', function (ev) {\n"
            "  ev.preventDefault();\n"
            "  fetch('/api/v1/save', { method: 'POST' });\n"
            "});\n",
        )]
        findings = check_maat_25("", mut_js, ())
        _assert_finding_schema(self, findings, "MAAT-25")
        subs = [f["subrule"] for f in findings]
        self.assertEqual(subs.count("MAAT-25a"), 2)
        self.assertEqual([f["line"] for f in findings], ["4", "7"])

        # lcPost with 6th button-id arg is clean; with 5 args and no lock fails
        lc_clean = [(
            "lc.js",
            "el('btn').addEventListener('click', function () {\n"
            "  lcPost('/api/v1/save', {}, 'res', 'Saved', fn, 'btn');\n"
            "});\n",
        )]
        self.assertEqual(check_maat_25("", lc_clean, ()), [])

    def test_maat25b_silent_catch_counterfactual(self) -> None:
        self.assertEqual(check_maat_25(_clean_html(), _clean_js(), ()), [])

        mut_js = [(
            "swallow.js",
            "el('b1').addEventListener('click', function () {\n"
            "  var b = el('b1'); b.disabled = true;\n"
            "  apiPost('/api/v1/passes', { d: 30 }).then(function () {\n"
            "    b.disabled = false;\n"
            "  }).catch(function () {});\n"
            "});\n"
            "el('b2').addEventListener('click', () => {\n"
            "  const b = el('b2'); b.disabled = true;\n"
            "  fetch('/api/v1/x', { method: 'DELETE' }).catch(() => {});\n"
            "});\n",
        )]
        findings = check_maat_25("", mut_js, ())
        _assert_finding_schema(self, findings, "MAAT-25")
        b_findings = [f for f in findings if f["subrule"] == "MAAT-25b"]
        self.assertEqual(len(b_findings), 2)

    def test_maat25c_billing_idempotency_counterfactual(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            clean_srv = Path(td) / "clean_pay.py"
            clean_srv.write_text(_clean_py_server(), encoding="utf-8")
            self.assertEqual(check_maat_25("", [], [clean_srv]), [])

            bad_srv = Path(td) / "bad_pay.py"
            bad_srv.write_text(
                "import requests\n\n"
                "def charge_card(amount):\n"
                "    return requests.post('https://api.stripe.com/v1/charges', data={'amount': amount})\n\n"
                "def send_payout(acct):\n"
                "    return requests.post('https://api.stripe.com/v1/payouts', data={'dest': acct})\n",
                encoding="utf-8",
            )
            findings = check_maat_25("", [], [bad_srv])
            _assert_finding_schema(self, findings, "MAAT-25")
            self.assertEqual([f["subrule"] for f in findings], ["MAAT-25c", "MAAT-25c"])

    def test_maat26a_float_money_counterfactual(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            clean_py = Path(td) / "clean.py"
            clean_py.write_text(_clean_py_server(), encoding="utf-8")
            self.assertEqual(check_maat_26([clean_py]), [])

            bad_py = Path(td) / "bad.py"
            bad_py.write_text(
                "def calc(total):\n"
                "    earned_cents = float(total) * 0.3\n"
                "    payout_cents = total / 100.0\n"
                "    return int(earned_cents + payout_cents)\n",
                encoding="utf-8",
            )
            bad_js = Path(td) / "bad.js"
            bad_js.write_text(
                "function ui(cents) {\n"
                "  var txt = '$' + (cents / 100).toFixed(2);\n"
                "  var commission_cents = parseFloat(cents) * 0.3;\n"
                "  return txt + commission_cents;\n"
                "}\n",
                encoding="utf-8",
            )
            bad_rs = Path(td) / "bad.rs"
            bad_rs.write_text(
                "fn payout(amount: u64) -> u64 {\n"
                "    let net_cents = (amount as f64 * 0.30) as u64;\n"
                "    net_cents\n"
                "}\n",
                encoding="utf-8",
            )
            f_py = check_maat_26([bad_py])
            f_js = check_maat_26([bad_js])
            f_rs = check_maat_26([bad_rs])
            for grp in (f_py, f_js, f_rs):
                _assert_finding_schema(self, grp, "MAAT-26")
            self.assertEqual([f["subrule"] for f in f_py], ["MAAT-26a", "MAAT-26a"])
            self.assertEqual([f["subrule"] for f in f_js], ["MAAT-26a"])
            self.assertEqual([f["subrule"] for f in f_rs], ["MAAT-26a"])

    def test_maat26b_webhook_currency_counterfactual(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            clean_py = Path(td) / "webhook.py"
            clean_py.write_text(_clean_py_server(), encoding="utf-8")
            self.assertEqual(check_maat_26([clean_py]), [])

            bad_py = Path(td) / "webhook_bad.py"
            bad_py.write_text(
                "def handle_stripe_webhook(event):\n"
                "    obj = event['data']['object']\n"
                "    amt = obj.get('amount_total') or obj.get('amount_paid')\n"
                "    return amt\n",
                encoding="utf-8",
            )
            findings = check_maat_26([bad_py])
            _assert_finding_schema(self, findings, "MAAT-26")
            self.assertEqual([f["subrule"] for f in findings], ["MAAT-26b"])

    def test_maat26c_zero_decimal_x100_counterfactual(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            clean_py = Path(td) / "clean_jp.py"
            clean_py.write_text(_clean_py_server(), encoding="utf-8")
            self.assertEqual(check_maat_26([clean_py]), [])

            clean_early = Path(td) / "clean_early_jp.py"
            clean_early.write_text(
                "ZERO_DECIMAL = {'JPY', 'KRW', 'VND'}\n"
                "def conv(amt, cur):\n"
                "    if cur in ZERO_DECIMAL:\n"
                "        return amt\n"
                "    return amt * 100\n",
                encoding="utf-8",
            )
            self.assertEqual(check_maat_26([clean_early]), [])

            clean_early_js = Path(td) / "clean_early.js"
            clean_early_js.write_text(
                "const ZERO_DECIMAL = new Set(['JPY', 'KRW', 'VND']);\n"
                "function conv(amt, cur) {\n"
                "  if (ZERO_DECIMAL.has(cur)) { return amt; }\n"
                "  return amt * 100;\n"
                "}\n",
                encoding="utf-8",
            )
            self.assertEqual(check_maat_26([clean_early_js]), [])

            bad_py = Path(td) / "bad_jp.py"
            bad_py.write_text(
                "def build_checkout(price_jpy, currency):\n"
                "    unit_amount = price_jpy * 100\n"
                "    if currency == 'KRW':\n"
                "        return price_jpy * 100\n"
                "    return unit_amount\n",
                encoding="utf-8",
            )
            findings = check_maat_26([bad_py])
            _assert_finding_schema(self, findings, "MAAT-26")
            self.assertEqual([f["subrule"] for f in findings], ["MAAT-26c", "MAAT-26c"])

    def test_maat27_wcag_counterfactuals_all_subrules(self) -> None:
        self.assertEqual(check_maat_27(_clean_html(), _clean_js()), [])

        # MAAT-27a: unlabeled input, select, textarea
        bad_27a = "<form><input id='u' type='text'><select id='s'></select><textarea id='t'></textarea></form>"
        f_a = check_maat_27(bad_27a)
        _assert_finding_schema(self, f_a, "MAAT-27")
        self.assertEqual([f["subrule"] for f in f_a], ["MAAT-27a", "MAAT-27a", "MAAT-27a"])

        # MAAT-27b: dialog missing close button + dialog missing aria-label
        bad_27b_noclose = "<dialog aria-label='M'><form method='post'><button type='submit'>Go</button></form></dialog>"
        bad_27b_nolabel = "<dialog><button type='button'>Close</button></dialog>"
        f_b1 = check_maat_27(bad_27b_noclose)
        f_b2 = check_maat_27(bad_27b_nolabel)
        self.assertEqual([f["subrule"] for f in f_b1], ["MAAT-27b"])
        self.assertEqual([f["subrule"] for f in f_b2], ["MAAT-27b"])

        # MAAT-27c: div onclick, span role="button" without tabindex, and JS role="button" without tabindex
        bad_27c_html = "<div onclick='go()'>Go</div><span role='button'>Act</span>"
        bad_27c_js = [(
            "ui.js",
            "var d = document.createElement('div');\n"
            "d.setAttribute('role', 'button');\n",
        )]
        f_c = check_maat_27(bad_27c_html, bad_27c_js)
        _assert_finding_schema(self, f_c, "MAAT-27")
        self.assertEqual([f["subrule"] for f in f_c], ["MAAT-27c", "MAAT-27c", "MAAT-27c"])

        # MAAT-27d: button inside form without explicit type
        bad_27d = "<form><button id='oops'>Save</button></form>"
        f_d = check_maat_27(bad_27d)
        _assert_finding_schema(self, f_d, "MAAT-27")
        self.assertEqual([f["subrule"] for f in f_d], ["MAAT-27d"])

    def test_real_store_webhooks_rs_clean_and_mutated(self) -> None:
        if not STORE_WEBHOOKS_RS.is_file():
            self.skipTest("store_webhooks.rs not present")
        # Real store_webhooks.rs passes MAAT-25c and MAAT-26a/b/c with 0 findings
        self.assertEqual(check_maat_25("", [], [STORE_WEBHOOKS_RS]), [])
        self.assertEqual(check_maat_26([STORE_WEBHOOKS_RS]), [])

        raw_rs = STORE_WEBHOOKS_RS.read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as td:
            # Mutate 1: empty idempotency key on checkout/sessions
            mut_idem = Path(td) / "store_webhooks_no_idem.rs"
            mut_idem.write_text(
                raw_rs.replace(
                    'stripe_api_post_form("checkout/sessions", &pairs, &idem)',
                    'stripe_api_post_form("checkout/sessions", &pairs, "")',
                ),
                encoding="utf-8",
            )
            f_idem = check_maat_25("", [], [mut_idem])
            self.assertTrue(any(f["subrule"] == "MAAT-25c" for f in f_idem))

            # Mutate 2: strip currency check in webhook handler
            mut_curr = Path(td) / "store_webhooks_no_curr.rs"
            mut_curr.write_text(
                raw_rs.replace('"currency"', '"ignored_field"').replace("webhook_currency", "ignored_val"),
                encoding="utf-8",
            )
            f_curr = check_maat_26([mut_curr])
            self.assertTrue(any(f["subrule"] == "MAAT-26b" for f in f_curr))

    def test_real_blindops_audit_catches_quickpass30_and_zero_money_fps(self) -> None:
        if not BLINDOPS_PKG.is_dir():
            self.skipTest("blindops not present")
        sys.path.insert(0, str(BLINDOPS_ROOT))
        from blindops import console_html  # noqa: E402

        html = console_html.INDEX_HTML_TEMPLATE
        js_files = [
            (str(p.relative_to(BLINDOPS_PKG)), p.read_text(encoding="utf-8"))
            for p in sorted(BLINDOPS_PKG.rglob("*.js"))
            if not p.name.startswith("maat")
        ]
        py_files = sorted(BLINDOPS_PKG.glob("*.py"))

        # Real fixed blindops passes MAAT-25, MAAT-26, and MAAT-27 with 0 findings
        code_files = py_files + sorted(BLINDOPS_PKG.rglob("*.js"))
        self.assertEqual(check_maat_26(code_files), [])
        self.assertEqual(check_maat_25(html, js_files, py_files), [])
        self.assertEqual(check_maat_27(html, js_files), [])

        # Counterfactual mutation on blindops copy: disabling lock in shared withBusyBtn & removing refHandleInput aria-label flips 0 -> >=1
        mut_js = [
            (
                name,
                src.replace("btn.disabled = true;", "").replace('btn.setAttribute("aria-busy", "true");', "")
                if name == "static/core.js"
                else src,
            )
            for name, src in js_files
        ]
        f25_mut = check_maat_25(html, mut_js, py_files)
        self.assertTrue(any(f["subrule"] == "MAAT-25a" and f["file"] == "static/app.js" for f in f25_mut))

        mut_html = html.replace('aria-label="Filter referral handle"', "")
        f27_mut = check_maat_27(mut_html, js_files)
        self.assertTrue(any(f["subrule"] == "MAAT-27a" and "refHandleInput" in f["detail"] for f in f27_mut))

    def test_module_material_floor_hygiene(self) -> None:
        mod_path = HERE / "maat_e2e" / "race_money_a11y.py"
        raw = mod_path.read_bytes()
        self.assertLess(len(raw), 40960)
        self.assertEqual(sum(1 for b in raw if b > 0x7F), 0)
        txt = raw.decode("ascii")
        self.assertIsNone(re.search(r"\." + "cl" + r"amp\s*\(", txt))
        low = txt.lower()
        for sink in ("inner" + "html", "outer" + "html", "insertadjacent" + "html", "document." + "write"):
            self.assertNotIn(sink, low)
        self.assertNotIn("blind", low)


if __name__ == "__main__":
    unittest.main()
