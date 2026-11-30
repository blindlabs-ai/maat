#!/usr/bin/env python3
"""Tests for Maat storefront forge archetype, MAAT-19a..g knockouts, and Five-Stage Mirror."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import maat_check  # noqa: E402
import maat_forge  # noqa: E402
import maat_mirror  # noqa: E402


_BASE_CSS = (
    "body{font-size:16px;color:#14171c;background:#fbfaf7}\n"
    ".st-promise,.st-price{font-size:56px}\n"
    ".st-limit{font-size:20px;color:#4a5260}\n"
    ".st-act{font-size:20px;color:#ffffff;background:#0b7a55}\n"
    ".st-membrane{color:#e8edf2;background:#0d1117}\n"
    ".st-membrane code{font-family:ui-monospace,monospace}\n"
)

_BASE_JS = (
    "(function(){\n"
    "  'use strict';\n"
    "  var btn = document.getElementById('heroCta');\n"
    "  if (btn) btn.addEventListener('click', function(){});\n"
    "  var oBtn = document.getElementById('offerCta');\n"
    "  if (oBtn) oBtn.addEventListener('click', function(){});\n"
    "})();\n"
)


def _write_fixture(
    td: str,
    *,
    hero_extra: str = "",
    proof_body: str | None = None,
    offer_body: str | None = None,
    receipts_body: str | None = None,
    extra_css: str = "",
    js_body: str = _BASE_JS,
    extra_body: str = "",
    offer_json: dict | None = None,
    measured_json: dict | None = None,
    use_inline_exec_script: bool = False,
) -> Path:
    d = Path(td)
    (d / "style.css").write_text(_BASE_CSS + extra_css, encoding="ascii")
    (d / "app.js").write_text(js_body, encoding="ascii")

    offer = offer_json if offer_json is not None else {
        "charge": 12,
        "chargedPrice": 12,
        "prices": [12, 1, 0.99],
        "refundDays": 30,
        "devices": 5,
    }
    measured = measured_json if measured_json is not None else {
        "freezes": {"before": 32, "after": 0, "dir": "lower"},
        "wifiMbps": {"before": 1.0, "after": 5.3, "dir": "higher"},
    }
    if proof_body is None:
        proof_body = (
            "<div class='st-bars'>"
            "<div data-side='before'>1.0 Mbps</div>"
            "<div data-side='after' data-claim='wifiMbps' data-claim-val='5.3'>5.3 Mbps</div>"
            "</div>"
            "<p class='st-limit'>Fast fiber with no congestion already runs at full link speed.</p>"
        )
    if offer_body is None:
        offer_body = (
            "<article class='st-ticket'>"
            "<div class='st-price'>$12</div>"
            "<p class='st-per'>for 12 months, about $1 a month</p>"
            "<p>Refund yourself: 1 click, 30 days.</p>"
            "<button type='button' id='offerCta' class='st-act'>Get a year for $12</button>"
            "</article>"
        )
    if receipts_body is None:
        receipts_body = (
            "<details class='st-membrane'><summary>Receipt details</summary>"
            "<p>Order reference <code>order_id</code> via <code>POST /vpn/api/refund</code>.</p>"
            "</details>"
        )

    inline_tag = "<script>window.__inlineFlag = 1;</script>" if use_inline_exec_script else ""
    html = (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>Storefront Test</title>"
        "<link rel='stylesheet' href='./style.css'>"
        "</head><body data-surface='storefront'>"
        f"<section class='st-hero' data-st='1'>"
        "<h1 class='st-promise'>Smooth streaming on spotty Wi-Fi.</h1>"
        "<button type='button' id='heroCta' class='st-act'>Get a year for $12</button>"
        f"{hero_extra}"
        "<div class='st-ba'>"
        "<div data-side='before'>32 freezes</div>"
        "<div data-side='after' data-claim='freezes' data-claim-val='0'>0 freezes</div>"
        "</div>"
        "</section>"
        "<section class='st-why' data-st='2'><p>Smaller packets keep frames moving.</p></section>"
        f"<section class='st-proof' data-st='3'>{proof_body}</section>"
        f"<section class='st-offer' data-st='4'>{offer_body}</section>"
        f"<section class='st-receipts' data-st='5'>{receipts_body}</section>"
        f"{extra_body}"
        f"<script type='application/json' id='st-offer'>{json.dumps(offer)}</script>"
        f"<script type='application/json' id='st-measured'>{json.dumps(measured)}</script>"
        "<script src='./app.js'></script>"
        f"{inline_tag}"
        "</body></html>"
    )
    ui = d / "index.html"
    ui.write_text(html, encoding="ascii")
    return ui


class TestMaatStorefront(unittest.TestCase):
    def test_baseline_fixture_passes_zero_findings(self) -> None:
        with tempfile.TemporaryDirectory(prefix="maat_st_ok_") as td:
            ui = _write_fixture(td)
            rep = maat_check.check_app(ui, surface="storefront", rule_prefix="MAAT")
            self.assertTrue(rep["ok"], f"Expected 0 findings on baseline storefront: {rep['findings']}")

    def test_forge_blindvpn_storefront_static_browser_and_mirror(self) -> None:
        spec_path = HERE / "examples" / "storefront" / "blindvpn.spec.json"
        spec = json.loads(spec_path.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory(prefix="maat_st_forge_") as td:
            out_dir = Path(td) / "blindvpn-storefront"
            forged = maat_forge.forge_app(spec, out_dir)
            self.assertEqual(forged["archetype"], "storefront")
            ver = maat_forge.verify_forged_app(out_dir, browser=True)
            self.assertTrue(ver["static"]["ok"], f"Static findings: {ver['static']['findings']}")
            self.assertTrue(ver["browser"]["ok"], f"Browser findings: {ver['browser']}")
            for vp in ("desktop", "mobile"):
                v = ver["browser"]["viewports"][vp]
                self.assertTrue(v["maat_ok"])
                self.assertEqual(v["findings_count"], 0)
                self.assertLess(v["mount_ms"], 15.0)

            proc = subprocess.run(
                [sys.executable, str(HERE / "maat_mirror.py"), "--surface", "storefront", "--ui", str(out_dir / "index.html"), "--json"],
                cwd=str(HERE),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            mir = json.loads(proc.stdout)
            self.assertTrue(mir["advisory_only"])
            self.assertEqual(mir["surface"], "storefront")
            sm = mir["storefront_mirror"]
            self.assertTrue(sm["stages_in_order"])
            self.assertEqual(sm["self_praise_hits"], [])
            self.assertLessEqual(sm["attention_anchors_above_fold"], 3)
            self.assertLessEqual(sm["green_roles"], 3)
            self.assertLessEqual(sm["above_fold_words"], 60)

    def test_json_data_islands_allowed_and_inline_exec_script_flagged(self) -> None:
        with tempfile.TemporaryDirectory(prefix="maat_st_csp_") as td:
            ui = _write_fixture(td, use_inline_exec_script=True)
            rep = maat_check.check_app(ui, surface="storefront", rule_prefix="MAAT")
            m14 = [f for f in rep["findings"] if f["rule"] == "MAAT-14"]
            self.assertNotEqual(len(m14), 0, f"Executable inline <script> must be flagged on storefront: {rep['findings']}")
            self.assertEqual([f for f in rep["findings"] if f["rule"] == "MAAT-19"], [])

    def test_maat_19_inactive_on_app_surface(self) -> None:
        with tempfile.TemporaryDirectory(prefix="maat_st_off_") as td:
            ui = _write_fixture(
                td,
                hero_extra="<button type='button' id='extraCta' class='st-act'>Second CTA</button>",
                js_body=_BASE_JS + "document.getElementById('extraCta').addEventListener('click', function(){});\n",
            )
            rep = maat_check.check_app(ui, surface="app", rule_prefix="MAAT")
            self.assertEqual([f for f in rep["findings"] if f["rule"] == "MAAT-19"], [])

    def test_maat_19a_knockout_double_primary_cta(self) -> None:
        with tempfile.TemporaryDirectory(prefix="maat_19a_") as td:
            ui = _write_fixture(
                td,
                hero_extra="<button type='button' id='extraCta' class='st-act'>Another CTA</button>",
                js_body=_BASE_JS + "document.getElementById('extraCta').addEventListener('click', function(){});\n",
            )
            rep = maat_check.check_app(ui, surface="storefront", rule_prefix="MAAT")
            m19a = [f for f in rep["findings"] if f["rule"] == "MAAT-19" and "MAAT-19a" in f["detail"]]
            self.assertNotEqual(len(m19a), 0, f"Expected MAAT-19a finding: {rep['findings']}")
            self.assertTrue(all(f.get("suggested_fix") for f in m19a))

    def test_maat_19b_knockout_unlisted_price_and_contradictory_refund_days(self) -> None:
        with tempfile.TemporaryDirectory(prefix="maat_19b_price_") as td:
            ui = _write_fixture(td, hero_extra="<p>Promo add-on $19 today.</p>")
            rep = maat_check.check_app(ui, surface="storefront", rule_prefix="MAAT")
            m19b = [f for f in rep["findings"] if f["rule"] == "MAAT-19" and "MAAT-19b" in f["detail"]]
            self.assertNotEqual(len(m19b), 0, f"Expected MAAT-19b unlisted price finding: {rep['findings']}")

        with tempfile.TemporaryDirectory(prefix="maat_19b_days_") as td:
            ui = _write_fixture(td, hero_extra="<p>30 days, no questions asked; 365-day guarantee.</p>")
            rep = maat_check.check_app(ui, surface="storefront", rule_prefix="MAAT")
            m19b = [f for f in rep["findings"] if f["rule"] == "MAAT-19" and "MAAT-19b" in f["detail"]]
            self.assertNotEqual(len(m19b), 0, f"Expected MAAT-19b 365-day finding: {rep['findings']}")
            self.assertTrue(all(f.get("suggested_fix") for f in m19b))

    def test_maat_19c_knockout_retail_membrane_leaks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="maat_19c_") as td:
            ui = _write_fixture(
                td,
                hero_extra="<p>Send <code>order_id</code> via POST /vpn/api/refund (LIVE TELEMETRY for ID, TR, MY, VN).</p>",
                extra_css=".hero-badge{font-family:ui-monospace,monospace}\n",
            )
            rep = maat_check.check_app(ui, surface="storefront", rule_prefix="MAAT")
            m19c = [f for f in rep["findings"] if f["rule"] == "MAAT-19" and "MAAT-19c" in f["detail"]]
            self.assertGreaterEqual(len(m19c), 5, f"Expected >= 5 MAAT-19c findings: {rep['findings']}")
            self.assertTrue(all(f.get("suggested_fix") for f in m19c))

    def test_maat_19d_knockout_background_motion(self) -> None:
        with tempfile.TemporaryDirectory(prefix="maat_19d_media_") as td:
            ui = _write_fixture(
                td,
                extra_body="<video autoplay loop src='/vpn/api/media/4k.mp4'></video>",
                extra_css="@keyframes pulse{0%{opacity:.5}100%{opacity:1}}\n.st-hero{animation:pulse 2s infinite}\n",
                js_body=_BASE_JS + "setInterval(function(){}, 4000);\n",
            )
            rep = maat_check.check_app(ui, surface="storefront", rule_prefix="MAAT")
            m19d = [f for f in rep["findings"] if f["rule"] == "MAAT-19" and "MAAT-19d" in f["detail"]]
            self.assertGreaterEqual(len(m19d), 5, f"Expected >= 5 MAAT-19d findings: {rep['findings']}")
            self.assertTrue(all(f.get("suggested_fix") for f in m19d))

        with tempfile.TemporaryDirectory(prefix="maat_19d_ok_") as td:
            ui = _write_fixture(
                td,
                extra_body="<video preload='none' poster='data:image/svg+xml,%3Csvg%20xmlns%3D%22http://www.w3.org/2000/svg%22/%3E' controls></video>",
                js_body=_BASE_JS + "function tick(){} function onPlay(){ requestAnimationFrame(tick); }\ndocument.getElementById('heroCta').addEventListener('click', onPlay);\n",
            )
            rep = maat_check.check_app(ui, surface="storefront", rule_prefix="MAAT")
            m19d = [f for f in rep["findings"] if f["rule"] == "MAAT-19" and "MAAT-19d" in f["detail"]]
            self.assertEqual(m19d, [], f"Interactive media/RAF should pass MAAT-19d: {m19d}")

    def test_maat_19e_knockout_missing_proof_slot_or_limit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="maat_19e_limit_") as td:
            ui = _write_fixture(
                td,
                proof_body="<div class='st-bars'><div data-side='before'>1 Mbps</div><div data-side='after' data-claim='wifiMbps' data-claim-val='5.3'>5.3 Mbps</div></div>",
            )
            rep = maat_check.check_app(ui, surface="storefront", rule_prefix="MAAT")
            m19e = [f for f in rep["findings"] if f["rule"] == "MAAT-19" and "MAAT-19e" in f["detail"]]
            self.assertNotEqual(len(m19e), 0, f"Expected MAAT-19e missing .st-limit finding: {rep['findings']}")

        with tempfile.TemporaryDirectory(prefix="maat_19e_side_") as td:
            ui = _write_fixture(
                td,
                proof_body="<div class='st-bars'><div data-side='after' data-claim='wifiMbps' data-claim-val='5.3'>5.3 Mbps</div></div><p class='st-limit'>Limit note.</p>",
            )
            rep = maat_check.check_app(ui, surface="storefront", rule_prefix="MAAT")
            m19e = [f for f in rep["findings"] if f["rule"] == "MAAT-19" and "MAAT-19e" in f["detail"]]
            self.assertNotEqual(len(m19e), 0, f"Expected MAAT-19e missing before side finding: {rep['findings']}")

    def test_maat_19f_knockout_promise_ceiling(self) -> None:
        with tempfile.TemporaryDirectory(prefix="maat_19f_") as td:
            ui = _write_fixture(
                td,
                proof_body=(
                    "<div class='st-bars'>"
                    "<div data-side='before'>94.0 Mbps</div>"
                    "<div data-side='after' data-claim='wifiMbps'>208.5 Mbps</div>"
                    "</div>"
                    "<span data-claim='missingMetric'>99%</span>"
                    "<p class='st-limit'>Limit note.</p>"
                ),
            )
            rep = maat_check.check_app(ui, surface="storefront", rule_prefix="MAAT")
            m19f = [f for f in rep["findings"] if f["rule"] == "MAAT-19" and "MAAT-19f" in f["detail"]]
            self.assertEqual(len(m19f), 2, f"Expected 2 MAAT-19f findings: {rep['findings']}")
            self.assertTrue(all(f.get("suggested_fix") for f in m19f))

    def test_maat_19g_knockout_monthly_equiv_biggest_price(self) -> None:
        with tempfile.TemporaryDirectory(prefix="maat_19g_") as td:
            ui = _write_fixture(
                td,
                hero_extra="<h2 class='st-promise'>$1.00/mo</h2>",
                offer_body=(
                    "<article class='st-ticket'>"
                    "<div class='st-small-price'>$12</div>"
                    "<button type='button' id='offerCta' class='st-act'>Get pass</button>"
                    "</article>"
                ),
            )
            rep = maat_check.check_app(ui, surface="storefront", rule_prefix="MAAT")
            m19g = [f for f in rep["findings"] if f["rule"] == "MAAT-19" and "MAAT-19g" in f["detail"]]
            self.assertNotEqual(len(m19g), 0, f"Expected MAAT-19g finding: {rep['findings']}")
            self.assertTrue(all(f.get("suggested_fix") for f in m19g))

    def test_mirror_storefront_always_exits_zero_and_detects_drift(self) -> None:
        with tempfile.TemporaryDirectory(prefix="maat_mir_st_") as td:
            ui = _write_fixture(
                td,
                hero_extra="<p>Honest pricing with skin in the game.</p><span class='plan-pill'>$1.00/mo</span>",
            )
            proc = subprocess.run(
                [sys.executable, str(HERE / "maat_mirror.py"), "--surface", "storefront", "--ui", str(ui), "--json"],
                cwd=str(HERE),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            mir = json.loads(proc.stdout)
            self.assertTrue(mir["advisory_only"])
            sm = mir["storefront_mirror"]
            self.assertIn("honest", sm["self_praise_hits"])
            self.assertIn("skin in the game", sm["self_praise_hits"])
            self.assertGreater(sm["attention_anchors_above_fold"], 3)


if __name__ == "__main__":
    unittest.main()
