#!/usr/bin/env python3
"""
Counterfactual tests for Maat rules MAAT-12..16, App Forge (maat_forge.py),
template-literal regex tokenization in build_maat.py, and window.Maat runtime surface parity.
"""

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

import build_maat  # noqa: E402
import maat_check  # noqa: E402
import maat_forge  # noqa: E402


class TestMaatForgeAndRules(unittest.TestCase):
    def test_maat_12_async_boot_and_waterfall_counterfactual(self) -> None:
        with tempfile.TemporaryDirectory(prefix="maat12_") as td:
            bad = Path(td) / "bad.html"
            bad.write_text(
                "<!doctype html><html><head>"
                "<link rel='stylesheet' href='./a.css'>"
                "<link rel='stylesheet' href='./b.css'>"
                "<link rel='stylesheet' href='./c.css'>"
                "</head><body>"
                "<script type='module' src='./m1.js'></script>"
                "<script type='module' src='./m2.js'></script>"
                "<script type='module' src='./m3.js'></script>"
                "<script>function render(){} async function boot(){ await fetch('/x'); render(); } boot();</script>"
                "</body></html>",
                encoding="ascii",
            )
            rep = maat_check.check_app(bad, rule_prefix="MAAT")
            m12 = [f for f in rep["findings"] if f["rule"] == "MAAT-12"]
            self.assertGreaterEqual(len(m12), 3, f"Expected >= 3 MAAT-12 findings: {rep['findings']}")
            self.assertTrue(all(f.get("suggested_fix") for f in m12))

            good = Path(td) / "good.html"
            good.write_text(
                "<!doctype html><html><head><link rel='stylesheet' href='./a.css'></head><body>"
                "<script>function render(){} function boot(){ render(); } boot();</script>"
                "</body></html>",
                encoding="ascii",
            )
            rep_ok = maat_check.check_app(good, rule_prefix="MAAT")
            self.assertEqual([f for f in rep_ok["findings"] if f["rule"] == "MAAT-12"], [])

    def test_maat_13_vendor_palette_and_triangle_hex_decoded(self) -> None:
        # Hex-decode vendor palette and SVG path at runtime so 0 literals exist in repo.
        hexes = [bytes.fromhex(h).decode("ascii") for h in ("23343238356634", "23666262633034", "23333461383533", "23656134333335")]
        tri = bytes.fromhex("4d382e35203468376c362031302e35").decode("ascii")
        with tempfile.TemporaryDirectory(prefix="maat13_") as td:
            bad = Path(td) / "clone.html"
            bad.write_text(
                f"<!doctype html><html><head><style>.a{{color:{hexes[0]};background:{hexes[1]};border-color:{hexes[2]};outline-color:{hexes[3]}}}</style></head>"
                f"<body><svg viewBox='0 0 24 24'><path d='{tri}'/></svg></body></html>",
                encoding="ascii",
            )
            rep = maat_check.check_app(bad, rule_prefix="MAAT")
            m13 = [f for f in rep["findings"] if f["rule"] == "MAAT-13"]
            self.assertEqual(len(m13), 2, f"Expected 2 MAAT-13 findings: {rep['findings']}")
            self.assertTrue(all(f.get("suggested_fix") for f in m13))

    def test_maat_14_strict_csp_portability(self) -> None:
        with tempfile.TemporaryDirectory(prefix="maat14_") as td:
            bad = Path(td) / "csp_bad.html"
            bad.write_text(
                "<!doctype html><html><head>"
                "<link rel='stylesheet' href='https://fonts.googleapis.com/css2?family=Inter'>"
                "<style>@import url('https://cdn.jsdelivr.net/npm/x/a.css');</style>"
                "</head><body>"
                "<img src='/assets/a.png' alt='x'>"
                "<iframe src='https://example.com'></iframe>"
                "</body></html>",
                encoding="ascii",
            )
            rep = maat_check.check_app(bad, rule_prefix="MAAT")
            m14 = [f for f in rep["findings"] if f["rule"] == "MAAT-14"]
            self.assertGreaterEqual(len(m14), 4, f"Expected >= 4 MAAT-14 findings: {rep['findings']}")
            self.assertTrue(all(f.get("suggested_fix") for f in m14))

    def test_maat_15_mobile_row_and_swipe_scoping(self) -> None:
        with tempfile.TemporaryDirectory(prefix="maat15_") as td:
            bad = Path(td) / "bad_m15.html"
            bad.write_text(
                "<!doctype html><html><head><style>"
                ".inbox-row { display: flex; }"
                ".msg-swipe-wrap { display: block; }"
                "</style></head><body>"
                "<svg><text x='50' y='50'>raw</text></svg>"
                "<script>function draw(s,a,b){ var x=(a+b)/2; return svg('text',{x:x},'lbl'); }</script>"
                "</body></html>",
                encoding="ascii",
            )
            rep_bad = maat_check.check_app(bad, rule_prefix="MAAT")
            m15_bad = [f for f in rep_bad["findings"] if f["rule"] == "MAAT-15"]
            self.assertGreaterEqual(len(m15_bad), 3, f"Expected >= 3 MAAT-15 findings: {rep_bad['findings']}")

            # Verify no false positives on desktop .admin-list-item, descendant swipe state selectors,
            # or merged base + mobile @media declarations.
            good = Path(td) / "good_m15.html"
            good.write_text(
                "<!doctype html><html><head><style>"
                ".admin-list-item { display: flex; }"
                ".msg-swipe-wrap { display: contents; }"
                "@media (max-width: 768px) {"
                "  .msg-swipe-wrap { display: block; flex-shrink: 0; overflow: hidden; touch-action: pan-y; }"
                "  .msg-swipe-wrap.swiping-left .swipe-bg-trash { opacity: 1; }"
                "  .inbox-row { display: flex; flex-shrink: 0; touch-action: pan-y; }"
                "}"
                "</style></head><body></body></html>",
                encoding="ascii",
            )
            rep_good = maat_check.check_app(good, rule_prefix="MAAT")
            self.assertEqual([f for f in rep_good["findings"] if f["rule"] == "MAAT-15"], [])

    def test_maat_17_native_bridge_and_disclosure_counterfactual(self) -> None:
        with tempfile.TemporaryDirectory(prefix="maat17_") as td:
            # 1. Compliant Desktop loopback HTML (#cap= + history.replaceState + X-Blind-Cap)
            good_desk = Path(td) / "good_desk.html"
            good_desk.write_text(
                "<!doctype html><html><head></head><body><script>"
                "var cap=(location.hash.match(/cap=([0-9a-f]+)/)||[])[1]||'';"
                "if(location.hash){history.replaceState(null,'',location.pathname);}"
                "function toggle(){return fetch('/api/toggle',{method:'POST',headers:{'X-Blind-Cap':cap}});}"
                "</script></body></html>",
                encoding="ascii",
            )
            rep_desk = maat_check.check_app(good_desk, rule_prefix="MAAT")
            self.assertEqual([f for f in rep_desk["findings"] if f["rule"] == "MAAT-17"], [])

            # 2. Compliant Mobile zero-port VPN HTML (cap + seq + Prominent Disclosure gate)
            good_mob = Path(td) / "good_mob.html"
            good_mob.write_text(
                "<!doctype html><html><head></head><body>"
                "<div id='prominent-disclosure'>BlindVPN collects zero logs.</div>"
                "<script>"
                "var seq=0,cap='0123456789abcdef0123456789abcdef';"
                "function accept_disclosure(){return window.BlindNative.invoke(JSON.stringify({cmd:'accept_disclosure',seq:++seq,cap:cap}));}"
                "function connectVpn(){return window.BlindNative.invoke(JSON.stringify({cmd:'connect',seq:++seq,cap:cap}));}"
                "</script></body></html>",
                encoding="ascii",
            )
            rep_mob = maat_check.check_app(good_mob, surface="vpn", rule_prefix="MAAT")
            self.assertEqual([f for f in rep_mob["findings"] if f["rule"] == "MAAT-17"], [])

            # 3. Counterfactual knockouts: EACH violation must trigger >= 1 MAAT-17 finding
            knockouts = (
                (
                    "query_cap_leak.html",
                    "app",
                    "<!doctype html><html><body><script>"
                    "var c=new URLSearchParams(location.search).get('cap');"
                    "fetch('/api/status?cap='+c);"
                    "</script></body></html>",
                ),
                (
                    "unscrubbed_hash_cap.html",
                    "app",
                    "<!doctype html><html><body><script>"
                    "var cap=location.hash.slice(5);"
                    "fetch('/api/toggle',{method:'POST',headers:{'X-Blind-Cap':cap}});"
                    "</script></body></html>",
                ),
                (
                    "unauth_loopback_mutator.html",
                    "app",
                    "<!doctype html><html><body><script>"
                    "fetch('http://127.0.0.1:10880/api/toggle',{method:'POST',body:'{}'});"
                    "</script></body></html>",
                ),
                (
                    "native_missing_cap_seq.html",
                    "app",
                    "<!doctype html><html><body><script>"
                    "window.BlindNative.invoke(JSON.stringify({cmd:'toggle'}));"
                    "</script></body></html>",
                ),
                (
                    "missing_vpn_disclosure.html",
                    "vpn",
                    "<!doctype html><html><body><script>"
                    "var seq=0,cap='0123456789abcdef0123456789abcdef';"
                    "function connectVpn(){return window.BlindNative.invoke(JSON.stringify({cmd:'connect',seq:++seq,cap:cap}));}"
                    "</script></body></html>",
                ),
            )
            for fname, surf, html in knockouts:
                p = Path(td) / fname
                p.write_text(html, encoding="ascii")
                rep = maat_check.check_app(p, surface=surf, rule_prefix="MAAT")
                m17 = [f for f in rep["findings"] if f["rule"] == "MAAT-17"]
                self.assertNotEqual(len(m17), 0, f"Knockout {fname} failed to trigger MAAT-17: {rep['findings']}")
                self.assertTrue(all(f.get("suggested_fix") for f in m17))

    def test_template_literal_with_regex_containing_backtick(self) -> None:
        src = "const s = `a ${x.replace(/`/g, '\\\\`')} b`; function ok() { return s; }"
        toks = build_maat.tokenize_js(src)
        self.assertTrue(any(k == "ident" and v == "ok" for k, v, _ in toks))

    def test_bad_legacy_vs_forged_workspace_and_all_archetypes(self) -> None:
        bad_path = HERE / "examples" / "app-forge" / "bad_legacy_app.html"
        bad_rep = maat_check.check_app(bad_path, rule_prefix="MAAT")
        bad_12_14 = [f for f in bad_rep["findings"] if f["rule"] in ("MAAT-12", "MAAT-13", "MAAT-14")]
        self.assertGreaterEqual(len(bad_12_14), 4, f"Expected >= 4 MAAT-12..14 findings: {bad_rep['findings']}")
        self.assertTrue(all(f.get("suggested_fix") for f in bad_12_14))

        spec = json.loads((HERE / "examples" / "app-forge" / "workspace_spec.json").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory(prefix="maat_forge_test_") as td:
            out_ws = Path(td) / "ws"
            maat_forge.forge_app(spec, out_ws)
            ver = maat_forge.verify_forged_app(out_ws, browser=True)
            self.assertTrue(ver["static"]["ok"], f"Static findings: {ver['static']['findings']}")
            self.assertTrue(ver["browser"]["ok"], f"Browser findings: {ver['browser']}")
            for vp in ("desktop", "mobile"):
                v = ver["browser"]["viewports"][vp]
                self.assertTrue(v["maat_ok"])
                self.assertEqual(v["findings_count"], 0)
                self.assertLess(v["mount_ms"], 15.0)

            # Verify all 4 archetypes forge cleanly and sql-studio passes live browser ERD pill lint.
            for arch in maat_forge.ARCHETYPES:
                out_a = Path(td) / arch
                maat_forge.forge_app({"name": f"Test {arch}", "archetype": arch, "brandColor": "#38bdf8"}, out_a)
                ver_a = maat_forge.verify_forged_app(out_a, browser=(arch == "sql-studio"))
                self.assertTrue(ver_a["ok"], f"{arch} verification failed: {ver_a}")

    def test_maat_self_audit_and_runtime_surface(self) -> None:
        self_rep = maat_check.run_self_audit(HERE)
        self.assertTrue(self_rep["ok"], f"Self audit failed: {self_rep['findings']}")
        self.assertEqual(set(self_rep["forged_archetypes"]), set(maat_forge.ARCHETYPES))

        # Verify window.Maat runtime surface and intrinsics in Node (zero legacy BlindUI alias)
        proc = subprocess.run(
            [
                "node",
                "-e",
                "globalThis.window = globalThis;"
                "require('./maat.min.js');"
                "require('./maat-kit.min.js');"
                "require('./maat-layout-lint.min.js');"
                "if (typeof window.Maat !== 'object') process.exit(2);"
                "if (typeof window.BlindUI !== 'undefined') process.exit(6);"
                "if (typeof window.Maat.lintLayout !== 'function') process.exit(3);"
                "if (typeof window.Maat.kit !== 'object') process.exit(4);"
                "if (typeof window.Maat.mountSafe !== 'function') process.exit(5);",
            ],
            cwd=str(HERE),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"Node alias check failed: {proc.stderr}")

    def test_maat_18_apca_legibility_reduced_motion_and_mirror_advisory_brake(self) -> None:
        with tempfile.TemporaryDirectory(prefix="maat18_") as td:
            # 1. Counterfactual: unreadable grey-on-obsidian + unguarded @keyframes triggers MAAT-18
            bad = Path(td) / "bad_m18.html"
            bad.write_text(
                "<!doctype html><html><head><style>"
                "@keyframes spin { 0% { transform: rotate(0deg); } 100% { transform: rotate(360deg); } }"
                ".ghost { color: #2b3242; background-color: #090b10; font-size: 13px; }"
                "</style></head><body><p class='ghost'>Hard to read</p></body></html>",
                encoding="ascii",
            )
            rep_bad = maat_check.check_app(bad)
            m18_bad = [f for f in rep_bad["findings"] if f["rule"] == "MAAT-18"]
            self.assertGreaterEqual(len(m18_bad), 2, f"Expected >= 2 MAAT-18 findings: {rep_bad['findings']}")
            self.assertTrue(all(f.get("suggested_fix") for f in m18_bad))

            # 2. Compliant: crisp APCA contrast + prefers-reduced-motion guard -> 0 MAAT-18 findings
            good = Path(td) / "good_m18.html"
            good.write_text(
                "<!doctype html><html><head><style>"
                "@keyframes spin { 0% { transform: rotate(0deg); } 100% { transform: rotate(360deg); } }"
                ".crisp { color: #f1f5f9; background-color: #090b10; font-size: 14px; }"
                "@media (prefers-reduced-motion: reduce) { * { animation: none !important; } }"
                "</style></head><body><p class='crisp'>Readable obsidian</p></body></html>",
                encoding="ascii",
            )
            rep_good = maat_check.check_app(good)
            m18_good = [f for f in rep_good["findings"] if f["rule"] == "MAAT-18"]
            self.assertEqual(m18_good, [], f"Expected 0 MAAT-18 findings: {m18_good}")
            self.assertNotEqual(len(m18_bad), len(m18_good))

            # 3. Anti-Strathern Safety Brake: maat_mirror.py ALWAYS exits 0 even on bad HTML
            proc = subprocess.run(
                [sys.executable, str(HERE / "maat_mirror.py"), "--ui", str(bad), "--json"],
                cwd=str(HERE),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"maat_mirror must never block CI: {proc.stderr}")
            mirror_rep = json.loads(proc.stdout)
            self.assertTrue(mirror_rep["advisory_only"])
            self.assertFalse(mirror_rep["reduced_motion_guarded"])
            self.assertIsNotNone(mirror_rep["apca_min_lc"])
            self.assertLess(mirror_rep["apca_min_lc"], 60.0)


if __name__ == "__main__":
    unittest.main()
