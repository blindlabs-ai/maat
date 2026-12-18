"""Tests for MAAT-29 Composable Spec Pipeline & Auto-Generated Spec Sheets."""

from __future__ import annotations

import http.server
import socketserver
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from maat_e2e.live_probe import run_live_chrome_audit
from maat_e2e.spec_pipeline import (
    MaatSpecPipeline,
    SpecFinding,
    emit_spec_expr,
    parse_spec_expr,
)


class TestMaat29SpecPipeline(unittest.TestCase):
    def test_spec_roundtrip_and_zero_product_hardcoding(self) -> None:
        sample = [
            "maat-spec",
            ":version", 1,
            ":surface", "app",
            ["routes", "/api/health", "/api/bootstrap"],
            ["node", ":tag", "header", ":class", "head-bar", ":active", True, ":count", 3],
        ]
        encoded = emit_spec_expr(sample)
        decoded = parse_spec_expr(encoded)
        self.assertEqual(decoded, sample)
        self.assertNotEqual(encoded, emit_spec_expr(["maat-spec", ":version", 2]))

        for mod_name in ("spec_pipeline.py", "live_probe.py"):
            src_path = ROOT / "maat_e2e" / mod_name
            raw = src_path.read_text(encoding="utf-8")
            self.assertLess(len(raw.encode("utf-8")), 40960)
            self.assertTrue(raw.isascii())
            for forbidden in ("blindchat", "blindvpn", "blindops", "blindmail", "blindlabs", "blindcall", "fractal", "classical"):
                self.assertNotIn(forbidden, raw.lower())

    def test_counterfactual_grid_overflow_flex_crush_and_hierarchy_laws(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "broken.css").write_text(
                ".sb-grid { display: grid; grid-template-columns: 1fr 1fr; }\n"
                ".sb-full { width: 100%; }\n"
                ".head-right { display: flex; gap: 6px; }\n"
                ".composer { display: flex; gap: 8px; }\n"
                ".col-form { display: flex; flex-direction: column; gap: 6px; }\n"
                ".inp { width: 100%; }\n"
                ".btn { white-space: nowrap; }\n",
                encoding="utf-8",
            )
            (d / "broken.html").write_text(
                '<!doctype html><html><head><link rel="stylesheet" href="/broken.css"></head><body>'
                '<aside><div class="sb-grid"><button id="bDl" class="btn btn-pri sb-full">Download Desktop App</button></div></aside>'
                '<header><div class="head-right">'
                '<button id="h1" class="btn btn-pri">One</button>'
                '<button id="h2" class="btn">Two</button><button id="h3" class="btn">Three</button>'
                '<button id="h4" class="btn">Four</button><button id="h5" class="btn">Five</button>'
                '<button id="h6" class="btn">Six</button><button id="h7" class="btn">Seven</button>'
                '<button id="h8" class="btn">Eight</button>'
                '</div></header>'
                '<form class="composer"><input type="text" class="inp"><button id="bAsk" class="btn">Ask Helper</button></form>'
                '<form class="col-form"><input type="text" class="inp"><button id="bCol" class="btn">Submit Column</button></form>'
                '</body></html>',
                encoding="utf-8",
            )
            rep_bad = MaatSpecPipeline.from_files(d / "broken.html").with_default_laws().verify()
            self.assertFalse(rep_bad["ok"])
            subrules = {f["subrule"] for f in rep_bad["findings"]}
            self.assertIn("MAAT-29a", subrules)
            self.assertIn("MAAT-29b", subrules)
            self.assertIn("MAAT-29c", subrules)
            self.assertFalse(any("bCol" in f["detail"] for f in rep_bad["findings"]))

            (d / "clean.css").write_text(
                ".sb-grid { display: grid; grid-template-columns: 1fr 1fr; }\n"
                ".sb-full { grid-column: 1 / -1; width: 100%; }\n"
                ".head-right { display: flex; gap: 6px; }\n"
                ".composer { display: flex; gap: 8px; }\n"
                ".inp { flex: 1 1 auto; width: 100%; min-width: 0; }\n"
                ".composer .btn { flex: 0 0 auto; white-space: nowrap; }\n",
                encoding="utf-8",
            )
            (d / "clean.html").write_text(
                '<!doctype html><html><head><link rel="stylesheet" href="/clean.css"></head><body>'
                '<aside><div class="sb-grid"><button id="bDl" class="btn sb-full">Download Desktop App</button></div></aside>'
                '<header><div class="head-right">'
                '<button id="h1" class="btn btn-pri">Primary</button>'
                '<button id="h2" class="btn">Two</button><button id="h3" class="btn">Three</button>'
                '</div></header>'
                '<form class="composer"><input type="text" class="inp"><button id="bAsk" class="btn">Ask Helper</button></form>'
                '</body></html>',
                encoding="utf-8",
            )
            rep_ok = MaatSpecPipeline.from_files(d / "clean.html").with_default_laws().verify()
            self.assertTrue(rep_ok["ok"], rep_ok["findings"])
            self.assertNotEqual(rep_bad["spec_sha256"], rep_ok["spec_sha256"])

            def forbid_text_mw(node, env):
                if node.tag == "button" and "Primary" in node.text:
                    return node, [
                        SpecFinding(
                            rule="MAAT-EXT",
                            subrule="CUSTOM-01",
                            detail="Custom middleware flagged button text 'Primary'",
                            suggested_fix="Rename button",
                            file=env.ui_path,
                            line=str(node.line),
                        )
                    ]
                return node, []

            rep_ext = MaatSpecPipeline.from_files(d / "clean.html").with_default_laws().use(forbid_text_mw).verify()
            self.assertFalse(rep_ext["ok"])
            self.assertEqual(rep_ext["findings"][0]["rule"], "MAAT-EXT")

    def test_cli_spec_pipeline_flag_and_emit_spec(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_spec = Path(td) / "out.maat.spec"
            ui_file = Path(td) / "ok.html"
            ui_file.write_text(
                '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Demo</title></head>'
                '<body><main><button type="button" id="b1">Go</button></main></body></html>',
                encoding="utf-8",
            )
            proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "maat_check.py"),
                    "--ui", str(ui_file),
                    "--spec-pipeline",
                    "--emit-spec", str(out_spec),
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertTrue(out_spec.is_file(), proc.stderr)
            parsed = parse_spec_expr(out_spec.read_text(encoding="utf-8"))
            self.assertEqual(parsed[0], "maat-spec")

    def test_static_shell_chrome_css_counterfactual(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "no_shell.html").write_text(
                "<!doctype html><html><body><x-topbar></x-topbar><main><button type='button'>Go</button></main></body></html>",
                encoding="utf-8",
            )
            rep_bad = MaatSpecPipeline.from_files(d / "no_shell.html").with_default_laws().verify()
            self.assertFalse(rep_bad["ok"])
            self.assertTrue(any("x-topbar" in f["detail"] for f in rep_bad["findings"]))

            (d / "with_shell.html").write_text(
                "<!doctype html><html><head><link rel='stylesheet' href='/shared/mesh/v1/mesh.css'></head>"
                "<body><x-topbar></x-topbar><main><button type='button'>Go</button></main></body></html>",
                encoding="utf-8",
            )
            rep_ok = MaatSpecPipeline.from_files(d / "with_shell.html").with_default_laws().verify()
            self.assertTrue(rep_ok["ok"], rep_ok["findings"])
            self.assertNotEqual(rep_bad["ok"], rep_ok["ok"])

    def test_unified_live_probe_svg_img_singleton_and_auto_rtc_escalation(self) -> None:
        pages = {
            "/bad_svg": (
                "<!doctype html><html><body>"
                "<x-topbar style='display:block'><svg viewBox='0 0 24 24'><circle cx='12' cy='12' r='10'/></svg></x-topbar>"
                "</body></html>"
            ),
            "/ok_svg": (
                "<!doctype html><html><head><meta name='viewport' content='width=device-width, initial-scale=1'><style>"
                "x-topbar{display:flex;height:44px;align-items:center} x-topbar svg{width:16px;height:16px}"
                "</style></head><body>"
                "<x-topbar><svg viewBox='0 0 24 24'><circle cx='12' cy='12' r='10'/></svg></x-topbar>"
                "</body></html>"
            ),
            "/bad_bus": (
                "<!doctype html><html><head><script>"
                "window.Maat={akasha:{subscribe:function(){},publish:function(){}}};"
                "setTimeout(function(){ window.Maat.akasha={subscribe:function(){},publish:function(){}}; }, 120);"
                "</script></head><body><main><img src='/missing.png' alt='broken'></main></body></html>"
            ),
            "/blank_rtc": (
                "<!doctype html><html><body>"
                "<button type='button'>Join now</button>"
                "<video id='vRemote' autoplay playsinline style='width:320px;height:180px'></video>"
                "</body></html>"
            ),
            "/bad_pwa": (
                "<!doctype html><html><head><link rel='manifest' href='/bad.webmanifest'></head>"
                "<body><div style='width:600px;height:20px'>wide mobile overflow</div></body></html>"
            ),
            "/bad.webmanifest": '{"name":"Broken","display":"browser","icons":[]}',
        }

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                path = self.path.split("?", 1)[0]
                if path not in pages:
                    self.send_response(404)
                    self.end_headers()
                    return
                body = pages[path].encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, _fmt: str, *_args: object) -> None:
                pass

        with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler) as srv:
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                with tempfile.TemporaryDirectory() as td:
                    ui_p = Path(td) / "probe.html"
                    ui_p.write_text(pages["/ok_svg"], encoding="utf-8")

                    # 1. Giant SVG + topbar blowup caught vs clean pass
                    rep_bad = MaatSpecPipeline.from_files(ui_p, chrome_url=f"http://127.0.0.1:{port}/bad_svg").with_default_laws().verify()
                    rep_ok = MaatSpecPipeline.from_files(ui_p, chrome_url=f"http://127.0.0.1:{port}/ok_svg").with_default_laws().verify()
                    self.assertFalse(rep_bad["ok"], "giant unsized SVG in topbar must fail MAAT-29e")
                    self.assertTrue(any("svg" in f["detail"].lower() or "topbar" in f["detail"].lower() for f in rep_bad["findings"]))
                    self.assertTrue(rep_ok["ok"], rep_ok["findings"])
                    self.assertNotEqual(rep_bad["ok"], rep_ok["ok"])

                    # 2. Clobbered singleton bus + broken <img> + HTTP 404 caught implicitly
                    bus_findings, _ = run_live_chrome_audit(f"http://127.0.0.1:{port}/bad_bus", str(ui_p), timeout_s=3.0)
                    details = " ".join(f["detail"].lower() for f in bus_findings)
                    self.assertIn("singleton", details, bus_findings)
                    self.assertIn("404", details, bus_findings)

                    # 3. Auto-escalation to 2-peer WebRTC WITHOUT force_rtc flag!
                    rtc_findings, rtc_meta = run_live_chrome_audit(
                        f"http://127.0.0.1:{port}/blank_rtc",
                        str(ui_p),
                        force_rtc=False,
                        timeout_s=2.0,
                    )
                    self.assertTrue(rtc_meta.get("rtc_escalated"), "DOM with <video>+Join must auto-escalate without flags")
                    self.assertTrue(len(rtc_findings) >= 2, rtc_findings)

                    # 4. Mobile (390x844) overflow + broken PWA manifest caught implicitly
                    pwa_findings, _ = run_live_chrome_audit(f"http://127.0.0.1:{port}/bad_pwa", str(ui_p), timeout_s=3.0)
                    pwa_det = " ".join(f["detail"].lower() for f in pwa_findings)
                    self.assertIn("mobile", pwa_det, pwa_findings)
                    self.assertIn("pwa manifest", pwa_det, pwa_findings)
                    self.assertIn("apple-touch-icon", pwa_det, pwa_findings)
            finally:
                srv.shutdown()


if __name__ == "__main__":
    unittest.main()
