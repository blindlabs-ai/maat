#!/usr/bin/env python3
"""Executable counterfactual falsifiers for the Maat-IR dual compiler (maat_native_gen.py)."""

from __future__ import annotations

import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parents[1]
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import maat_check  # noqa: E402
import maat_native_gen as mng  # noqa: E402

IR_PATH = _HERE / "examples" / "native-cockpit" / "blindvpn_cockpit.ir.json"

# Verbatim 64-byte StateAtom64 golden printed by @atom-builder (#71)
GOLDEN_ATOM_HEX = (
    "04000000020003020200000001000700"
    "88776655443322110807060504030201"
    "0000003f0000803e0000003e00000000"
    "a43800002a0000007800000081067ab9"
)
GOLDEN_ATOM_BYTES = bytes.fromhex(GOLDEN_ATOM_HEX)


def _find_chrome() -> str | None:
    for name in ("google-chrome", "chromium", "chromium-browser"):
        found = shutil.which(name)
        if found:
            return found
    return None


def _flip_tun_state(atom64: bytes, new_state: int) -> bytes:
    buf = bytearray(atom64)
    buf[4] = new_state & 0xFF
    chk = mng.fnv1a32(bytes(buf[4:60]))
    buf[60:64] = struct.pack("<I", chk)
    return bytes(buf)


class TestMaatNativeGen(unittest.TestCase):
    def test_determinism_and_hygiene(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_a = Path(td) / "a"
            out_b = Path(td) / "b"
            rep_a = mng.compile_cockpit(IR_PATH, out_a)
            rep_b = mng.compile_cockpit(IR_PATH, out_b)
            self.assertTrue(rep_a["ok"] and rep_b["ok"])
            self.assertEqual(rep_a["files"], rep_b["files"])

            expected_files = {
                "web/index.html",
                "web/app.js",
                "web/app.css",
                "web/maat.min.js",
                "web/maat-tokens.css",
                "web/maat-layout-lint.min.js",
                "native/state_atom.h",
                "native/cockpit_sdf.glsl",
                "native/cockpit_sdf.wgsl",
                "native/CockpitAccessibilityHelper.kt",
            }
            self.assertEqual(set(rep_a["files"].keys()), expected_files)

            a11y_kt = (out_a / "native/CockpitAccessibilityHelper.kt").read_text("ascii")
            self.assertIn("ExploreByTouchHelper", a11y_kt)
            self.assertIn("Prominent Disclosure", a11y_kt)
            self.assertIn("NODE_ORB", a11y_kt)

            # Verify shader byte ceilings, pure 7-bit ASCII, zero dot-clamp, zero backdrop-filter
            for rel in ("native/cockpit_sdf.glsl", "native/cockpit_sdf.wgsl"):
                raw = (out_a / rel).read_bytes()
                self.assertLessEqual(len(raw), 2500, f"{rel} exceeded 2500 B: {len(raw)}")
                text = raw.decode("ascii")
                self.assertNotIn("." + "clamp(", text)
                self.assertNotIn("backdrop-filter", text)
                self.assertNotIn("texture(", text)
                self.assertNotIn("sampler", text)
                self.assertIn("u_res", text)
                self.assertIn("u_ssm", text)

            self.assertIn("#version 300 es", (out_a / "native/cockpit_sdf.glsl").read_text("ascii"))
            self.assertIn("@fragment", (out_a / "native/cockpit_sdf.wgsl").read_text("ascii"))

            # Verify strict CSP default-src 'none' in web/index.html
            idx_html = (out_a / "web/index.html").read_text("ascii")
            self.assertIn("default-src 'none'", idx_html)

            # Verify ASCII + zero dot-clamp on source files and all generated outputs
            for p in (_HERE / "maat_native_gen.py", IR_PATH, _HERE / "tests" / "test_maat_native_gen.py"):
                raw = p.read_bytes()
                self.assertEqual(sum(1 for b in raw if b > 0x7F), 0, f"non-ASCII in {p.name}")
                self.assertNotIn("." + "clamp(", raw.decode("ascii"))

    def test_c11_abi_static_asserts_and_golden_decode(self) -> None:
        self.assertEqual(len(GOLDEN_ATOM_BYTES), 64)
        self.assertEqual(GOLDEN_ATOM_BYTES[4], 2)
        self.assertEqual(GOLDEN_ATOM_BYTES[16:24], bytes.fromhex("8877665544332211"))
        self.assertEqual(GOLDEN_ATOM_BYTES[32:36], bytes.fromhex("0000003f"))
        repacked = mng.pack_state_atom64(
            seq=4,
            tun_state=2,
            err_code=0,
            flags=0x03,
            hops=2,
            last_action_seq=2,
            disclosure_ver=1,
            route_id=7,
            rx_bytes=0x1122334455667788,
            tx_bytes=0x0102030405060708,
            ssm=(0.5, 0.25, 0.125, 0.0),
            rtt_us=14500,
            uptime_s=42,
            frame_tick=120,
        )
        self.assertEqual(repacked.hex(), GOLDEN_ATOM_HEX)

        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "out"
            mng.compile_cockpit(IR_PATH, out)
            hdr = out / "native" / "state_atom.h"
            hdr_text = hdr.read_text("ascii")
            self.assertGreaterEqual(hdr_text.count("offsetof(StateAtom64,"), 15)
            self.assertGreaterEqual(hdr_text.count("offsetof(ActionSlot16,"), 6)

            # Strict C11 syntax + _Static_assert check directly on state_atom.h
            chk = subprocess.run(
                ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-fsyntax-only", "-x", "c", str(hdr)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(chk.returncode, 0, f"cc -fsyntax-only failed:\n{chk.stderr}")

            # Compile and execute live C11 counterfactual decoding GOLDEN_ATOM_BYTES
            c_bytes = ", ".join(f"0x{b:02x}u" for b in GOLDEN_ATOM_BYTES)
            driver = Path(td) / "abi_probe.c"
            exe = Path(td) / "abi_probe"
            driver.write_text(
                f"""#include <stdio.h>
#include <string.h>
#include "state_atom.h"

int main(void) {{
    const uint8_t raw[64] = {{ {c_bytes} }};
    StateAtom64 atom;
    memcpy(&atom, raw, sizeof(atom));
    if (atom.seq != 4u) return 10;
    if (atom.tun_state != 2u) return 11;
    if (atom.err_code != 0u || atom.flags != 3u || atom.hops != 2u) return 15;
    if (atom.last_action_seq != 2u || atom.disclosure_ver != 1u || atom.route_id != 7u) return 16;
    if (atom.rx_bytes != 0x1122334455667788ULL) return 12;
    if (atom.tx_bytes != 0x0102030405060708ULL) return 17;
    if (atom.ssm[0] != 0.5f || atom.ssm[1] != 0.25f || atom.ssm[2] != 0.125f || atom.ssm[3] != 0.0f) return 13;
    if (atom.rtt_us != 14500u || atom.uptime_s != 42u || atom.frame_tick != 120u) return 18;
    if (atom.check != 0xb97a0681u || atom.check != maat_atom_fnv1a32(&atom)) return 14;
    return 0;
}}
""",
                encoding="ascii",
            )
            comp = subprocess.run(
                ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", f"-I{out / 'native'}", str(driver), "-o", str(exe)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(comp.returncode, 0, f"C probe compile failed:\n{comp.stderr}")
            run = subprocess.run([str(exe)], capture_output=True, text=True, check=False)
            self.assertEqual(run.returncode, 0, f"C probe runtime failed rc={run.returncode}")

    def test_web_static_maat_check_vpn_surface(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "out"
            mng.compile_cockpit(IR_PATH, out)
            rep = maat_check.check_app(
                ui_path=out / "web" / "index.html",
                server_path=None,
                surface="vpn",
                maat_path=out / "web" / "maat.min.js",
                rule_prefix="MAAT",
            )
            self.assertTrue(rep["ok"], f"maat_check VPN findings: {rep['findings']}")
            self.assertEqual(rep["findings_count"], 0, f"Expected 0 findings: {rep['findings']}")

    def test_playwright_live_all_four_states_and_golden_counterfactual(self) -> None:
        try:
            from playwright.sync_api import sync_playwright
        except ImportError as exc:
            self.skipTest(f"playwright unavailable: {exc}")

        chrome = _find_chrome()
        launch_kwargs = {"headless": True}
        if chrome:
            launch_kwargs["executable_path"] = chrome

        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "out"
            mng.compile_cockpit(IR_PATH, out)
            index_uri = (out / "web" / "index.html").as_uri()

            with sync_playwright() as p:
                browser = p.chromium.launch(**launch_kwargs)
                ctx = browser.new_context(
                    viewport={"width": 390, "height": 844},
                    has_touch=True,
                    is_mobile=True,
                )
                page = ctx.new_page()
                errors: list[str] = []
                page.on("pageerror", lambda err: errors.append(f"pageerror:{err}"))
                page.on("console", lambda msg: errors.append(f"console:{msg.text}") if msg.type == "error" else None)

                try:
                    page.goto(index_uri, wait_until="load")

                    # 1. Golden counterfactual: feed tun_state=2 hex -> assert Connecting, then flip byte 4 to 3 -> assert change
                    res_conn = page.evaluate(
                        """(hexStr) => {
                          const atom = window.MaatCockpit.applyAtomBytes(hexStr);
                          return {
                            atom,
                            badge: document.getElementById("cockpit-state-badge")?.textContent || "",
                            headline: document.getElementById("cockpit-state-headline")?.textContent || "",
                            lint: window.Maat.lintLayout(document.body)
                          };
                        }""",
                        GOLDEN_ATOM_HEX,
                    )
                    self.assertEqual(res_conn["atom"]["tun_state"], 2)
                    self.assertEqual(res_conn["atom"]["rx_bytes_hex"], "0x1122334455667788")
                    self.assertAlmostEqual(res_conn["atom"]["ssm"][0], 0.5, places=6)
                    self.assertTrue(res_conn["atom"]["check_ok"])
                    self.assertIn("Connecting", res_conn["badge"])
                    self.assertIn("Connecting", res_conn["headline"])
                    self.assertEqual(res_conn["lint"], [])

                    flipped_hex = _flip_tun_state(GOLDEN_ATOM_BYTES, 3).hex()
                    res_prot = page.evaluate(
                        """(hexStr) => {
                          const atom = window.MaatCockpit.applyAtomBytes(hexStr);
                          return {
                            atom,
                            badge: document.getElementById("cockpit-state-badge")?.textContent || "",
                            headline: document.getElementById("cockpit-state-headline")?.textContent || "",
                            lint: window.Maat.lintLayout(document.body)
                          };
                        }""",
                        flipped_hex,
                    )
                    self.assertEqual(res_prot["atom"]["tun_state"], 3)
                    self.assertTrue(res_prot["atom"]["check_ok"])
                    self.assertIn("Protected", res_prot["badge"])
                    self.assertNotEqual(res_conn["headline"], res_prot["headline"])
                    self.assertNotEqual(res_conn["badge"], res_prot["badge"])
                    self.assertEqual(res_prot["lint"], [])

                    # 2. All 4 tun_state vectors (0, 1, 2, 3) at 390x844 with zero Maat.lintLayout findings
                    state_vectors = [
                        (0, "Disclosure", mng.pack_state_atom64(seq=2, tun_state=0, flags=0, hops=2, route_id=1)),
                        (1, "Disconnected", mng.pack_state_atom64(seq=4, tun_state=1, flags=1, hops=2, route_id=1)),
                        (2, "Connecting", GOLDEN_ATOM_BYTES),
                        (3, "Protected", mng.pack_state_atom64(
                            seq=8, tun_state=3, flags=7, hops=2, route_id=2,
                            rx_bytes=2048000, tx_bytes=512000, ssm=(1.0, 0.0, 0.8, 0.0),
                            rtt_us=14200, uptime_s=185, frame_tick=900,
                        )),
                    ]
                    seen_badges: list[str] = []
                    for code, expected_word, vec in state_vectors:
                        snap = page.evaluate(
                            """(arr) => {
                              const atom = window.MaatCockpit.applyAtomBytes(new Uint8Array(arr));
                              return {
                                tunState: atom.tun_state,
                                checkOk: atom.check_ok,
                                dataState: document.getElementById("app").getAttribute("data-state"),
                                badge: document.getElementById("cockpit-state-badge")?.textContent || "",
                                bodyText: document.body.textContent || "",
                                hasDisclosure: !!document.getElementById("prominent-disclosure"),
                                lint: window.Maat.lintLayout(document.body)
                              };
                            }""",
                            list(vec),
                        )
                        self.assertEqual(snap["tunState"], code)
                        self.assertTrue(snap["checkOk"])
                        self.assertEqual(snap["dataState"], str(code))
                        self.assertIn(expected_word, snap["badge"])
                        self.assertEqual(snap["hasDisclosure"], code == 0)
                        self.assertEqual(snap["lint"], [], f"State {code} layout findings: {snap['lint']}")
                        seen_badges.append(snap["badge"])

                    self.assertEqual(len(set(seen_badges)), 4, f"Expected 4 distinct state badges, got {seen_badges}")

                    # 3. ActionSlot16 counterfactual: disclosure click emits op=1, does NOT self-promote tun_state
                    page.evaluate(
                        "(arr) => window.MaatCockpit.applyAtomBytes(new Uint8Array(arr))",
                        list(state_vectors[0][2]),
                    )
                    page.locator("#accept_disclosure").click()
                    act0 = page.evaluate(
                        """() => {
                          const st = window.MaatCockpit.getState();
                          let rejectedBadOp = false;
                          try { window.MaatCockpit.encodeAction(99, 0, 0, 0); } catch (_) { rejectedBadOp = true; }
                          const nextSsm = window.MaatCockpit.stepSsm(1 / 60);
                          return { st, rejectedBadOp, nextSsm };
                        }"""
                    )
                    slot_bytes = bytes(act0["st"]["lastAction"])
                    self.assertEqual(len(slot_bytes), 16)
                    a_seq, a_op, a_arg0, a_arg1, a_tag, a_res = struct.unpack("<IBBHII", slot_bytes)
                    self.assertGreaterEqual(a_seq, 1)
                    self.assertEqual(a_op, 1)
                    self.assertEqual(a_arg0, 0)
                    self.assertEqual(a_arg1, 0)
                    self.assertEqual(a_tag, 0)
                    self.assertEqual(a_res, 0)
                    self.assertEqual(act0["st"]["atom"]["tun_state"], 0)
                    self.assertTrue(act0["rejectedBadOp"])
                    self.assertEqual(len(act0["nextSsm"]), 4)

                    self.assertEqual(errors, [], f"Browser/CSP console errors: {errors}")
                finally:
                    ctx.close()
                    browser.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
