"""Tests for Maat's first-class declarative `.maat.js` -> Native Rust compiler & AABB overlap prover."""

from __future__ import annotations

import copy
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from maat_rust_compiler import (  # noqa: E402
    MaatLayoutError,
    compile_maat_js,
    parse_maat_js_spec,
    prove_maat_layout,
)


SAMPLE_COCKPIT_MAAT_JS = """
// Sample Declarative Maat Cockpit Spec: Phi[X(sigma)] -> Native Rust
export const SAMPLE_MAAT_COCKPIT = {
  schema: "maat.cockpit/v1",
  viewport: { width: 460, height: 760, titlebar_h: 44, footer_h: 44, pad_x: 20, min_gap: 8 },
  animation: {
    continuous_foreground_fps: 60,
    frame_interval_ms: 16,
    idle_sleep_ms: 100,
    ring_count: 2,
    ring_phase_rate: 0.42,
    halo_pulse_rate: 2.2,
    animate_without_hover: true,
  },
  zones: {
    live_endpoint: "/api/zones",
    picker_mode: "modal_sheet",
    max_visible_rows: 6,
    row_height: 56,
    row_gap: 8,
    header_height: 50,
    reconnect_on_switch: true,
  },
  layout: {
    orb_radius: { default: 64, show_ops: 56, one_banner: 50, one_banner_ops: 46, two_banners: 42 },
    orb_top_pad: { default: 18, compact: 12 },
    title_gap: { default: 20, compact: 14 },
    after_title_gap: { default: 56, compact: 50 },
    zone_card_h: 56,
    ks_card_h: 94,
    card_gap: 8,
    button_h: { default: 38, show_ops: 36 },
  },
  no_overlap_groups: ["root", "account_controls", "ks_seg", "zone_rows"],
  states_to_prove: [
    { name: "signed_out", banners: 0, show_ops: false, signed_out: true, notice_lines: 1 },
    { name: "signed_in_user", banners: 0, show_ops: false, signed_out: false, notice_lines: 1 },
    { name: "signed_in_ops_connected", banners: 0, show_ops: true, signed_out: false, notice_lines: 1 },
    { name: "ops_connected_update_banner", banners: 1, show_ops: true, signed_out: false, notice_lines: 1 },
    { name: "faulted_with_update_banner", banners: 2, show_ops: false, signed_out: false, notice_lines: 2 },
  ],
};
"""


class TestMaatRustCompiler(unittest.TestCase):
    def test_cockpit_spec_proves_all_states_and_emits_rust_and_android_script(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            spec_path = Path(td) / "cockpit.maat.js"
            spec_path.write_text(SAMPLE_COCKPIT_MAAT_JS, encoding="utf-8")
            out_rs = Path(td) / "maat_cockpit_gen.rs"
            out_sh = Path(td) / "build_zero.sh"
            rep = compile_maat_js(spec_path, out_rs=out_rs, out_android_sh=out_sh)
            self.assertTrue(rep["ok"])
            self.assertEqual(len(rep["proven_states"]), 5)
            for st in rep["proven_states"]:
                self.assertGreaterEqual(st["clearance_above_footer_px"], 8)

            rs = out_rs.read_text(encoding="utf-8")
            self.assertIn("pub const DEFAULT_NATIVE_W: u16 = 460;", rs)
            self.assertIn("pub const DEFAULT_NATIVE_H: u16 = 760;", rs)
            self.assertIn("pub const MAAT_FRAME_INTERVAL_MS: u64 = 16;", rs)
            self.assertIn("pub const MAAT_RING_COUNT: u32 = 2;", rs)
            self.assertIn("pub const MAAT_STATIC_OVERLAP_PROVEN_STATES: usize = 5;", rs)

            sh = out_sh.read_text(encoding="utf-8")
            self.assertIn("aarch64-linux-android", sh)
            self.assertIn("x86_64-linux-android", sh)
            for ln in sh.splitlines():
                if not ln.strip().startswith("#") and not ln.strip().startswith("echo "):
                    self.assertNotIn("cmake", ln.lower())

    def test_counterfactual_overlap_viewport_too_short_fails_closed(self) -> None:
        spec = parse_maat_js_spec(SAMPLE_COCKPIT_MAAT_JS)
        # Healthy baseline passes
        proofs_ok = prove_maat_layout(spec)
        self.assertEqual(len(proofs_ok), 5)

        # Counterfactual: shrink viewport height so account_card collides with footer_bar
        bad = copy.deepcopy(spec)
        bad["viewport"]["height"] = 500
        with self.assertRaises(MaatLayoutError) as ctx:
            prove_maat_layout(bad)
        self.assertIn("OVERLAP", str(ctx.exception))

    def test_counterfactual_animation_stutter_and_single_ring_fail_closed(self) -> None:
        spec = parse_maat_js_spec(SAMPLE_COCKPIT_MAAT_JS)

        # Stutter bug: 33ms frame interval under 60 FPS target
        stutter = copy.deepcopy(spec)
        stutter["animation"]["frame_interval_ms"] = 33
        with self.assertRaises(MaatLayoutError) as ctx1:
            prove_maat_layout(stutter)
        self.assertIn("stutter", str(ctx1.exception))

        # Mouse-hover-only bug
        hover_only = copy.deepcopy(spec)
        hover_only["animation"]["animate_without_hover"] = False
        with self.assertRaises(MaatLayoutError) as ctx2:
            prove_maat_layout(hover_only)
        self.assertIn("animate_without_hover", str(ctx2.exception))

        # Single-ring wrap dead-gap bug
        single_ring = copy.deepcopy(spec)
        single_ring["animation"]["ring_count"] = 1
        with self.assertRaises(MaatLayoutError) as ctx3:
            prove_maat_layout(single_ring)
        self.assertIn("ring_count", str(ctx3.exception))


if __name__ == "__main__":
    unittest.main()
