"""Tests verifying 1-to-1 parity between Lean 4 MaatPlatonicShape and Python ontology_spec."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import unittest
from pathlib import Path

from maat_e2e.ontology_spec import (
    PLATONIC_RULE_AXIS,
    rule_to_platonic_axis,
    summarize_platonic_shape,
)

ROOT = Path(__file__).resolve().parent.parent
LEAN_FILE = ROOT / "proofs" / "MaatPlatonicShape.lean"


class TestMaatPlatonicShape(unittest.TestCase):
    def test_lean_proof_is_ascii_and_zero_shortcuts(self) -> None:
        self.assertTrue(LEAN_FILE.is_file(), f"Missing {LEAN_FILE}")
        raw = LEAN_FILE.read_bytes()
        self.assertEqual([b for b in raw if b > 0x7F], [])
        text = raw.decode("ascii")
        for kw in ("sorry", "sorryAx", "admit", "axiom", "native_decide", "ofReduceBool", "ofReduceNat"):
            self.assertIsNone(re.search(rf"\b{kw}\b", text), f"Forbidden Lean shortcut: {kw}")

    def test_exact_bijection_between_lean_rule_axis_and_python_projection(self) -> None:
        text = LEAN_FILE.read_text("ascii")
        lean_map = {}
        for m in re.finditer(r"\|\s*\.maat(\d+[a-z]?)\s*=>\s*\.(carrier|flow|auth)", text):
            code = m.group(1)
            axis = m.group(2).upper()
            lean_map[f"MAAT-{code}"] = axis
        self.assertEqual(len(lean_map), 39)
        self.assertEqual(lean_map, PLATONIC_RULE_AXIS)

    def test_platonic_shape_homomorphism_and_counterfactual_sensitivity(self) -> None:
        f1 = [
            {"rule": "MAAT-28", "subrule": "MAAT-28a"},
            {"rule": "MAAT-28", "subrule": "MAAT-28e"},
        ]
        f2 = [
            {"rule": "MAAT-28", "subrule": "MAAT-28d"},
            {"rule": "MAAT-23"},
        ]
        s1 = summarize_platonic_shape(f1)
        s2 = summarize_platonic_shape(f2)
        s12 = summarize_platonic_shape(f1 + f2)
        for k in ("CARRIER", "FLOW", "AUTH", "total_defect"):
            self.assertEqual(s12[k], s1[k] + s2[k])
        self.assertEqual(s12, {"CARRIER": 1, "FLOW": 1, "AUTH": 2, "total_defect": 4})
        # Counterfactual non-degeneracy: clean != defective
        s_clean = summarize_platonic_shape([])
        self.assertNotEqual(s_clean["total_defect"], s12["total_defect"])
        self.assertEqual(rule_to_platonic_axis("BLINDUI-01"), "CARRIER")

    def test_lean_typechecks_with_zero_warnings_when_installed(self) -> None:
        lean_bin = shutil.which("lean") or str(Path.home() / ".elan" / "bin" / "lean")
        if not os.path.isfile(lean_bin):
            self.skipTest("lean binary not installed")
        proc = subprocess.run(
            [lean_bin, "-E", "warning", str(LEAN_FILE)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + "\n" + proc.stderr)


if __name__ == "__main__":
    unittest.main()
