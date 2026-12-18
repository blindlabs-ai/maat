"""
Maat E2E shared package entry and canonical Finding constructor.

Zero external dependencies (Python 3 stdlib only, 100% 7-bit ASCII).
Submodules are imported lazily or directly by callers to avoid circular or
parallel-build import races.
"""

from __future__ import annotations

from typing import Dict, Union

MAAT_E2E_VERSION = "2.0.0"


def make_finding(
    rule: str,
    subrule: str,
    detail: str,
    suggested_fix: str = "",
    file: str = "",
    line: Union[int, str] = "1",
) -> Dict[str, str]:
    """Return a canonical 6-key Finding dictionary for MAAT-21..MAAT-27 and E2E."""
    raw_line = str(line).strip() if line is not None else "1"
    if not raw_line.isdigit() or int(raw_line) < 1:
        raw_line = "1"
    return {
        "rule": str(rule),
        "subrule": str(subrule),
        "detail": str(detail),
        "suggested_fix": str(suggested_fix),
        "file": str(file),
        "line": raw_line,
    }


__all__ = ["MAAT_E2E_VERSION", "make_finding"]
