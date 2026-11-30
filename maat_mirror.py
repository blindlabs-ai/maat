#!/usr/bin/env python3
"""
Maat.mirror() -- Strictly Non-Blocking Perceptual Harmony Oscilloscope (Soft Mirror).

Anti-Strathern Safety Brake:
- This tool ALWAYS exits 0. It is an advisory diagnostic mirror for human designers,
  never a blocking CI guillotine that forces Goodhart gaming.
- Zero external dependencies (Python 3 stdlib + sibling maat_check.py only).
"""

from __future__ import annotations

import argparse
import json
import math
import re
import struct
import sys
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import maat_check  # noqa: E402

_FONT_SIZE_PX_RE = re.compile(r"font-size\s*:\s*([0-9]+(?:\.[0-9]+)?)\s*px\b", re.IGNORECASE)
_ST_NEG_WORDS_RE = re.compile(
    r"\b(?:zero|no|never|none|nothing|not|without|trap|traps|buffer|buffering|slow|stall|fail|risk|cannot|don't|won't)\b",
    re.IGNORECASE,
)
_ST_SELF_PRAISE_RE = re.compile(
    r"\b(?:honest(?:ly)?|skin in the game|we promise|trust us|ironclad|best-in-class|no-bs|crazy not to)\b",
    re.IGNORECASE,
)
_ST_GREEN_HEX_RE = re.compile(r"(?:#0b7a55|#0b6e4f|#34d399|#10b981|var\(--st-go(?:-ink)?\))", re.IGNORECASE)


def _count_syllables(word: str) -> int:
    w = re.sub(r"[^a-z]", "", word.lower())
    if not w:
        return 0
    if len(w) <= 3:
        return 1
    w = re.sub(r"(?:[^laeiouy]es|ed|[^laeiouy]e)$", "", w)
    w = re.sub(r"^y", "", w)
    groups = re.findall(r"[aeiouy]{1,2}", w)
    return max(1, len(groups))


def _storefront_mirror_metrics(html: str, css_chunks: List[str]) -> Dict[str, Any]:
    """Compute non-blocking Five-Stage Mirror diagnostics for storefront HTML/CSS."""
    parser = maat_check._StorefrontParser()
    parser.feed(html)
    parser.close()

    def _has_st_ancestor(nd: maat_check._StorefrontNode) -> bool:
        cur = nd.parent
        while cur is not None and cur.tag != "root":
            if "data-st" in cur.attrs:
                return True
            cur = cur.parent
        return False

    stage_nodes = [nd for nd in parser.all_nodes if "data-st" in nd.attrs and not _has_st_ancestor(nd)]
    stage_sequence: List[int] = []
    for nd in stage_nodes:
        raw_st = nd.attrs.get("data-st", "").strip()
        if raw_st.isdigit():
            stage_sequence.append(int(raw_st))

    hero_nodes = [nd for nd in stage_nodes if nd.attrs.get("data-st", "").strip() == "1"]
    offer_nodes = [nd for nd in stage_nodes if nd.attrs.get("data-st", "").strip() == "4"]

    anchors = 0
    above_fold_words = 0
    if hero_nodes:
        h_sub = maat_check._iter_subtree(hero_nodes[0])
        has_h1 = any(n.tag == "h1" or "st-promise" in n.classes for n in h_sub if not n.in_membrane)
        has_cta = sum(1 for n in h_sub if "st-act" in n.classes and not n.in_membrane)
        has_proof = any(("st-ba" in n.classes or "st-freezeline" in n.classes) and not n.in_membrane for n in h_sub)
        extra_pills = sum(1 for n in h_sub if ("plan-pill" in n.classes or "price-accent" in n.classes) and not n.in_membrane)
        anchors = (1 if has_h1 else 0) + has_cta + (1 if has_proof else 0) + extra_pills
        hero_txt = maat_check._node_text(hero_nodes[0], exclude_membrane=True)
        above_fold_words = len(re.findall(r"[A-Za-z0-9$]+(?:['.-][A-Za-z0-9]+)*", hero_txt))

    neg_scope_parts: List[str] = []
    for nd in hero_nodes + offer_nodes:
        neg_scope_parts.append(maat_check._node_text(nd, exclude_membrane=True))
    neg_scope_txt = " ".join(neg_scope_parts)
    neg_words = re.findall(r"[A-Za-z0-9$]+(?:['.-][A-Za-z0-9]+)*", neg_scope_txt)
    neg_hits = _ST_NEG_WORDS_RE.findall(neg_scope_txt)
    negatives_per_100 = round(len(neg_hits) * 100.0 / max(len(neg_words), 1), 2)

    retail_txt = maat_check._node_text(parser.root, exclude_membrane=True)
    sentences = [s for s in re.split(r"[.!?]+", retail_txt) if s.strip()]
    words = re.findall(r"[A-Za-z]+", retail_txt)
    syllables = sum(_count_syllables(w) for w in words)
    reading_grade = round(
        0.39 * (len(words) / max(len(sentences), 1)) + 11.8 * (syllables / max(len(words), 1)) - 15.59,
        2,
    ) if words else 0.0

    self_praise_hits = sorted({m.group(0).lower() for m in _ST_SELF_PRAISE_RE.finditer(retail_txt)})

    green_roles: set[str] = set()
    stage_bg: Dict[str, str] = {}
    stage_sel_map = {
        ".st-hero": "1",
        ".st-why": "2",
        ".st-proof": "3",
        ".st-offer": "4",
        ".st-receipts": "5",
    }
    for chunk in css_chunks:
        for _, sel, decls in maat_check._parse_css_rules(maat_check._strip_css_comments(chunk)):
            if sel in (":root", "html") or ".st-membrane" in sel:
                continue
            for st_cls, st_num in stage_sel_map.items():
                if st_cls in sel and ("background" in decls or "background-color" in decls):
                    stage_bg[st_num] = (decls.get("background-color") or decls.get("background") or "").lower()
            for prop in ("color", "background", "background-color", "border-color"):
                val = decls.get(prop, "")
                if _ST_GREEN_HEX_RE.search(val):
                    if ".st-act" in sel or "cta" in sel:
                        green_roles.add("cta_fill")
                    elif "after" in sel or ".st-scene" in sel or ".st-bar-fill" in sel:
                        green_roles.add("after_values")
                    elif ".st-receipt" in sel:
                        green_roles.add("check_marks")
                    else:
                        green_roles.add(f"other:{sel}")

    band_vals = [stage_bg.get(str(i), "") for i in range(1, 6)]
    band_calm_alternation = len({b for b in band_vals if b}) >= 2 or any(
        band_vals[i] != band_vals[i + 1] for i in range(4) if band_vals[i] or band_vals[i + 1]
    )

    return {
        "attention_anchors_above_fold": anchors,
        "green_roles": len(green_roles),
        "green_role_names": sorted(green_roles),
        "negatives_per_100_words": negatives_per_100,
        "above_fold_words": above_fold_words,
        "reading_grade": reading_grade,
        "stage_sequence": stage_sequence,
        "stages_in_order": stage_sequence == [1, 2, 3, 4, 5],
        "self_praise_hits": self_praise_hits,
        "band_calm_alternation": band_calm_alternation,
        "targets": {
            "attention_anchors_above_fold": "<= 3",
            "green_roles": "<= 3",
            "negatives_per_100_words": "<= 2.0",
            "above_fold_words": "<= 60",
            "reading_grade": "<= 8.0",
            "stages_in_order": True,
            "self_praise_hits": 0,
        },
    }


def _decode_png_luma(png_path: Path) -> Optional[Tuple[int, int, List[float]]]:
    """Decode an 8-bit RGB/RGBA/Gray PNG using Python stdlib only -> (w, h, luma_0_1)."""
    raw = png_path.read_bytes()
    if len(raw) < 33 or raw[:8] != b"\x89PNG\r\n\x1a\n":
        return None
    pos = 8
    w = h = bit_depth = color_type = 0
    idat = bytearray()
    while pos + 12 <= len(raw):
        clen = struct.unpack(">I", raw[pos:pos + 4])[0]
        ctype = raw[pos + 4:pos + 8]
        cdata = raw[pos + 8:pos + 8 + clen]
        pos += 12 + clen
        if ctype == b"IHDR" and len(cdata) >= 13:
            w, h, bit_depth, color_type = struct.unpack(">IIBB", cdata[:10])
        elif ctype == b"IDAT":
            idat.extend(cdata)
        elif ctype == b"IEND":
            break
    if bit_depth != 8 or w <= 0 or h <= 0 or color_type not in (0, 2, 6):
        return None
    bpp = 1 if color_type == 0 else (3 if color_type == 2 else 4)
    stride = w * bpp
    try:
        dec = zlib.decompress(bytes(idat))
    except zlib.error:
        return None
    if len(dec) < h * (1 + stride):
        return None

    prev = bytearray(stride)
    luma: List[float] = []
    off = 0
    for _ in range(h):
        flt = dec[off]
        off += 1
        row = bytearray(dec[off:off + stride])
        off += stride
        if flt == 1:
            for i in range(bpp, stride):
                row[i] = (row[i] + row[i - bpp]) & 0xFF
        elif flt == 2:
            for i in range(stride):
                row[i] = (row[i] + prev[i]) & 0xFF
        elif flt == 3:
            for i in range(stride):
                a = row[i - bpp] if i >= bpp else 0
                row[i] = (row[i] + ((a + prev[i]) >> 1)) & 0xFF
        elif flt == 4:
            for i in range(stride):
                a = row[i - bpp] if i >= bpp else 0
                b = prev[i]
                c = prev[i - bpp] if i >= bpp else 0
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pr = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                row[i] = (row[i] + pr) & 0xFF
        prev = row
        for x in range(0, stride, bpp):
            if bpp == 1:
                luma.append(row[x] / 255.0)
            else:
                y = (0.2126 * row[x] + 0.7152 * row[x + 1] + 0.0722 * row[x + 2]) / 255.0
                luma.append(y)
    return w, h, luma


def _spectral_balance_png(png_path: Path) -> Dict[str, Any]:
    """Estimate multi-scale spatial smoothness (1/f^beta proxy) via dyadic pyramid energy decay."""
    decoded = _decode_png_luma(png_path)
    if decoded is None:
        return {"ok": False, "note": "Unsupported PNG format"}
    w, h, luma = decoded

    def _edge_energy(grid: List[float], gw: int, gh: int) -> float:
        acc = 0.0
        cnt = 0
        for y in range(gh - 1):
            base = y * gw
            for x in range(gw - 1):
                dx = grid[base + x + 1] - grid[base + x]
                dy = grid[base + gw + x] - grid[base + x]
                acc += dx * dx + dy * dy
                cnt += 1
        return acc / max(cnt, 1)

    def _downsample(grid: List[float], gw: int, gh: int) -> Tuple[int, int, List[float]]:
        nw, nh = gw // 2, gh // 2
        out = [0.0] * (nw * nh)
        for y in range(nh):
            sy = y * 2 * gw
            for x in range(nw):
                sx = sy + x * 2
                out[y * nw + x] = 0.25 * (grid[sx] + grid[sx + 1] + grid[sx + gw] + grid[sx + gw + 1])
        return nw, nh, out

    energies: List[float] = []
    gw, gh, cur = w, h, luma
    for _ in range(4):
        if gw < 8 or gh < 8:
            break
        energies.append(_edge_energy(cur, gw, gh))
        gw, gh, cur = _downsample(cur, gw, gh)

    slope_beta = 0.0
    if len(energies) >= 2 and energies[0] > 1e-12 and energies[-1] > 1e-12:
        # Higher coarse-to-fine energy ratio corresponds to calmer low-frequency support (1/f^beta).
        octaves = float(len(energies) - 1)
        slope_beta = round(2.0 + math.log2((energies[-1] + 1e-9) / (energies[0] + 1e-9)) / octaves, 3)

    mean_luma = sum(luma) / max(len(luma), 1)
    peak_share = sum(1 for v in luma if v >= 0.55) / max(len(luma), 1)
    return {
        "ok": True,
        "width": w,
        "height": h,
        "mean_luma": round(mean_luma, 4),
        "focal_peak_share": round(peak_share, 4),
        "pyramid_edge_energies": [round(e, 6) for e in energies],
        "spectral_beta_proxy": slope_beta,
    }


def mirror_ui(ui_path: Path, png_path: Optional[Path] = None, surface: str = "app") -> Dict[str, Any]:
    """Compute non-blocking perceptual harmony diagnostics for ui_path (+ optional screenshot)."""
    html, err = maat_check.extract_html_from_ui(ui_path)
    if err or html is None:
        return {"advisory_only": True, "exit_code": 0, "surface": surface, "error": err or "Could not load UI"}

    css_chunks, css_files = maat_check._load_local_css_chunks(html, ui_path)
    combined_css = "\n".join(css_chunks)

    font_sizes = sorted({round(float(m.group(1)), 2) for m in _FONT_SIZE_PX_RE.finditer(combined_css)})
    ratios = [round(font_sizes[i + 1] / font_sizes[i], 3) for i in range(len(font_sizes) - 1) if font_sizes[i] > 0]

    apca_readings: List[Dict[str, Any]] = []
    for chunk in css_chunks:
        for _, sel, decls in maat_check._parse_css_rules(maat_check._strip_css_comments(chunk)):
            fg = maat_check._parse_hex_rgb(decls.get("color", ""))
            bg = maat_check._parse_hex_rgb(decls.get("background-color") or decls.get("background") or "")
            if fg and bg:
                apca_readings.append({"selector": sel, "apca_lc": round(abs(maat_check.apca_lc(fg, bg)), 1)})

    min_lc = min((r["apca_lc"] for r in apca_readings), default=None)
    has_kf = bool(maat_check._KEYFRAMES_RE.search(combined_css))
    has_rm = bool(maat_check._REDUCED_MOTION_RE.search(combined_css))

    report: Dict[str, Any] = {
        "advisory_only": True,
        "exit_code": 0,
        "surface": surface,
        "ui": str(ui_path),
        "css_files_scanned": len(css_files),
        "distinct_font_sizes_px": font_sizes,
        "font_size_count": len(font_sizes),
        "modular_scale_ratios": ratios,
        "apca_pairs_checked": len(apca_readings),
        "apca_min_lc": min_lc,
        "has_keyframes": has_kf,
        "reduced_motion_guarded": (not has_kf) or has_rm,
    }
    if surface == "storefront":
        report["storefront_mirror"] = _storefront_mirror_metrics(html, css_chunks)
    if png_path is not None and png_path.is_file():
        report["screenshot_spectrum"] = _spectral_balance_png(png_path)
    return report


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Maat.mirror() strictly non-blocking perceptual harmony mirror")
    ap.add_argument("--ui", required=True, help="Path to HTML or Python UI file")
    ap.add_argument("--surface", default="app", choices=["app", "storefront"], help="Mirror diagnostic surface (default: app)")
    ap.add_argument("--png", default=None, help="Optional PNG screenshot for 2D spatial spectrum analysis")
    ap.add_argument("--json", action="store_true", help="Emit JSON output")
    args = ap.parse_args(argv)
    rep = mirror_ui(Path(args.ui), Path(args.png) if args.png else None, surface=args.surface)
    if args.json:
        print(json.dumps(rep, indent=2, sort_keys=True))
    else:
        line = (
            f"MIRROR [advisory:{rep.get('surface', 'app')}]: font_sizes={rep.get('font_size_count', 0)} "
            f"apca_min_lc={rep.get('apca_min_lc')} "
            f"reduced_motion={rep.get('reduced_motion_guarded')}"
        )
        sm = rep.get("storefront_mirror")
        if isinstance(sm, dict):
            line += (
                f" anchors={sm.get('attention_anchors_above_fold')} "
                f"green_roles={sm.get('green_roles')} "
                f"neg_per_100={sm.get('negatives_per_100_words')} "
                f"fold_words={sm.get('above_fold_words')} "
                f"stages_ok={sm.get('stages_in_order')} "
                f"self_praise={len(sm.get('self_praise_hits') or [])}"
            )
        print(line)
    # Anti-Strathern Safety Brake: ALWAYS return 0.
    return 0


if __name__ == "__main__":
    sys.exit(main())
