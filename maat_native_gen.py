#!/usr/bin/env python3
"""Maat-IR Dual Compiler: compile one declarative cockpit IR into web/ and native/ backends."""

from __future__ import annotations

import argparse
import hashlib
import html as html_lib
import json
import re
import shutil
import struct
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

_HERE = Path(__file__).resolve().parent
_VENDOR_ASSETS: Tuple[str, ...] = ("maat.min.js", "maat-tokens.css", "maat-layout-lint.min.js")
_C_TYPES: Dict[str, Tuple[str, int]] = {
    "u8": ("uint8_t", 1),
    "u16": ("uint16_t", 2),
    "u32": ("uint32_t", 4),
    "u64": ("uint64_t", 8),
    "f32": ("float", 4),
}
_HEX_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
_IDENT_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")
_MAX_SHADER_BYTES = 2500


def fnv1a32(data: bytes) -> int:
    """Compute FNV-1a 32-bit digest over raw bytes."""
    h = 0x811C9DC5
    for b in data:
        h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
    return h


def pack_state_atom64(
    *,
    seq: int = 0,
    tun_state: int = 0,
    err_code: int = 0,
    flags: int = 0,
    hops: int = 2,
    last_action_seq: int = 0,
    disclosure_ver: int = 1,
    route_id: int = 1,
    rx_bytes: int = 0,
    tx_bytes: int = 0,
    ssm: Sequence[float] = (0.0, 0.0, 0.0, 0.0),
    rtt_us: int = 0,
    uptime_s: int = 0,
    frame_tick: int = 0,
) -> bytes:
    """Pack a canonical 64-byte little-endian StateAtom64 with FNV-1a check over bytes 4..60."""
    if len(ssm) != 4:
        raise ValueError("ssm must contain exactly 4 float32 values")
    body = struct.pack(
        "<IBBBBIHHQQ4fIII",
        seq & 0xFFFFFFFF,
        tun_state & 0xFF,
        err_code & 0xFF,
        flags & 0xFF,
        hops & 0xFF,
        last_action_seq & 0xFFFFFFFF,
        disclosure_ver & 0xFFFF,
        route_id & 0xFFFF,
        rx_bytes & 0xFFFFFFFFFFFFFFFF,
        tx_bytes & 0xFFFFFFFFFFFFFFFF,
        float(ssm[0]),
        float(ssm[1]),
        float(ssm[2]),
        float(ssm[3]),
        rtt_us & 0xFFFFFFFF,
        uptime_s & 0xFFFFFFFF,
        frame_tick & 0xFFFFFFFF,
    )
    chk = fnv1a32(body[4:60])
    return body + struct.pack("<I", chk)


def pack_action_slot16(
    *,
    action_seq: int,
    op: int,
    arg0: int = 0,
    arg1: int = 0,
    cap_tag32: int = 0,
    reserved: int = 0,
) -> bytes:
    """Pack a canonical 16-byte little-endian ActionSlot16."""
    return struct.pack(
        "<IBBHII",
        action_seq & 0xFFFFFFFF,
        op & 0xFF,
        arg0 & 0xFF,
        arg1 & 0xFFFF,
        cap_tag32 & 0xFFFFFFFF,
        reserved & 0xFFFFFFFF,
    )


def _assert_ascii(text: str, label: str) -> str:
    raw = text.encode("utf-8")
    if any(b > 0x7F for b in raw):
        raise ValueError(f"{label} contains non-ASCII bytes")
    if "." + "clamp(" in text:
        raise ValueError(f"{label} contains forbidden dot-clamp call")
    return text


def _validate_struct_spec(spec: Dict[str, Any], expected_size: int, expected_align: int) -> List[Dict[str, Any]]:
    size = int(spec["size"])
    align = int(spec["align"])
    if size != expected_size or align != expected_align:
        raise ValueError(f"{spec.get('name')} size/align mismatch: got ({size},{align}), expected ({expected_size},{expected_align})")
    fields = spec.get("fields") or []
    cursor = 0
    norm: List[Dict[str, Any]] = []
    for fld in fields:
        fname = str(fld["name"])
        ftype = str(fld["type"])
        count = int(fld.get("count", 1))
        offset = int(fld["offset"])
        fsize = int(fld["size"])
        if not _IDENT_RE.match(fname):
            raise ValueError(f"Invalid field identifier: {fname!r}")
        if ftype not in _C_TYPES:
            raise ValueError(f"Unsupported ABI type {ftype!r} on {fname}")
        _, unit = _C_TYPES[ftype]
        if count < 1 or fsize != unit * count:
            raise ValueError(f"Field {fname} size {fsize} != {unit} * {count}")
        if offset != cursor:
            raise ValueError(f"Field {fname} offset {offset} != cursor {cursor}")
        cursor += fsize
        norm.append({"name": fname, "type": ftype, "count": count, "offset": offset, "size": fsize})
    if cursor != expected_size:
        raise ValueError(f"{spec.get('name')} field layout sums to {cursor}, expected {expected_size}")
    return norm


def validate_ir(ir: Dict[str, Any]) -> Dict[str, Any]:
    """Validate Maat-IR cockpit specification and normalize all fields."""
    if int(ir.get("ir_version", 0)) != 1:
        raise ValueError("ir_version must be 1")
    abi = ir["abi"]
    if abi.get("endian") != "little":
        raise ValueError("ABI endian must be 'little'")
    state_fields = _validate_struct_spec(abi["state_atom"], 64, 64)
    action_fields = _validate_struct_spec(abi["action_slot"], 16, 16)
    states = ir.get("states") or []
    if len(states) != 4 or [int(s["code"]) for s in states] != [0, 1, 2, 3]:
        raise ValueError("states must define exactly codes [0, 1, 2, 3]")
    pal = ir["palette"]
    for key in ("bg", "surface", "surface_alt", "fg", "muted", "accent", "warn", "err", "indigo"):
        val = str(pal.get(key, ""))
        if not _HEX_RE.match(val):
            raise ValueError(f"Invalid palette hex for {key}: {val!r}")
    out = json.loads(json.dumps(ir))
    out["abi"]["state_atom"]["fields"] = state_fields
    out["abi"]["action_slot"]["fields"] = action_fields
    return out


def _hex_to_vec3(hex_color: str) -> str:
    v = hex_color.lstrip("#")
    r = int(v[0:2], 16) / 255.0
    g = int(v[2:4], 16) / 255.0
    b = int(v[4:6], 16) / 255.0
    return f"{r:.4f}, {g:.4f}, {b:.4f}"


def _emit_state_atom_h(ir: Dict[str, Any]) -> str:
    sa = ir["abi"]["state_atom"]
    ac = ir["abi"]["action_slot"]
    ops = ir["abi"]["ops"]
    flags = ir["abi"]["flags"]
    ssm = ir["ssm"]
    chk = sa["checksum"]

    def _struct_body(fields: List[Dict[str, Any]], align: int) -> List[str]:
        rows: List[str] = []
        for idx, f in enumerate(fields):
            ctype = _C_TYPES[f["type"]][0]
            prefix = f"_Alignas({align}) " if idx == 0 else ""
            suffix = f"[{f['count']}]" if f["count"] > 1 else ""
            rows.append(f"    {prefix}{ctype} {f['name']}{suffix};")
        return rows

    lines: List[str] = [
        "/* Generated deterministically by maat_native_gen.py from Maat-IR v1. Do not hand-edit. */",
        "#ifndef MAAT_STATE_ATOM_H",
        "#define MAAT_STATE_ATOM_H",
        "",
        "#include <stddef.h>",
        "#include <stdint.h>",
        "",
        "#define MAAT_TUN_DISCLOSURE_PENDING 0u",
        "#define MAAT_TUN_DISCONNECTED       1u",
        "#define MAAT_TUN_CONNECTING         2u",
        "#define MAAT_TUN_PROTECTED          3u",
        "",
        "#define MAAT_ERR_OK                     0u",
        "#define MAAT_ERR_DISCLOSURE_REQUIRED    1u",
        "#define MAAT_ERR_ILLEGAL_OP_OR_STATE    2u",
        "#define MAAT_ERR_BAD_MAC_OR_REPLAY      3u",
        "",
        f"#define MAAT_FLAG_DISCLOSURE_ACCEPTED   {int(flags['disclosure_accepted'])}u",
        f"#define MAAT_FLAG_KILLSWITCH_ARMED      {int(flags['killswitch_armed'])}u",
        f"#define MAAT_FLAG_TUN_FD_LIVE           {int(flags['tun_fd_live'])}u",
        "",
        f"#define MAAT_OP_ACCEPT_DISCLOSURE       {int(ops['AcceptDisclosure'])}u",
        f"#define MAAT_OP_CONNECT                 {int(ops['Connect'])}u",
        f"#define MAAT_OP_DISCONNECT              {int(ops['Disconnect'])}u",
        f"#define MAAT_OP_SET_ROUTE               {int(ops['SetRoute'])}u",
        "",
        f"#define MAAT_SSM_OMEGA_RAD_S            {float(ssm['omega_rad_s']):.6f}f",
        f"#define MAAT_ATOM_CHECK_START           {int(chk['start'])}u",
        f"#define MAAT_ATOM_CHECK_END             {int(chk['end'])}u",
        "",
        "typedef struct {",
        *_struct_body(sa["fields"], 64),
        "} StateAtom64;",
        "",
        "typedef struct {",
        *_struct_body(ac["fields"], 16),
        "} ActionSlot16;",
        "",
        '_Static_assert(sizeof(StateAtom64) == 64, "StateAtom64 size must be 64 bytes");',
        '_Static_assert(_Alignof(StateAtom64) == 64, "StateAtom64 align must be 64 bytes");',
        '_Static_assert(sizeof(ActionSlot16) == 16, "ActionSlot16 size must be 16 bytes");',
        '_Static_assert(_Alignof(ActionSlot16) == 16, "ActionSlot16 align must be 16 bytes");',
        '_Static_assert(sizeof(((StateAtom64 *)0)->ssm) == 16, "StateAtom64.ssm must be 16 bytes");',
        "",
    ]
    for f in sa["fields"]:
        lines.append(
            f'_Static_assert(offsetof(StateAtom64, {f["name"]}) == {f["offset"]}, '
            f'"StateAtom64.{f["name"]} offset must be {f["offset"]}");'
        )
    lines.append("")
    for f in ac["fields"]:
        lines.append(
            f'_Static_assert(offsetof(ActionSlot16, {f["name"]}) == {f["offset"]}, '
            f'"ActionSlot16.{f["name"]} offset must be {f["offset"]}");'
        )
    lines.extend([
        "",
        "static inline uint32_t maat_atom_fnv1a32(const StateAtom64 *atom) {",
        "    const uint8_t *p = (const uint8_t *)atom;",
        "    uint32_t h = 0x811c9dc5u;",
        "    for (size_t i = MAAT_ATOM_CHECK_START; i < MAAT_ATOM_CHECK_END; ++i) {",
        "        h = (h ^ (uint32_t)p[i]) * 0x01000193u;",
        "    }",
        "    return h;",
        "}",
        "",
        "#endif /* MAAT_STATE_ATOM_H */",
        "",
    ])
    return _assert_ascii("\n".join(lines), "state_atom.h")


def _emit_cockpit_glsl(ir: Dict[str, Any]) -> str:
    pal = ir["palette"]
    c_bg = _hex_to_vec3(pal["bg"])
    c_ok = _hex_to_vec3(pal["accent"])
    c_warn = _hex_to_vec3(pal["warn"])
    c_ind = _hex_to_vec3(pal["indigo"])
    src = f"""#version 300 es
precision highp float;
uniform vec2 u_res;
uniform vec4 u_ssm;
out vec4 fragColor;

float sat(float x) {{ return min(max(x, 0.0), 1.0); }}

float sdBox(vec2 p, vec2 b, float r) {{
    vec2 q = abs(p) - b + vec2(r);
    return length(max(q, 0.0)) + min(max(q.x, q.y), 0.0) - r;
}}

void main() {{
    vec2 uv = (gl_FragCoord.xy - 0.5 * u_res) / max(min(u_res.x, u_res.y), 1.0);
    float op = sat(u_ssm.x);
    float ov = u_ssm.y;
    float hp = sat(u_ssm.z);
    float hv = u_ssm.w;

    vec3 bg = vec3({c_bg});
    vec3 ok = vec3({c_ok});
    vec3 wn = vec3({c_warn});
    vec3 id = vec3({c_ind});
    vec3 tint = mix(mix(id, wn, sat(op * 1.5)), ok, sat((op - 0.5) * 2.0));

    float a1 = exp(-3.4 * dot(uv - vec2(-0.24, 0.30), uv - vec2(-0.24, 0.30)));
    float a2 = exp(-2.9 * dot(uv - vec2(0.26, 0.16), uv - vec2(0.26, 0.16)));
    float a3 = exp(-2.6 * dot(uv - vec2(0.0, -0.34), uv - vec2(0.0, -0.34)));
    vec3 col = bg + tint * (0.19 * a1 + 0.14 * a2) + id * (0.11 * a3);

    vec2 cp = uv - vec2(0.0, -0.02);
    float card = sdBox(cp, vec2(0.39, 0.54), 0.055);
    float cardMask = 1.0 - smoothstep(-0.004, 0.004, card);
    float rim = exp(-abs(card) * 240.0) * (0.35 + 0.65 * sat(cp.y * 2.1 + 0.55));
    col = mix(col, col * 1.28 + vec3(0.03, 0.04, 0.06), cardMask * 0.72);
    col += vec3(0.88, 0.94, 1.0) * rim * 0.34;

    vec2 op0 = uv - vec2(0.0, 0.12);
    float rad = 0.145 + 0.022 * op + 0.006 * sat(abs(ov));
    float dOrb = length(op0) - rad;
    float orbFill = 1.0 - smoothstep(-0.004, 0.004, dOrb);
    float orbGlow = exp(-max(dOrb, 0.0) * 14.0) * (0.35 + 0.65 * op);
    float orbRim = exp(-abs(dOrb) * 180.0);

    float hRad = rad + 0.035 + 0.11 * fract(hp * 1.35 + 0.12 * abs(hv));
    float halo = exp(-abs(length(op0) - hRad) * 95.0) * (0.18 + 0.55 * hp);

    col += tint * (orbGlow * 0.65 + halo * 0.75);
    col = mix(col, mix(vec3(0.08, 0.11, 0.17), tint, 0.35 + 0.45 * op), orbFill);
    col += mix(vec3(0.85, 0.92, 1.0), tint, 0.55) * orbRim * 0.62;
    fragColor = vec4(col, 1.0);
}}
"""
    _assert_ascii(src, "cockpit_sdf.glsl")
    if len(src.encode("ascii")) > _MAX_SHADER_BYTES:
        raise ValueError(f"cockpit_sdf.glsl exceeds {_MAX_SHADER_BYTES} B")
    return src


def _emit_cockpit_wgsl(ir: Dict[str, Any]) -> str:
    pal = ir["palette"]
    c_bg = _hex_to_vec3(pal["bg"])
    c_ok = _hex_to_vec3(pal["accent"])
    c_warn = _hex_to_vec3(pal["warn"])
    c_ind = _hex_to_vec3(pal["indigo"])
    src = f"""struct Uniforms {{
    u_res: vec2<f32>,
    _pad: vec2<f32>,
    u_ssm: vec4<f32>,
}};
@group(0) @binding(0) var<uniform> uni: Uniforms;

fn sat(x: f32) -> f32 {{ return min(max(x, 0.0), 1.0); }}

fn sd_box(p: vec2<f32>, b: vec2<f32>, r: f32) -> f32 {{
    let q = abs(p) - b + vec2<f32>(r, r);
    return length(max(q, vec2<f32>(0.0, 0.0))) + min(max(q.x, q.y), 0.0) - r;
}}

@fragment
fn fs_main(@builtin(position) pos: vec4<f32>) -> @location(0) vec4<f32> {{
    let res = uni.u_res;
    let uv = (pos.xy - 0.5 * res) / max(min(res.x, res.y), 1.0);
    let op = sat(uni.u_ssm.x);
    let ov = uni.u_ssm.y;
    let hp = sat(uni.u_ssm.z);
    let hv = uni.u_ssm.w;

    let bg = vec3<f32>({c_bg});
    let ok = vec3<f32>({c_ok});
    let wn = vec3<f32>({c_warn});
    let id = vec3<f32>({c_ind});
    let tint = mix(mix(id, wn, sat(op * 1.5)), ok, sat((op - 0.5) * 2.0));

    let d1 = uv - vec2<f32>(-0.24, 0.30);
    let d2 = uv - vec2<f32>(0.26, 0.16);
    let d3 = uv - vec2<f32>(0.0, -0.34);
    var col = bg + tint * (0.19 * exp(-3.4 * dot(d1, d1)) + 0.14 * exp(-2.9 * dot(d2, d2)))
        + id * (0.11 * exp(-2.6 * dot(d3, d3)));

    let cp = uv - vec2<f32>(0.0, -0.02);
    let card = sd_box(cp, vec2<f32>(0.39, 0.54), 0.055);
    let card_m = 1.0 - smoothstep(-0.004, 0.004, card);
    let rim = exp(-abs(card) * 240.0) * (0.35 + 0.65 * sat(cp.y * 2.1 + 0.55));
    col = mix(col, col * 1.28 + vec3<f32>(0.03, 0.04, 0.06), card_m * 0.72);
    col += vec3<f32>(0.88, 0.94, 1.0) * rim * 0.34;

    let op0 = uv - vec2<f32>(0.0, 0.12);
    let rad = 0.145 + 0.022 * op + 0.006 * sat(abs(ov));
    let d_orb = length(op0) - rad;
    let orb_fill = 1.0 - smoothstep(-0.004, 0.004, d_orb);
    let orb_glow = exp(-max(d_orb, 0.0) * 14.0) * (0.35 + 0.65 * op);
    let orb_rim = exp(-abs(d_orb) * 180.0);

    let h_rad = rad + 0.035 + 0.11 * fract(hp * 1.35 + 0.12 * abs(hv));
    let halo = exp(-abs(length(op0) - h_rad) * 95.0) * (0.18 + 0.55 * hp);

    col += tint * (orb_glow * 0.65 + halo * 0.75);
    col = mix(col, mix(vec3<f32>(0.08, 0.11, 0.17), tint, 0.35 + 0.45 * op), orb_fill);
    col += mix(vec3<f32>(0.85, 0.92, 1.0), tint, 0.55) * orb_rim * 0.62;
    return vec4<f32>(col, 1.0);
}}
"""
    _assert_ascii(src, "cockpit_sdf.wgsl")
    if len(src.encode("ascii")) > _MAX_SHADER_BYTES:
        raise ValueError(f"cockpit_sdf.wgsl exceeds {_MAX_SHADER_BYTES} B")
    return src


def _emit_web_css(ir: Dict[str, Any]) -> str:
    pal = ir["palette"]
    css = f""":root {{
  --mc-bg: {pal['bg']};
  --mc-surface: {pal['surface']};
  --mc-surface-alt: {pal['surface_alt']};
  --mc-fg: {pal['fg']};
  --mc-muted: {pal['muted']};
  --mc-accent: {pal['accent']};
  --mc-warn: {pal['warn']};
  --mc-err: {pal['err']};
  --mc-indigo: {pal['indigo']};
  --mc-tint: {pal['indigo']};
}}
.mc-root {{
  min-height: 100vh;
  width: 100%;
  padding: 16px 14px 28px;
  display: flex;
  flex-direction: column;
  align-items: center;
  background:
    radial-gradient(circle at 18% 12%, rgba(99, 102, 241, 0.22), transparent 46%),
    radial-gradient(circle at 84% 22%, rgba(0, 224, 138, 0.14), transparent 44%),
    var(--mc-bg);
  color: var(--mc-fg);
}}
.mc-root[data-state="0"] {{ --mc-tint: var(--mc-warn); }}
.mc-root[data-state="1"] {{ --mc-tint: var(--mc-indigo); }}
.mc-root[data-state="2"] {{ --mc-tint: var(--mc-warn); }}
.mc-root[data-state="3"] {{ --mc-tint: var(--mc-accent); }}
.mc-shell {{
  width: 100%;
  max-width: 396px;
  display: flex;
  flex-direction: column;
  gap: 14px;
}}
.mc-head {{
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 12px 14px;
  border-radius: 14px;
  background: rgba(17, 21, 31, 0.88);
  border: 1px solid rgba(255, 255, 255, 0.11);
}}
.mc-brand {{
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}}
.mc-title {{
  margin: 0;
  font-size: 18px;
  line-height: 1.2;
  font-weight: 700;
  letter-spacing: 0.01em;
}}
.mc-sub {{
  margin: 0;
  font-size: 12px;
  color: var(--mc-muted);
}}
.mc-pill {{
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 5px 10px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  background: rgba(23, 28, 41, 0.94);
  border: 1px solid var(--mc-tint);
  color: var(--mc-tint);
  white-space: nowrap;
  flex-shrink: 0;
}}
.mc-dot {{
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--mc-tint);
}}
.mc-stage {{
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 12px;
  padding: 20px 16px;
  border-radius: 18px;
  background: linear-gradient(180deg, rgba(23, 28, 41, 0.92), rgba(17, 21, 31, 0.94));
  border: 1px solid rgba(255, 255, 255, 0.12);
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.18);
  text-align: center;
}}
.mc-orb-btn {{
  position: relative;
  width: 148px;
  height: 148px;
  border-radius: 50%;
  border: 2px solid var(--mc-tint);
  background: radial-gradient(circle at 38% 30%, rgba(255, 255, 255, 0.16), rgba(17, 21, 31, 0.92) 70%);
  box-shadow: 0 0 28px rgba(0, 224, 138, 0.18), inset 0 1px 0 rgba(255, 255, 255, 0.28);
  color: var(--mc-fg);
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 6px;
  cursor: pointer;
  flex-shrink: 0;
}}
.mc-orb-label {{
  font-size: 13px;
  font-weight: 700;
  letter-spacing: 0.03em;
}}
.mc-headline {{
  margin: 0;
  font-size: 22px;
  line-height: 1.25;
  font-weight: 700;
}}
.mc-copy {{
  margin: 0;
  font-size: 13px;
  line-height: 1.45;
  color: var(--mc-muted);
}}
.mc-disclosure {{
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 14px;
  border-radius: 14px;
  background: rgba(23, 28, 41, 0.94);
  border: 1px solid rgba(245, 158, 11, 0.55);
  text-align: left;
  width: 100%;
}}
.mc-disclosure-title {{
  margin: 0;
  font-size: 15px;
  font-weight: 700;
  color: var(--mc-warn);
}}
.mc-disclosure-list {{
  margin: 0;
  padding-left: 18px;
  display: flex;
  flex-direction: column;
  gap: 6px;
  font-size: 13px;
  color: var(--mc-fg);
}}
.mc-cta {{
  width: 100%;
  min-height: 46px;
  padding: 11px 16px;
  border-radius: 12px;
  border: 1px solid var(--mc-tint);
  background: var(--mc-tint);
  color: #090b10;
  font-size: 14px;
  font-weight: 700;
  cursor: pointer;
}}
.mc-err {{
  width: 100%;
  padding: 9px 12px;
  border-radius: 10px;
  font-size: 12px;
  color: #fecaca;
  background: rgba(239, 68, 68, 0.16);
  border: 1px solid rgba(239, 68, 68, 0.45);
}}
.mc-metrics {{
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
}}
.mc-metric {{
  display: flex;
  flex-direction: column;
  gap: 3px;
  padding: 10px 12px;
  border-radius: 12px;
  background: rgba(17, 21, 31, 0.9);
  border: 1px solid rgba(255, 255, 255, 0.09);
}}
.mc-mk {{
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--mc-muted);
}}
.mc-mv {{
  font-size: 15px;
  font-weight: 700;
  font-variant-numeric: tabular-nums;
  color: var(--mc-fg);
}}
.mc-routes {{
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 12px;
  border-radius: 14px;
  background: rgba(17, 21, 31, 0.9);
  border: 1px solid rgba(255, 255, 255, 0.09);
}}
.mc-routes-hd {{
  display: flex;
  align-items: center;
  justify-content: space-between;
  font-size: 12px;
  font-weight: 700;
  color: var(--mc-muted);
  text-transform: uppercase;
  letter-spacing: 0.04em;
}}
.mc-route-row {{
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  width: 100%;
  min-height: 44px;
  padding: 10px 12px;
  border-radius: 10px;
  border: 1px solid rgba(255, 255, 255, 0.08);
  background: var(--mc-surface-alt);
  color: var(--mc-fg);
  text-align: left;
  cursor: pointer;
  flex-shrink: 0;
  touch-action: pan-y;
}}
.mc-route-row[data-active="1"] {{
  border-color: var(--mc-tint);
}}
.mc-route-name {{
  font-size: 13px;
  font-weight: 600;
}}
.mc-route-meta {{
  font-size: 12px;
  color: var(--mc-muted);
  white-space: nowrap;
}}
"""
    return _assert_ascii(css, "app.css")


def _emit_web_js(ir: Dict[str, Any]) -> str:
    sa = ir["abi"]["state_atom"]
    ac = ir["abi"]["action_slot"]
    s_off = {f["name"]: f["offset"] for f in sa["fields"]}
    a_off = {f["name"]: f["offset"] for f in ac["fields"]}
    cfg_payload = {
        "name": ir["name"],
        "tagline": ir["tagline"],
        "states": ir["states"],
        "disclosure": ir["disclosure"],
        "routes": ir["routes"],
        "errors": ir["abi"]["errors"],
        "ops": ir["abi"]["ops"],
        "flags": ir["abi"]["flags"],
        "ssm": ir["ssm"],
        "checkStart": sa["checksum"]["start"],
        "checkEnd": sa["checksum"]["end"],
        "sOff": s_off,
        "aOff": a_off,
    }
    cfg_json = json.dumps(cfg_payload, separators=(",", ":"), sort_keys=True)
    js = f"""(function(){{
  "use strict";
  var M = window.Maat, h = M.h, svg = M.svg;
  var CFG = {cfg_json};
  var SO = CFG.sOff, AO = CFG.aOff, OPS = CFG.ops;
  var activeAtom = null, lastAction = null, nextActionSeq = 1;

  function fnv1a32(u8, start, end){{
    var acc = 0x811c9dc5;
    for (var i = start; i < end; i++) {{
      acc = Math.imul((acc ^ u8[i]) >>> 0, 0x01000193) >>> 0;
    }}
    return acc >>> 0;
  }}

  function toUint8Array(input){{
    if (input instanceof Uint8Array) return input;
    if (input instanceof ArrayBuffer) return new Uint8Array(input);
    if (ArrayBuffer.isView(input)) return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    if (typeof input === "string") {{
      var hex = input.replace(/[^0-9a-fA-F]/g, "");
      if (hex.length !== 128) throw new Error("Expected 128 hex chars for StateAtom64");
      var out = new Uint8Array(64);
      for (var i = 0; i < 64; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
      return out;
    }}
    if (Array.isArray(input)) return Uint8Array.from(input);
    throw new Error("Unsupported StateAtom64 input");
  }}

  function readU64(dv, off){{
    var lo = dv.getUint32(off, true);
    var hi = dv.getUint32(off + 4, true);
    var big = (BigInt(hi) << BigInt(32)) | BigInt(lo);
    return {{ big: big, hex: "0x" + big.toString(16).padStart(16, "0"), approx: Number(big) }};
  }}

  function decodeAtom(input){{
    var bytes = toUint8Array(input);
    if (bytes.byteLength !== 64) throw new Error("StateAtom64 must be 64 bytes");
    var dv = new DataView(bytes.buffer, bytes.byteOffset, 64);
    var rx = readU64(dv, SO.rx_bytes);
    var tx = readU64(dv, SO.tx_bytes);
    var chk = dv.getUint32(SO.check, true);
    var calc = fnv1a32(bytes, CFG.checkStart, CFG.checkEnd);
    return {{
      seq: dv.getUint32(SO.seq, true),
      tun_state: dv.getUint8(SO.tun_state),
      err_code: dv.getUint8(SO.err_code),
      flags: dv.getUint8(SO.flags),
      hops: dv.getUint8(SO.hops),
      last_action_seq: dv.getUint32(SO.last_action_seq, true),
      disclosure_ver: dv.getUint16(SO.disclosure_ver, true),
      route_id: dv.getUint16(SO.route_id, true),
      rx_bytes: rx.big.toString(),
      rx_bytes_hex: rx.hex,
      tx_bytes: tx.big.toString(),
      tx_bytes_hex: tx.hex,
      ssm: [
        dv.getFloat32(SO.ssm, true),
        dv.getFloat32(SO.ssm + 4, true),
        dv.getFloat32(SO.ssm + 8, true),
        dv.getFloat32(SO.ssm + 12, true)
      ],
      rtt_us: dv.getUint32(SO.rtt_us, true),
      uptime_s: dv.getUint32(SO.uptime_s, true),
      frame_tick: dv.getUint32(SO.frame_tick, true),
      check: chk,
      check_calc: calc,
      check_ok: chk === calc
    }};
  }}

  function encodeAction(op, arg0, arg1, capTag32){{
    var code = op >>> 0;
    if (code < 1 || code > 4) throw new Error("Illegal ActionSlot16 op");
    var seq = Math.max(nextActionSeq, (activeAtom ? activeAtom.last_action_seq : 0) + 1) >>> 0;
    nextActionSeq = (seq + 1) >>> 0;
    var buf = new ArrayBuffer(16);
    var dv = new DataView(buf);
    dv.setUint32(AO.action_seq, seq, true);
    dv.setUint8(AO.op, code);
    dv.setUint8(AO.arg0, (arg0 || 0) & 255);
    dv.setUint16(AO.arg1, (arg1 || 0) & 65535, true);
    dv.setUint32(AO.cap_tag32, (capTag32 || 0) >>> 0, true);
    dv.setUint32(AO.reserved, 0, true);
    lastAction = new Uint8Array(buf);
    return lastAction;
  }}

  function stepCockpitSsm(h4, tunState, dtRaw){{
    var dt = Math.max(CFG.ssm.dt_min, Math.min(CFG.ssm.dt_max, dtRaw));
    var w = CFG.ssm.omega_rad_s;
    var wdt = w * dt;
    var e = Math.exp(-wdt);
    var a00 = e * (1 + wdt), a01 = e * dt;
    var a10 = -e * w * w * dt, a11 = e * (1 - wdt);
    var b0 = 1 - e * (1 + wdt), b1 = e * w * w * dt;
    var u = Math.max(0, Math.min(3, tunState)) / 3;
    return [
      a00 * h4[0] + a01 * h4[1] + b0 * u,
      a10 * h4[0] + a11 * h4[1] + b1 * u,
      a00 * h4[2] + a01 * h4[3] + b0 * u,
      a10 * h4[2] + a11 * h4[3] + b1 * u
    ];
  }}

  function fmtBytes(rawStr){{
    var n = Number(rawStr);
    if (!isFinite(n) || n < 1024) return rawStr + " B";
    if (n < 1048576) return (n / 1024).toFixed(1) + " KB";
    if (n < 1073741824) return (n / 1048576).toFixed(1) + " MB";
    return (n / 1073741824).toFixed(2) + " GB";
  }}

  function fmtUptime(sec){{
    var m = Math.floor(sec / 60), s = sec % 60;
    return (m < 10 ? "0" : "") + m + ":" + (s < 10 ? "0" : "") + s;
  }}

  function shieldIcon(){{
    return svg("svg", {{ viewBox: "0 0 40 40", width: 40, height: 40, "aria-hidden": "true" }},
      svg("path", {{ d: "M20 4 L33 9 V19 C33 27 27.5 33 20 36 C12.5 33 7 27 7 19 V9 Z", fill: "none", stroke: "currentColor", "stroke-width": 2.2 }}),
      svg("circle", {{ cx: 20, cy: 19, r: 4, fill: "currentColor" }}));
  }}

  function mkBtn(id, cls, fn, children){{
    var attrs = {{ type: "button", className: cls }};
    if (id) attrs.id = id;
    var b = h("button", attrs, children);
    b.addEventListener("click", fn);
    return b;
  }}

  function requestAction(op, arg0, arg1){{
    var slot = encodeAction(op, arg0, arg1, 0);
    if (typeof window.__MAAT_ACTION_SINK__ === "function") window.__MAAT_ACTION_SINK__(slot);
    return slot;
  }}

  function render(){{
    var root = document.getElementById("app");
    var a = activeAtom;
    var stIdx = a.tun_state >= 0 && a.tun_state <= 3 ? a.tun_state : 0;
    var st = CFG.states[stIdx];
    root.setAttribute("data-state", String(stIdx));
    var errEntry = CFG.errors[a.err_code] || CFG.errors[0];

    var stageItems = [];
    if (stIdx === 0) {{
      stageItems.push(
        h("section", {{ id: "prominent-disclosure", className: "mc-disclosure", "aria-label": "Prominent VPN Disclosure" }},
          h("h2", {{ className: "mc-disclosure-title" }}, CFG.disclosure.title),
          h("p", {{ className: "mc-copy" }}, CFG.disclosure.summary),
          h("ul", {{ className: "mc-disclosure-list" }}, CFG.disclosure.bullets.map(function(line){{
            return h("li", null, line);
          }})),
          mkBtn("accept_disclosure", "mc-cta", function(){{ requestAction(OPS.AcceptDisclosure, 0, 0); }}, CFG.disclosure.cta))
      );
    }} else {{
      var primaryOp = stIdx === 1 ? OPS.Connect : OPS.Disconnect;
      stageItems.push(
        mkBtn("cockpit-orb", "mc-orb-btn", function(){{ requestAction(primaryOp, a.hops || 2, a.route_id || 1); }}, [
          shieldIcon(),
          h("span", {{ className: "mc-orb-label" }}, st.cta)
        ]),
        h("h2", {{ id: "cockpit-state-headline", className: "mc-headline" }}, st.headline),
        h("p", {{ id: "cockpit-state-subline", className: "mc-copy" }}, st.subline),
        mkBtn("cockpit-cta", "mc-cta", function(){{ requestAction(primaryOp, a.hops || 2, a.route_id || 1); }}, st.cta)
      );
    }}
    if (a.err_code !== 0) {{
      stageItems.push(h("div", {{ id: "cockpit-err", className: "mc-err", role: "alert" }}, errEntry.label));
    }}

    var routeList = h("section", {{ className: "mc-routes", "aria-label": "Tunnel routes" }}, [
      h("div", {{ className: "mc-routes-hd" }}, [
        h("span", null, "Active Route"),
        h("span", null, String(a.hops || 2) + "-Hop")
      ])
    ].concat(CFG.routes.map(function(rt){{
      var btn = mkBtn("route-" + rt.id, "mc-route-row", function(){{ requestAction(OPS.SetRoute, rt.hops, rt.id); }}, [
        h("span", {{ className: "mc-route-name" }}, rt.label),
        h("span", {{ className: "mc-route-meta" }}, rt.region)
      ]);
      btn.setAttribute("data-active", a.route_id === rt.id ? "1" : "0");
      return btn;
    }})));

    var rttMs = (a.rtt_us / 1000).toFixed(1) + " ms";
    var shell = h("main", {{ className: "mc-shell" }}, [
      h("header", {{ className: "mc-head" }}, [
        h("div", {{ className: "mc-brand" }}, [
          h("h1", {{ className: "mc-title" }}, CFG.name),
          h("p", {{ className: "mc-sub" }}, CFG.tagline)
        ]),
        h("span", {{ id: "cockpit-state-badge", className: "mc-pill" }}, [
          h("span", {{ className: "mc-dot" }}),
          st.badge
        ])
      ]),
      h("section", {{ className: "mc-stage" }}, stageItems),
      h("section", {{ className: "mc-metrics", "aria-label": "Tunnel telemetry" }}, [
        h("div", {{ className: "mc-metric" }}, [h("span", {{ className: "mc-mk" }}, "Received"), h("span", {{ id: "metric-rx", className: "mc-mv" }}, fmtBytes(a.rx_bytes))]),
        h("div", {{ className: "mc-metric" }}, [h("span", {{ className: "mc-mk" }}, "Sent"), h("span", {{ id: "metric-tx", className: "mc-mv" }}, fmtBytes(a.tx_bytes))]),
        h("div", {{ className: "mc-metric" }}, [h("span", {{ className: "mc-mk" }}, "Latency"), h("span", {{ id: "metric-rtt", className: "mc-mv" }}, rttMs)]),
        h("div", {{ className: "mc-metric" }}, [h("span", {{ className: "mc-mk" }}, "Uptime"), h("span", {{ id: "metric-uptime", className: "mc-mv" }}, fmtUptime(a.uptime_s))])
      ]),
      routeList
    ]);
    root.replaceChildren(shell);
  }}

  function applyAtomBytes(input){{
    activeAtom = decodeAtom(input);
    render();
    return activeAtom;
  }}

  var initBytes = new Uint8Array(64);
  var initDv = new DataView(initBytes.buffer);
  initDv.setUint8(SO.hops, 2);
  initDv.setUint16(SO.disclosure_ver, 1, true);
  initDv.setUint16(SO.route_id, 1, true);
  initDv.setUint32(SO.check, fnv1a32(initBytes, CFG.checkStart, CFG.checkEnd), true);
  applyAtomBytes(initBytes);

  window.MaatCockpit = {{
    decodeAtom: decodeAtom,
    encodeAction: encodeAction,
    applyAtomBytes: applyAtomBytes,
    stepSsm: function(dt){{ return stepCockpitSsm(activeAtom.ssm, activeAtom.tun_state, dt); }},
    getState: function(){{ return {{ atom: activeAtom, lastAction: lastAction ? Array.from(lastAction) : null }}; }}
  }};
}})();
"""
    return _assert_ascii(js, "app.js")


def _emit_web_html(ir: Dict[str, Any]) -> str:
    title = html_lib.escape(str(ir["name"]), quote=True)
    csp = (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src data:; "
        "connect-src 'none'; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'"
    )
    html_src = (
        "<!doctype html>\n"
        "<html lang=\"en\">\n"
        "<head>\n"
        "  <meta charset=\"utf-8\">\n"
        "  <meta name=\"viewport\" content=\"width=device-width,initial-scale=1,viewport-fit=cover\">\n"
        f"  <meta http-equiv=\"Content-Security-Policy\" content=\"{csp}\">\n"
        f"  <title>{title}</title>\n"
        "  <link rel=\"stylesheet\" href=\"./maat-tokens.css\">\n"
        "  <link rel=\"stylesheet\" href=\"./app.css\">\n"
        "</head>\n"
        "<body>\n"
        "  <div id=\"app\" class=\"mc-root\" data-state=\"0\"></div>\n"
        "  <script src=\"./maat.min.js\"></script>\n"
        "  <script src=\"./maat-layout-lint.min.js\"></script>\n"
        "  <script src=\"./app.js\"></script>\n"
        "</body>\n"
        "</html>\n"
    )
    return _assert_ascii(html_src, "index.html")


def _emit_android_a11y_helper(ir: Dict[str, Any]) -> str:
    """Emit synchronized Android ExploreByTouchHelper virtual AccessibilityNodeInfo tree from Maat-IR."""
    states = ir["states"]
    disc = ir["disclosure"]
    state_when_lines = []
    for st in states:
        code = int(st["code"])
        badge = str(st["badge"]).replace('"', "'")
        cta = str(st["cta"]).replace('"', "'")
        state_when_lines.append(f'            {code} -> "{badge}. {cta}"')
    when_body = "\n".join(state_when_lines)
    disc_summary = str(disc["summary"]).replace('"', "'")
    kt = f"""package ai.blindlabs.blindvpn

import android.graphics.Rect
import android.os.Bundle
import android.view.View
import android.view.accessibility.AccessibilityEvent
import androidx.core.view.accessibility.AccessibilityNodeInfoCompat
import androidx.customview.widget.ExploreByTouchHelper
import kotlin.math.min

/**
 * Auto-generated by Maat-IR (maat_native_gen.py) -- synchronized semantic tree
 * for pure-GLES SDF cockpit views (TalkBack + Play Store Robo crawler parity).
 *
 * Causal source: StateAtom64 byte 4 (tun_state) and bytes 32..48 (u_ssm).
 */
class CockpitAccessibilityHelper(
    private val host: View,
    private val readTunState: () -> Int,
    private val readRouteId: () -> Int,
    private val onVirtualClick: (Int) -> Unit
) : ExploreByTouchHelper(host) {{

    companion object {{
        const val NODE_ORB = 1
        const val NODE_PRIMARY_PILL = 2
        const val NODE_ROUTE_PICKER = 3
    }}

    private fun uvRect(x0: Float, y0: Float, x1: Float, y1: Float): Rect {{
        val w = host.width.toFloat()
        val h = host.height.toFloat()
        val mn = min(w, h)
        if (mn <= 0.0f) return Rect(0, 0, 1, 1)
        val left = (0.5f * w + x0 * mn).toInt()
        val right = (0.5f * w + x1 * mn).toInt()
        val top = (0.5f * h - y1 * mn).toInt()
        val bottom = (0.5f * h - y0 * mn).toInt()
        return Rect(left, top, right, bottom)
    }}

    private fun stateLabel(tunState: Int): String {{
        return when (tunState) {{
{when_body}
            else -> "Disconnected"
        }}
    }}

    override fun getVirtualViewAt(x: Float, y: Float): Int {{
        if (uvRect(-0.21f, -0.09f, 0.21f, 0.33f).contains(x.toInt(), y.toInt())) return NODE_ORB
        if (uvRect(-0.32f, -0.428f, 0.32f, -0.292f).contains(x.toInt(), y.toInt())) return NODE_PRIMARY_PILL
        if (uvRect(-0.32f, 0.36f, 0.32f, 0.48f).contains(x.toInt(), y.toInt())) return NODE_ROUTE_PICKER
        return INVALID_ID
    }}

    override fun getVisibleVirtualViews(virtualViewIds: MutableList<Int>) {{
        virtualViewIds.add(NODE_ROUTE_PICKER)
        virtualViewIds.add(NODE_ORB)
        virtualViewIds.add(NODE_PRIMARY_PILL)
    }}

    override fun onPopulateNodeForVirtualView(virtualViewId: Int, node: AccessibilityNodeInfoCompat) {{
        val st = readTunState()
        node.className = "android.widget.Button"
        node.isClickable = true
        node.addAction(AccessibilityNodeInfoCompat.ACTION_CLICK)
        when (virtualViewId) {{
            NODE_ORB -> {{
                node.contentDescription = "BlindVPN Shield: " + stateLabel(st)
                node.setBoundsInParent(uvRect(-0.21f, -0.09f, 0.21f, 0.33f))
            }}
            NODE_PRIMARY_PILL -> {{
                node.contentDescription = if (st == 0) {{
                    "Prominent Disclosure: {disc_summary} Activate to agree and continue."
                }} else {{
                    "Primary Action: " + stateLabel(st)
                }}
                node.setBoundsInParent(uvRect(-0.32f, -0.428f, 0.32f, -0.292f))
            }}
            NODE_ROUTE_PICKER -> {{
                node.contentDescription = "2-Hop Privacy Route #" + readRouteId().toString()
                node.setBoundsInParent(uvRect(-0.32f, 0.36f, 0.32f, 0.48f))
            }}
            else -> {{
                node.contentDescription = "BlindVPN"
                node.setBoundsInParent(Rect(0, 0, 1, 1))
            }}
        }}
    }}

    override fun onPerformActionForVirtualView(virtualViewId: Int, action: Int, arguments: Bundle?): Boolean {{
        if (action == AccessibilityNodeInfoCompat.ACTION_CLICK) {{
            onVirtualClick(virtualViewId)
            sendEventForVirtualView(virtualViewId, AccessibilityEvent.TYPE_VIEW_CLICKED)
            return true
        }}
        return false
    }}
}}
"""
    return _assert_ascii(kt, "CockpitAccessibilityHelper.kt")


def _write_and_hash(path: Path, data: bytes) -> Dict[str, Any]:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def load_ir(path: Path | str) -> Dict[str, Any]:
    """Load and validate a Maat-IR JSON file."""
    return validate_ir(json.loads(Path(path).read_text(encoding="utf-8")))


def compile_cockpit(ir_or_path: Dict[str, Any] | Path | str, out_dir: Path | str) -> Dict[str, Any]:
    """Compile one Maat-IR spec into zero-drift web/ and native/ backends."""
    ir = load_ir(ir_or_path) if isinstance(ir_or_path, (Path, str)) else validate_ir(ir_or_path)
    dest = Path(out_dir).resolve()
    web_dir = dest / "web"
    nat_dir = dest / "native"
    web_dir.mkdir(parents=True, exist_ok=True)
    nat_dir.mkdir(parents=True, exist_ok=True)

    manifest: Dict[str, Dict[str, Any]] = {}
    for asset in _VENDOR_ASSETS:
        src_p = _HERE / asset
        raw = src_p.read_bytes()
        manifest[f"web/{asset}"] = _write_and_hash(web_dir / asset, raw)

    generated: Tuple[Tuple[str, Path, str], ...] = (
        ("web/index.html", web_dir / "index.html", _emit_web_html(ir)),
        ("web/app.css", web_dir / "app.css", _emit_web_css(ir)),
        ("web/app.js", web_dir / "app.js", _emit_web_js(ir)),
        ("native/state_atom.h", nat_dir / "state_atom.h", _emit_state_atom_h(ir)),
        ("native/cockpit_sdf.glsl", nat_dir / "cockpit_sdf.glsl", _emit_cockpit_glsl(ir)),
        ("native/cockpit_sdf.wgsl", nat_dir / "cockpit_sdf.wgsl", _emit_cockpit_wgsl(ir)),
        ("native/CockpitAccessibilityHelper.kt", nat_dir / "CockpitAccessibilityHelper.kt", _emit_android_a11y_helper(ir)),
    )
    for rel, path, text in generated:
        manifest[rel] = _write_and_hash(path, text.encode("ascii"))

    return {
        "ok": True,
        "ir_id": ir["id"],
        "out_dir": str(dest),
        "files": dict(sorted(manifest.items())),
    }


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Compile Maat-IR cockpit spec into web/ and native/ backends")
    ap.add_argument("--ir", required=True, help="Path to Maat-IR JSON spec")
    ap.add_argument("--out", required=True, help="Output directory")
    ap.add_argument("--json", action="store_true", help="Print JSON manifest")
    args = ap.parse_args(argv)
    rep = compile_cockpit(Path(args.ir), Path(args.out))
    if args.json:
        print(json.dumps(rep, indent=2, sort_keys=True))
    else:
        print(f"OK [maat_native_gen]: {rep['ir_id']} -> {rep['out_dir']} ({len(rep['files'])} files)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
