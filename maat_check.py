#!/usr/bin/env python3
"""
Maat Static Validator & API E2E Prober (MAAT-01 .. MAAT-27).

Zero external dependencies (Python 3 stdlib + sibling build_maat.py only).
Static mode never executes target server/UI Python modules; uses ast.parse() and HTMLParser exclusively.
Optional --api-e2e mode executes real HTTP API end-to-end contract & counterfactual probes.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import re
import sys
import tempfile
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import build_maat  # noqa: E402

# Hex-decoded vendor trademark patterns so this repo has 0 raw literal hits.
_VENDOR_HEX_COMBO: Tuple[str, ...] = tuple(
    bytes.fromhex(h).decode("ascii")
    for h in (
        "23343238356634",
        "23666262633034",
        "23333461383533",
        "23656134333335",
    )
)
_VENDOR_TRIANGLE_PATH = bytes.fromhex("4d382e35203468376c362031302e35").decode("ascii").lower()
_EXTERNAL_CDN_RE = re.compile(
    r"(?:https?:)?//(?:fonts\.googleapis\.com|fonts\.gstatic\.com|unpkg\.com|cdnjs\.cloudflare\.com|cdn\.jsdelivr\.net|ajax\.googleapis\.com)",
    re.IGNORECASE,
)
_CSS_EXTERNAL_IMPORT_RE = re.compile(
    r"@import\s+(?:url\s*\(\s*)?['\"]?(?:https?:)?//[^)'\"\s]+",
    re.IGNORECASE,
)
_VENDOR_JS_BASENAMES = frozenset({
    "maat.js", "maat.min.js", "maat-kit.js", "maat-kit.min.js",
    "maat-layout-lint.js", "maat-layout-lint.min.js",
    "maat-store.js", "maat-store.min.js",
    "maat-akasha.js", "maat-akasha.min.js",
})

# Dynamically constructed needles so this file never carries raw forbidden sink literals.
_SINK_INNER_HTML = "inner" + "HTML"
_SINK_OUTER_HTML = "outer" + "HTML"
_SINK_INSERT_ADJ_HTML = "insertAdjacent" + "HTML"
_SINK_DOC_WRITE = "document." + "write"
_SINK_DOC_WRITELN = "document." + "writeln"
_SINK_EVAL_NAME = "ev" + "al"
_SINK_FUNC_CTOR = "Function"
_SCRIPT_CLOSE_TAG = "</" + "script>"
_SCRIPT_BLOCK_RE = re.compile(r"<script\b([^>]*)>([\s\S]*?)" + "</" + r"script>", re.IGNORECASE)
_CLAMP_RE = re.compile(r"\." + "cl" + r"amp\s*\(")

_CANONICAL_SSO_ROUTES: Set[Tuple[str, str]] = {
    ("POST", "/mail/api/v1/auth/register"),
    ("POST", "/mail/api/v1/auth/login"),
    ("POST", "/mail/api/v1/auth/salt"),
    ("GET", "/mail/api/v1/auth/salt"),
}

_JARGON_CASE_SENSITIVE = frozenset({"JWK", "ECDSA", "P-256", "WebCrypto", "AES-GCM/AES-256"})

JARGON_PATTERNS: List[Tuple[str, str]] = [
    ("WebCrypto", r"\bWebCrypto\b"),
    ("P-256", r"\bP-256\b"),
    ("ECDSA", r"\bECDSA\b"),
    ("ECDH/ecdh_", r"\bECDH\b|ecdh_"),
    ("Self-sovereign", r"Self-sovereign|self-sovereign"),
    ("AES-GCM/AES-256", r"\bAES-(?:GCM|256(?:-GCM)?)\b"),
    ("HKDF/PBKDF2/Argon2", r"\b(?:HKDF|PBKDF2|Argon2)\b"),
    ("JWK", r"\bJWK\b"),
    ("pubkey", r"\bpubkey\b|pubkey_id"),
    ("ciphertext", r"\bciphertext\b"),
    ("keypair/provisioned", r"\b(?:keypair|provisioned)\b"),
    ("O(1)/shred", r"\bO\(1\)|\bshred(?:ded)?\b"),
    ("Ed25519/X25519/RSA/SHA-256", r"\b(?:Ed25519|X25519|RSA-\d+|SHA-256|secp256k1)\b"),
    ("raw_hex_id", r"\b(?:bf_[0-9a-f]{8,}|0x[0-9a-fA-F]{12,}|[0-9a-f]{24,})\b"),
    ("node_handle", r"\bnode_[0-9a-f]{4,}\b"),
    ("Epoch_jargon", r"\bEpoch\s*\d+|\(E\d+\)"),
    ("relay_jargon", r"\b(?:the relay|relay shred|blind relay)\b"),
    ("crypto.subtle", r"crypto\.subtle"),
]

_INLINE_HANDLER_RE = re.compile(r"^on[a-z]+$", re.IGNORECASE)
_BAD_URL_SCHEME_RE = re.compile(r"^\s*(?:javascript|vbscript):|^\s*data\s*:\s*text/html", re.IGNORECASE)
_JS_URL_CALLERS = frozenset({
    "fetch", "apiFetch", "apiGet", "apiPost", "apiPut", "apiDelete", "apiJson",
})
_JS_DIALOG_CALLERS = frozenset({
    "confirm", "alert", "prompt", "showToast", "toast", "setText", "showBanner",
})
_JS_SELECTOR_CALLERS = frozenset({
    "querySelector", "querySelectorAll", "closest", "bindGroup", "matches", "qs", "qsa",
})
_MAIL_ADMIN_FLOW_FNS = frozenset({
    "registerMailboxFlow", "zkRegisterFlow", "sendCompose",
})
_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"})
_MAAT_ROUTE_COMMENT_RE = re.compile(
    r"#\s*maat-route\s*:\s*(GET|POST|PUT|DELETE|PATCH)\s+(/\S*)",
    re.IGNORECASE,
)


def _unquote_js_string(tok: str) -> str:
    """Decode a JS single- or double-quoted string literal token into Python text."""
    if len(tok) < 2 or tok[0] != tok[-1] or tok[0] not in ("'", '"'):
        return tok
    body = tok[1:-1]
    out: List[str] = []
    i = 0
    n = len(body)
    esc_map = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", "'": "'", '"': '"', "0": "\0"}
    while i < n:
        ch = body[i]
        if ch == "\\" and i + 1 < n:
            nxt = body[i + 1]
            if nxt in esc_map:
                out.append(esc_map[nxt])
                i += 2
                continue
            if nxt == "x" and i + 3 < n:
                try:
                    out.append(chr(int(body[i + 2:i + 4], 16)))
                    i += 4
                    continue
                except ValueError:
                    pass
            if nxt == "u" and i + 5 < n:
                try:
                    out.append(chr(int(body[i + 2:i + 6], 16)))
                    i += 6
                    continue
                except ValueError:
                    pass
            out.append(nxt)
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _resolve_static_path(node: ast.AST, base_dir: Path, env: Dict[str, Any]) -> Optional[Path]:
    """Statically evaluate simple Path(__file__) / os.path expressions without executing code."""
    if isinstance(node, ast.Name):
        if node.id == "__file__":
            return base_dir / "__init__.py"
        val = env.get(node.id)
        if isinstance(val, Path):
            return val
        if isinstance(val, str):
            p = Path(val)
            return p if p.is_absolute() else (base_dir / p)
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        p = Path(node.value)
        return p if p.is_absolute() else (base_dir / p)
    if isinstance(node, ast.Attribute):
        if node.attr == "parent":
            inner = _resolve_static_path(node.value, base_dir, env)
            return inner.parent if inner is not None else None
        return None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        left = _resolve_static_path(node.left, base_dir, env)
        right = _eval_static_str(node.right, base_dir, env)
        if left is not None and isinstance(right, str):
            return left / right
        return None
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Name) and node.func.id == "Path" and len(node.args) == 1:
            return _resolve_static_path(node.args[0], base_dir, env)
        if isinstance(node.func, ast.Attribute):
            if node.func.attr == "resolve" and not node.args:
                return _resolve_static_path(node.func.value, base_dir, env)
            if node.func.attr == "with_name" and len(node.args) == 1:
                base_p = _resolve_static_path(node.func.value, base_dir, env)
                name = _eval_static_str(node.args[0], base_dir, env)
                if base_p is not None and isinstance(name, str):
                    return base_p.with_name(name)
            if node.func.attr == "dirname" and len(node.args) == 1:
                inner = _resolve_static_path(node.args[0], base_dir, env)
                return inner.parent if inner is not None else None
            if node.func.attr == "join" and node.args:
                first = _resolve_static_path(node.args[0], base_dir, env)
                if first is None:
                    return None
                cur = first
                for arg in node.args[1:]:
                    part = _eval_static_str(arg, base_dir, env)
                    if not isinstance(part, str):
                        return None
                    cur = cur / part
                return cur
    return None


def _eval_static_str(node: ast.AST, base_dir: Path, env: Dict[str, Any]) -> Optional[str]:
    """Statically evaluate string constants, +, f-strings, .replace(), and sibling read_text()."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        val = env.get(node.id)
        return val if isinstance(val, str) else None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _eval_static_str(node.left, base_dir, env)
        right = _eval_static_str(node.right, base_dir, env)
        if left is not None and right is not None:
            return left + right
        return None
    if isinstance(node, ast.JoinedStr):
        parts: List[str] = []
        for val in node.values:
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                parts.append(val.value)
            elif isinstance(val, ast.FormattedValue):
                ev = _eval_static_str(val.value, base_dir, env)
                if ev is None:
                    return None
                parts.append(ev)
            else:
                return None
        return "".join(parts)
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Attribute):
            attr = node.func.attr
            if attr == "replace" and len(node.args) in (2, 3):
                target = _eval_static_str(node.func.value, base_dir, env)
                old = _eval_static_str(node.args[0], base_dir, env)
                new = _eval_static_str(node.args[1], base_dir, env)
                if target is not None and old is not None and new is not None:
                    if len(node.args) == 3 and isinstance(node.args[2], ast.Constant) and isinstance(node.args[2].value, int):
                        return target.replace(old, new, node.args[2].value)
                    return target.replace(old, new)
                return None
            if attr in ("strip", "lstrip", "rstrip"):
                target = _eval_static_str(node.func.value, base_dir, env)
                if target is not None:
                    arg = _eval_static_str(node.args[0], base_dir, env) if node.args else None
                    return getattr(target, attr)(arg)
                return None
            if attr == "read_text":
                path_obj = _resolve_static_path(node.func.value, base_dir, env)
                if path_obj is not None and path_obj.is_file():
                    return path_obj.read_text("utf-8", errors="replace")
                return None
            if attr == "read" and isinstance(node.func.value, ast.Call):
                inner_call = node.func.value
                if isinstance(inner_call.func, ast.Name) and inner_call.func.id == "open" and inner_call.args:
                    path_obj = _resolve_static_path(inner_call.args[0], base_dir, env)
                    if path_obj is not None and path_obj.is_file():
                        return path_obj.read_text("utf-8", errors="replace")
                return None
    return None


def extract_html_from_ui(ui_path: Path, html_var: Optional[str] = None) -> Tuple[Optional[str], Optional[str]]:
    """
    Extract HTML from a .html/.htm file or via ast.parse() from a .py file.
    Returns (html_text, error_message).
    """
    if not ui_path.is_file():
        return None, f"UI file not found: {ui_path}"
    if ui_path.suffix.lower() in (".html", ".htm"):
        return ui_path.read_text("utf-8", errors="replace"), None

    src = ui_path.read_text("utf-8", errors="replace")
    if ui_path.suffix.lower() == ".rs":
        var_pat = re.escape(html_var) if html_var else r"[A-Z0-9_]*HTML[A-Z0-9_]*"
        rs_m = re.search(
            r'\bconst\s+' + var_pat + r'\s*:\s*&(?:\'static\s+)?str\s*=\s*r(#*)"([\s\S]*?)"\1\s*;',
            src,
        )
        if rs_m:
            return rs_m.group(2), None
        return None, f"Could not statically resolve Rust HTML const ({html_var or '*HTML*'}) in {ui_path}"

    try:
        tree = ast.parse(src, filename=str(ui_path))
    except SyntaxError as exc:
        return None, f"Failed to AST-parse UI Python file {ui_path}: {exc}"

    base_dir = ui_path.resolve().parent
    env: Dict[str, Any] = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign):
            val_str = _eval_static_str(stmt.value, base_dir, env)
            val_path = None if val_str is not None else _resolve_static_path(stmt.value, base_dir, env)
            val = val_str if val_str is not None else val_path
            if val is not None:
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        env[tgt.id] = val
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            val_str = _eval_static_str(stmt.value, base_dir, env)
            val_path = None if val_str is not None else _resolve_static_path(stmt.value, base_dir, env)
            val = val_str if val_str is not None else val_path
            if val is not None:
                env[stmt.target.id] = val

    candidates = [html_var] if html_var else ["INDEX_HTML", "INDEX_HTML_TEMPLATE", "APP_HTML"]
    for name in candidates:
        if name and isinstance(env.get(name), str):
            return env[name], None
    return None, f"Could not statically resolve HTML variable ({', '.join(c for c in candidates if c)}) in {ui_path}"


def extract_scripts(html: str) -> List[Dict[str, Any]]:
    """Extract <script> blocks with index, attributes, body, line offset, and JS flag."""
    scripts: List[Dict[str, Any]] = []
    for idx, match in enumerate(_SCRIPT_BLOCK_RE.finditer(html)):
        attrs_raw = match.group(1) or ""
        body = match.group(2) or ""
        line = html.count("\n", 0, match.start(2)) + 1
        type_m = re.search(r'\btype\s*=\s*["\']?([^"\'\s>]+)', attrs_raw, re.IGNORECASE)
        script_type = (type_m.group(1).lower() if type_m else "")
        is_js = script_type in ("", "text/javascript", "application/javascript", "module")
        scripts.append({
            "index": idx,
            "attrs": attrs_raw,
            "body": body,
            "line": line,
            "is_js": is_js,
        })
    return scripts


class _DomInspector(HTMLParser):
    """Single-pass HTMLParser collecting XSS, controls, IDs, CSP/waterfall tags, SVG text, and visible text."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.in_script = 0
        self.in_style = 0
        self.in_template = 0
        self.skip_qs_depth = 0
        self.form_stack: List[Optional[str]] = []
        self.all_ids: Set[str] = set()
        self.controls: List[Dict[str, Any]] = []
        self.xss_findings: List[str] = []
        self.visible_chunks: List[str] = []
        self.raw_attr_ids_and_text: List[str] = []
        self.module_script_srcs: List[str] = []
        self.external_script_srcs: List[str] = []
        self.local_script_srcs: List[str] = []
        self.stylesheet_links: List[str] = []
        self.external_link_hrefs: List[str] = []
        self.iframe_srcs: List[str] = []
        self.bad_img_srcs: List[str] = []
        self.svg_stack: List[Dict[str, Any]] = []
        self.erd_lbl_g_depth = 0
        self.svg_raw_midpoint_texts: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        if self.in_script or self.in_style:
            return
        if t == "script":
            self.in_script += 1
        elif t == "style":
            self.in_style += 1
        elif t == "template":
            self.in_template += 1

        attr_map: Dict[str, str] = {}
        for k, v in attrs:
            kl = k.lower()
            val = "" if v is None else v
            attr_map[kl] = val
            if _INLINE_HANDLER_RE.match(kl):
                self.xss_findings.append(f"inline event attribute <{t} {kl}=...>")
            elif kl == "srcdoc":
                self.xss_findings.append(f"disallowed srcdoc attribute on <{t}>")
            elif kl in ("href", "src", "action", "formaction") and _BAD_URL_SCHEME_RE.search(val):
                self.xss_findings.append(f"dangerous URL scheme in <{t} {kl}={val[:40]!r}>")

        if self.in_template == 0:
            if t == "script":
                src_v = attr_map.get("src", "").strip()
                stype = attr_map.get("type", "").strip().lower()
                if src_v:
                    if stype == "module":
                        self.module_script_srcs.append(src_v)
                    if src_v.lower().startswith(("http://", "https://", "//")):
                        self.external_script_srcs.append(src_v)
                    elif not src_v.lower().startswith(("data:", "blob:")):
                        self.local_script_srcs.append(src_v)
            elif t == "link":
                rel_v = attr_map.get("rel", "").strip().lower()
                rel_tokens = set(rel_v.split())
                href_v = attr_map.get("href", "").strip()
                if "stylesheet" in rel_tokens and href_v:
                    self.stylesheet_links.append(href_v)
                _non_fetch_rels = {"canonical", "alternate", "author", "license", "me", "prev", "next", "search", "help"}
                is_meta_only_rel = bool(rel_tokens) and rel_tokens.issubset(_non_fetch_rels)
                if href_v.lower().startswith(("http://", "https://", "//")) and not is_meta_only_rel:
                    self.external_link_hrefs.append(href_v)
            elif t == "iframe":
                src_v = attr_map.get("src", "").strip()
                if src_v and src_v.lower() != "about:blank":
                    self.iframe_srcs.append(src_v)
            elif t == "img":
                src_v = attr_map.get("src", "").strip()
                if src_v and not src_v.lower().startswith("data:"):
                    self.bad_img_srcs.append(src_v)
            elif t == "svg":
                self.svg_stack.append({"has_edge": False, "raw_texts": []})
            elif self.svg_stack:
                if t in ("line", "path", "polyline"):
                    self.svg_stack[-1]["has_edge"] = True
                elif t == "g":
                    gcls = attr_map.get("class", "").split()
                    if "erd-edge-lbl" in gcls or "erd-lbl-group" in gcls or self.erd_lbl_g_depth > 0:
                        self.erd_lbl_g_depth += 1
                elif t == "text":
                    anchor = attr_map.get("text-anchor", "").strip().lower()
                    is_mid = anchor == "middle" or attr_map.get("data-midpoint", "").strip().lower() == "true"
                    has_offset = any(k in attr_map for k in ("dy", "dx", "transform", "data-offset"))
                    if is_mid and not has_offset and self.erd_lbl_g_depth == 0:
                        tid = attr_map.get("id", "") or f"x={attr_map.get('x', '?')},y={attr_map.get('y', '?')}"
                        self.svg_stack[-1]["raw_texts"].append(tid)

        el_id = attr_map.get("id", "").strip()
        if self.skip_qs_depth > 0:
            self.skip_qs_depth += 1
        elif el_id == "qs-code":
            self.skip_qs_depth = 1

        if t in ("script", "style", "template") or self.in_template > 0:
            return

        if el_id:
            self.all_ids.add(el_id)
            self.raw_attr_ids_and_text.append(el_id)

        if t == "form":
            self.form_stack.append(el_id or None)

        role = attr_map.get("role", "").strip().lower()
        input_type = attr_map.get("type", "").strip().lower()
        is_control = (
            t == "button"
            or t == "form"
            or (t == "input" and input_type == "submit")
            or role in ("tab", "button")
        )
        if is_control and el_id:
            classes = [c for c in attr_map.get("class", "").split() if c]
            data_attrs = [k for k in attr_map.keys() if k.startswith("data-")]
            parent_form_id: Optional[str] = None
            for fid in reversed(self.form_stack):
                if fid:
                    parent_form_id = fid
                    break
            if t == "form":
                parent_form_id = None
            is_submit = (
                (t == "input" and input_type == "submit")
                or (t == "button" and input_type in ("", "submit"))
            )
            static_opt = (
                attr_map.get("data-maat-static", "").strip().lower() == "true"
                or attr_map.get("data-maat-static", "").strip().lower() == "true"
            )
            self.controls.append({
                "id": el_id,
                "tag": t,
                "classes": classes,
                "data_attrs": data_attrs,
                "parent_form_id": parent_form_id,
                "is_submit": is_submit,
                "static_opt_out": static_opt,
            })

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "script" and self.in_script > 0:
            self.in_script -= 1
            return
        if t == "style" and self.in_style > 0:
            self.in_style -= 1
            return
        if self.in_script or self.in_style:
            return
        if t == "template" and self.in_template > 0:
            self.in_template -= 1
        if t == "g" and self.erd_lbl_g_depth > 0:
            self.erd_lbl_g_depth -= 1
        if t == "svg" and self.svg_stack:
            info = self.svg_stack.pop()
            if info["has_edge"] and info["raw_texts"]:
                self.svg_raw_midpoint_texts.extend(info["raw_texts"])
        if self.skip_qs_depth > 0:
            self.skip_qs_depth -= 1
        if t == "form" and self.form_stack:
            self.form_stack.pop()

    def handle_startendtag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        self.handle_starttag(tag, attrs)
        if t == "script" and self.in_script > 0:
            self.in_script -= 1
        elif t == "style" and self.in_style > 0:
            self.in_style -= 1
        elif t == "svg" and self.svg_stack:
            info = self.svg_stack.pop()
            if info["has_edge"] and info["raw_texts"]:
                self.svg_raw_midpoint_texts.extend(info["raw_texts"])
        if t not in ("script", "style"):
            if self.skip_qs_depth > 0 and any(k.lower() == "id" and (v or "").strip() == "qs-code" for k, v in attrs):
                self.skip_qs_depth -= 1
            elif self.skip_qs_depth > 1:
                self.skip_qs_depth -= 1

    def handle_data(self, data: str) -> None:
        if self.in_script or self.in_style or self.in_template or self.skip_qs_depth > 0:
            return
        if data:
            self.visible_chunks.append(data)


def _adding_finding(
    findings: List[Dict[str, str]],
    rule: str,
    detail: str,
    suggested_fix: Optional[str] = None,
) -> None:
    item: Dict[str, str] = {"rule": rule, "detail": detail}
    if suggested_fix:
        item["suggested_fix"] = suggested_fix
    findings.append(item)


def _check_maat_01(
    html: str,
    dom: _DomInspector,
    tokenized_scripts: List[Tuple[Dict[str, Any], List[Tuple[str, str, bool]]]],
    findings: List[Dict[str, str]],
) -> None:
    """MAAT-01: Zero XSS sinks across HTML attributes, JS AST/tokens, and raw HTML."""
    for item in dom.xss_findings:
        _adding_finding(findings, "MAAT-01", f"HTML sink: {item}")

    for sc, toks in tokenized_scripts:
        idx_lbl = f"script[{sc['index']}]@L{sc['line']}"
        n = len(toks)
        saw_dom_parser = False
        saw_text_html = False
        for i, (k, v, _) in enumerate(toks):
            prev_k, prev_v = (toks[i - 1][0], toks[i - 1][1]) if i > 0 else ("", "")
            next_k, next_v = (toks[i + 1][0], toks[i + 1][1]) if i + 1 < n else ("", "")
            if k == "ident" and prev_k == "punct" and prev_v in (".", "?."):
                if v in (_SINK_INNER_HTML, _SINK_OUTER_HTML, _SINK_INSERT_ADJ_HTML, "srcdoc"):
                    _adding_finding(findings, "MAAT-01", f"{idx_lbl}: disallowed DOM sink property .{v}")
                elif v in ("write", "writeln") and i >= 2 and toks[i - 2][0] == "ident" and toks[i - 2][1] == "document":
                    _adding_finding(findings, "MAAT-01", f"{idx_lbl}: disallowed document.{v}() call")
            elif k == "ident" and v == _SINK_EVAL_NAME and next_k == "punct" and next_v == "(" and prev_v not in (".", "?."):
                _adding_finding(findings, "MAAT-01", f"{idx_lbl}: disallowed dynamic {_SINK_EVAL_NAME}() call")
            elif k == "ident" and v == _SINK_FUNC_CTOR and prev_k == "ident" and prev_v == "new":
                _adding_finding(findings, "MAAT-01", f"{idx_lbl}: disallowed new {_SINK_FUNC_CTOR} constructor")
            elif k == "ident" and v in ("setTimeout", "setInterval") and next_k == "punct" and next_v == "(":
                if prev_v not in (".", "?.") or (i >= 2 and toks[i - 2][1] in ("window", "globalThis")):
                    if i + 2 < n and toks[i + 2][0] in ("str", "tmpl"):
                        _adding_finding(findings, "MAAT-01", f"{idx_lbl}: string-eval {v}() call")
            elif k == "ident" and v == "DOMParser":
                saw_dom_parser = True
            elif k in ("str", "tmpl") and "text/html" in v.lower():
                saw_text_html = True
        if saw_dom_parser and saw_text_html:
            _adding_finding(findings, "MAAT-01", f"{idx_lbl}: DOMParser paired with text/html literal")

    # Raw HTML scan (case-insensitive) for forbidden sink substrings.
    html_low = html.lower()
    for needle in (_SINK_INNER_HTML, _SINK_OUTER_HTML, _SINK_INSERT_ADJ_HTML, _SINK_DOC_WRITE, _SINK_DOC_WRITELN):
        if needle.lower() in html_low:
            _adding_finding(findings, "MAAT-01", f"Raw HTML contains forbidden sink literal ({needle})")


def _check_maat_02(
    tokenized_scripts: List[Tuple[Dict[str, Any], List[Tuple[str, str, bool]]]],
    findings: List[Dict[str, str]],
) -> None:
    """MAAT-02: Zero duplicate hoisted JS function declarations at depth <= 1 in the same scope."""
    expr_prev_punct = frozenset({"=", "(", "[", ":", ",", "?", "&&", "||", "!", "+", "-", "=>"})
    expr_prev_ident = frozenset({"return", "throw", "yield", "await", "new", "typeof", "void", "delete"})

    for sc, toks in tokenized_scripts:
        idx_lbl = f"script[{sc['index']}]@L{sc['line']}"
        scope_stack: List[int] = [0]
        next_scope_id = 1
        seen: Dict[Tuple[int, str], int] = {}
        n = len(toks)
        for i, (k, v, _) in enumerate(toks):
            if k == "punct" and v == "{":
                scope_stack.append(next_scope_id)
                next_scope_id += 1
                continue
            if k == "punct" and v == "}":
                if len(scope_stack) > 1:
                    scope_stack.pop()
                continue
            depth = len(scope_stack) - 1
            if depth <= 1 and k == "ident" and v == "function":
                if i + 2 >= n or toks[i + 1][0] != "ident" or toks[i + 2][0] != "punct" or toks[i + 2][1] != "(":
                    continue
                # Check whether this is a statement declaration (possibly preceded by `async`).
                check_idx = i - 1
                if check_idx >= 0 and toks[check_idx][0] == "ident" and toks[check_idx][1] == "async":
                    check_idx -= 1
                if check_idx >= 0:
                    pk, pv, _ = toks[check_idx]
                    if pk == "punct" and pv in expr_prev_punct:
                        continue
                    if pk == "ident" and pv in expr_prev_ident:
                        continue
                fn_name = toks[i + 1][1]
                key = (scope_stack[-1], fn_name)
                if key in seen:
                    _adding_finding(findings, "MAAT-02", f"{idx_lbl}: duplicate hoisted function '{fn_name}'")
                else:
                    seen[key] = i


def _check_maat_03(
    scripts: List[Dict[str, Any]],
    maat_path: Optional[Path],
    findings: List[Dict[str, str]],
) -> None:
    """MAAT-03: JS syntax validation via node --check on every JS <script> block (+ --maat)."""
    for sc in scripts:
        if not sc["is_js"] or not sc["body"].strip():
            continue
        errs = build_maat.run_node_check(sc["body"], f"script[{sc['index']}]@L{sc['line']}", require_node=True)
        for err in errs:
            _adding_finding(findings, "MAAT-03", err)
    if maat_path is not None and maat_path.is_file():
        errs = build_maat.run_node_check(maat_path.read_text("utf-8", errors="replace"), maat_path.name, require_node=True)
        for err in errs:
            _adding_finding(findings, "MAAT-03", err)


def _split_call_args(tokens: List[Tuple[str, str, bool]], open_paren_idx: int) -> Tuple[List[List[Tuple[str, str, bool]]], int]:
    """Split tokens inside (...) starting at open_paren_idx into argument token lists."""
    args: List[List[Tuple[str, str, bool]]] = []
    cur: List[Tuple[str, str, bool]] = []
    depth = 1
    i = open_paren_idx + 1
    n = len(tokens)
    while i < n and depth > 0:
        tk, tv, tnl = tokens[i]
        if tk == "punct" and tv in ("(", "[", "{"):
            depth += 1
            cur.append((tk, tv, tnl))
        elif tk == "punct" and tv in (")", "]", "}"):
            depth -= 1
            if depth == 0:
                if cur or args:
                    args.append(cur)
                return args, i
            cur.append((tk, tv, tnl))
        elif depth == 1 and tk == "punct" and tv == ",":
            args.append(cur)
            cur = []
        else:
            cur.append((tk, tv, tnl))
        i += 1
    if cur:
        args.append(cur)
    return args, i


def _check_maat_04(
    dom: _DomInspector,
    tokenized_scripts: List[Tuple[Dict[str, Any], List[Tuple[str, str, bool]]]],
    findings: List[Dict[str, str]],
) -> None:
    """MAAT-04: HTML button/form ID wiring coverage + Maat.bindAction reverse check."""
    literal_strings: Set[str] = set()
    selector_strings: List[str] = []
    bind_action_ids: List[Tuple[str, str]] = []

    for sc, toks in tokenized_scripts:
        idx_lbl = f"script[{sc['index']}]@L{sc['line']}"
        n = len(toks)
        for i, (k, v, _) in enumerate(toks):
            if k == "str":
                val = _unquote_js_string(v)
                literal_strings.add(val)
            elif k == "tmpl":
                # Also extract static prefix/exact text from simple templates without ${...}
                if "${" not in v and len(v) >= 2:
                    literal_strings.add(v[1:-1])
            elif k == "ident" and v in _JS_SELECTOR_CALLERS and i + 1 < n and toks[i + 1][1] == "(":
                args, _ = _split_call_args(toks, i + 1)
                if args:
                    for ak, av, _ in args[0]:
                        if ak == "str":
                            selector_strings.append(_unquote_js_string(av))
                        elif ak == "tmpl":
                            selector_strings.append(av[1:-1])
            elif k == "ident" and v == "bindAction" and i + 1 < n and toks[i + 1][1] == "(":
                args, _ = _split_call_args(toks, i + 1)
                if args and len(args[0]) == 1 and args[0][0][0] == "str":
                    bind_action_ids.append((idx_lbl, _unquote_js_string(args[0][0][1])))

    def _id_referenced(el_id: str) -> bool:
        if el_id in literal_strings or ("#" + el_id) in literal_strings:
            return True
        needle = "#" + el_id
        for sel in selector_strings:
            if needle in sel:
                return True
        return False

    for ctrl in dom.controls:
        if ctrl["static_opt_out"]:
            continue
        cid = ctrl["id"]
        if _id_referenced(cid):
            continue
        if ctrl["is_submit"] and ctrl["parent_form_id"] and _id_referenced(ctrl["parent_form_id"]):
            continue
        if (
            "data-tab" in ctrl["data_attrs"]
            and "data-tab" in literal_strings
            and cid.startswith("tab")
            and len(cid) > 3
            and cid[3:].lower() in literal_strings
        ):
            continue
        covered_by_sel = False
        for sel in selector_strings:
            for cls in ctrl["classes"]:
                if re.search(r"\." + re.escape(cls) + r"(?![A-Za-z0-9_-])", sel):
                    covered_by_sel = True
                    break
            if covered_by_sel:
                break
            for da in ctrl["data_attrs"]:
                if ("[" + da) in sel:
                    covered_by_sel = True
                    break
            if covered_by_sel:
                break
        if not covered_by_sel:
            _adding_finding(findings, "MAAT-04", f"Unwired HTML control <{ctrl['tag']} id={cid!r}> has no JS handler/selector reference")

    for lbl, bid in bind_action_ids:
        if bid not in dom.all_ids:
            _adding_finding(findings, "MAAT-04", f"{lbl}: bindAction({bid!r}) references missing HTML id")


def _collect_js_string_consts(toks: List[Tuple[str, str, bool]]) -> Dict[str, str]:
    """Collect simple const/let/var string constants (supporting str + str and template concat)."""
    consts: Dict[str, str] = {}
    n = len(toks)

    def eval_expr(sub: List[Tuple[str, str, bool]]) -> Optional[str]:
        if not sub:
            return None
        parts: List[str] = []
        i = 0
        while i < len(sub):
            tk, tv, _ = sub[i]
            if tk == "str":
                parts.append(_unquote_js_string(tv))
            elif tk == "tmpl":
                body = tv[1:-1]
                ok = True
                def repl(m: re.Match[str]) -> str:
                    nonlocal ok
                    key = m.group(1).strip()
                    if key in consts:
                        return consts[key]
                    ok = False
                    return ""
                expanded = re.sub(r"\$\{([^}]+)\}", repl, body)
                if not ok:
                    return None
                parts.append(expanded)
            elif tk == "ident" and tv in consts:
                parts.append(consts[tv])
            elif tk == "punct" and tv == "+":
                i += 1
                continue
            else:
                return None
            i += 1
        return "".join(parts)

    i = 0
    while i < n:
        k, v, _ = toks[i]
        if k == "ident" and v in ("const", "let", "var"):
            j = i + 1
            while j < n:
                if j + 2 < n and toks[j][0] == "ident" and toks[j + 1][1] == "=":
                    name = toks[j][1]
                    expr_toks: List[Tuple[str, str, bool]] = []
                    m = j + 2
                    depth = 0
                    while m < n:
                        mk, mv, mnl = toks[m]
                        if depth == 0 and ((mk == "punct" and mv in (";", ",", ")")) or (mnl and expr_toks and expr_toks[-1][1] != "+")):
                            break
                        if mk == "punct" and mv in ("(", "[", "{"):
                            depth += 1
                        elif mk == "punct" and mv in (")", "]", "}"):
                            if depth == 0:
                                break
                            depth -= 1
                        expr_toks.append(toks[m])
                        m += 1
                    val = eval_expr(expr_toks)
                    if val is not None:
                        consts[name] = val
                    j = m + 1 if (m < n and toks[m][1] == ",") else m
                    if m >= n or toks[m][1] != ",":
                        break
                else:
                    break
            i = j
            continue
        i += 1
    return consts


def _eval_js_url_expr(expr: List[Tuple[str, str, bool]], consts: Dict[str, str]) -> Optional[str]:
    """Reconstruct a normalized URL pattern from a JS call argument token list."""
    if not expr:
        return None
    # Split top-level '+' concatenation operands.
    operands: List[List[Tuple[str, str, bool]]] = []
    cur: List[Tuple[str, str, bool]] = []
    depth = 0
    for tk, tv, tnl in expr:
        if tk == "punct" and tv in ("(", "[", "{"):
            depth += 1
            cur.append((tk, tv, tnl))
        elif tk == "punct" and tv in (")", "]", "}"):
            depth -= 1
            cur.append((tk, tv, tnl))
        elif depth == 0 and tk == "punct" and tv == "+":
            operands.append(cur)
            cur = []
        else:
            cur.append((tk, tv, tnl))
    if cur:
        operands.append(cur)

    # Handle conditional ternary (cond ? urlA : urlB) by picking nothing here (handled by caller if needed)
    pieces: List[str] = []
    has_slash_literal = False
    for op in operands:
        if len(op) == 1 and op[0][0] == "str":
            s = _unquote_js_string(op[0][1])
            if "/" in s:
                has_slash_literal = True
            pieces.append(s)
        elif len(op) == 1 and op[0][0] == "tmpl":
            body = op[0][1][1:-1]
            def _repl_tmpl(m: re.Match[str]) -> str:
                inner = m.group(1).strip()
                if inner in consts:
                    return consts[inner]
                return "{param}"
            # Only handle non-nested ${...} cleanly; collapse nested template exprs safely.
            expanded = re.sub(r"\$\{([^}]+)\}", _repl_tmpl, body)
            if "/" in expanded:
                has_slash_literal = True
            pieces.append(expanded)
        elif len(op) == 1 and op[0][0] == "ident" and op[0][1] in consts:
            s = consts[op[0][1]]
            if "/" in s:
                has_slash_literal = True
            pieces.append(s)
        else:
            pieces.append("{param}")

    if not has_slash_literal:
        return None
    raw = "".join(pieces).strip()
    if not raw:
        return None
    low = raw.lower()
    if low.startswith(("http://", "https://", "data:", "blob:", "mailto:", "//", "#")):
        return None
    return raw


def _extract_method_from_opts(opts_toks: List[Tuple[str, str, bool]]) -> Optional[str]:
    """Extract method: 'POST' from a JS object literal token list (at top brace level)."""
    if not opts_toks or opts_toks[0][1] != "{":
        return None
    depth = 0
    n = len(opts_toks)
    for i, (k, v, _) in enumerate(opts_toks):
        if k == "punct" and v in ("{", "[", "("):
            depth += 1
        elif k == "punct" and v in ("}", "]", ")"):
            depth -= 1
        elif depth == 1 and ((k == "ident" and v == "method") or (k == "str" and _unquote_js_string(v) == "method")):
            if i + 2 < n and opts_toks[i + 1][1] == ":" and opts_toks[i + 2][0] == "str":
                m = _unquote_js_string(opts_toks[i + 2][1]).strip().upper()
                if m in _HTTP_METHODS:
                    return m
    return None


def _normalize_js_route(method: str, raw_url: str) -> Optional[Tuple[str, str]]:
    """Normalize (method, raw_url) to canonical (METHOD, /path/with/{param})."""
    u = raw_url.strip()
    # Handle Maat.api("POST /api/...") embedded method prefix
    parts = u.split(" ", 1)
    if len(parts) == 2 and parts[0].upper() in _HTTP_METHODS:
        method = parts[0].upper()
        u = parts[1].strip()
    u = u.split("?", 1)[0].split("#", 1)[0]
    if not u:
        return None
    low = u.lower()
    if low.startswith(("http://", "https://", "data:", "blob:", "mailto:", "//")):
        return None
    if u.startswith("./"):
        u = u[1:]
    if not u.startswith("/"):
        u = "/" + u
    # Strip trailing '{param}' that came from dynamic query string concatenation without '?'
    u = re.sub(r"/+", "/", u)
    if u.startswith("/{param}") and u.count("/") == 1:
        return None
    return (method.upper(), u)


def extract_js_routes(tokenized_scripts: List[Tuple[Dict[str, Any], List[Tuple[str, str, bool]]]]) -> List[Tuple[str, str, str]]:
    """Extract [(method, normalized_path, source_label)] from all JS <script> blocks."""
    routes: List[Tuple[str, str, str]] = []
    seen: Set[Tuple[str, str]] = set()

    for sc, toks in tokenized_scripts:
        idx_lbl = f"script[{sc['index']}]@L{sc['line']}"
        consts = _collect_js_string_consts(toks)
        n = len(toks)
        for i, (k, v, _) in enumerate(toks):
            if k != "ident":
                continue
            caller: Optional[str] = None
            open_idx = -1
            if v in _JS_URL_CALLERS and i + 1 < n and toks[i + 1][1] == "(":
                prev_v = toks[i - 1][1] if i > 0 else ""
                if prev_v not in (".", "?.") or (i >= 2 and toks[i - 2][1] in ("window", "globalThis")):
                    caller = v
                    open_idx = i + 1
            elif v == "api" and i >= 2 and toks[i - 1][1] == "." and toks[i - 2][1] in ("Maat",) and i + 1 < n and toks[i + 1][1] == "(":
                caller = toks[i - 2][1] + ".api"
                open_idx = i + 1

            if caller is None:
                continue
            args, _ = _split_call_args(toks, open_idx)
            if not args:
                continue

            # Support simple ternary in arg0: cond ? urlA : urlB
            url_variants: List[List[Tuple[str, str, bool]]] = []
            arg0 = args[0]
            q_idx = -1
            col_idx = -1
            depth = 0
            for j, (ak, av, _) in enumerate(arg0):
                if ak == "punct" and av in ("(", "[", "{"):
                    depth += 1
                elif ak == "punct" and av in (")", "]", "}"):
                    depth -= 1
                elif depth == 0 and ak == "punct" and av == "?" and q_idx < 0:
                    q_idx = j
                elif depth == 0 and ak == "punct" and av == ":" and q_idx >= 0 and col_idx < 0:
                    col_idx = j
            if q_idx >= 0 and col_idx > q_idx:
                url_variants.append(arg0[q_idx + 1:col_idx])
                url_variants.append(arg0[col_idx + 1:])
            else:
                url_variants.append(arg0)

            default_method = {
                "apiGet": "GET",
                "apiPost": "POST",
                "apiPut": "PUT",
                "apiDelete": "DELETE",
            }.get(caller, "GET")
            method = default_method
            if len(args) >= 2 and args[1]:
                if caller == "apiJson" and len(args[1]) == 1 and args[1][0][0] == "str":
                    cand = _unquote_js_string(args[1][0][1]).strip().upper()
                    if cand in _HTTP_METHODS:
                        method = cand
                else:
                    opt_m = _extract_method_from_opts(args[1])
                    if opt_m:
                        method = opt_m

            for variant in url_variants:
                raw_url = _eval_js_url_expr(variant, consts)
                if not raw_url:
                    continue
                norm = _normalize_js_route(method, raw_url)
                if norm is None:
                    continue
                if norm not in seen:
                    seen.add(norm)
                    routes.append((norm[0], norm[1], idx_lbl))
    return routes


class _ServerRouteSet:
    """Routes extracted statically from a Python BaseHTTPRequestHandler server file."""

    def __init__(self) -> None:
        self.exact: Dict[str, Set[str]] = {}
        self.prefixes: Dict[str, List[Tuple[str, Optional[str], Optional[str]]]] = {}
        self.regexes: Dict[str, List[re.Pattern[str]]] = {}
        self.templates: Dict[str, List[List[Optional[str]]]] = {}

    def add_exact(self, method: str, path: str) -> None:
        self.exact.setdefault(method, set()).add(path)

    def add_prefix(self, method: str, prefix: str, suffix: Optional[str] = None, contains: Optional[str] = None) -> None:
        self.prefixes.setdefault(method, []).append((prefix, suffix, contains))

    def add_regex(self, method: str, pattern: str) -> None:
        try:
            self.regexes.setdefault(method, []).append(re.compile(pattern))
        except re.error:
            pass

    def add_template(self, method: str, segs: List[Optional[str]]) -> None:
        self.templates.setdefault(method, []).append(segs)

    def matches(self, method: str, js_path: str) -> bool:
        if js_path in self.exact.get(method, ()):
            return True
        # Expand {param} into dummy path values for regex and prefix checks.
        dummy_a = js_path.replace("{param}", "abc12345")
        dummy_b = js_path.replace("{param}", "123456")
        js_segs = [s for s in js_path.split("/") if s]

        # Exact-template comparison (if server exact route contains {param} via maat-route comment)
        for ex in self.exact.get(method, ()):
            if "{" in ex:
                ex_segs = [s for s in ex.split("/") if s]
                if len(ex_segs) == len(js_segs) and all(
                    (a.startswith("{") and a.endswith("}")) or (b.startswith("{") and b.endswith("}")) or a == b
                    for a, b in zip(ex_segs, js_segs)
                ):
                    return True

        for segs in self.templates.get(method, ()):
            if len(segs) == len(js_segs) and all(
                s is None or j == "{param}" or s == j
                for s, j in zip(segs, js_segs)
            ):
                return True

        for rx in self.regexes.get(method, ()):
            if rx.match(dummy_a) or rx.match(dummy_b):
                return True

        for pref, suf, cont in self.prefixes.get(method, ()):
            for cand in (js_path, dummy_a, dummy_b):
                if cand.startswith(pref):
                    if suf and not cand.endswith(suf):
                        continue
                    if cont and cont not in cand:
                        continue
                    return True
        return False


def _extract_parts_constraints(node: ast.AST) -> List[List[Optional[str]]]:
    """Extract segment templates from `len(parts) == N and parts[0] == 'api' ...` checks."""
    exact_len: Optional[int] = None
    seg_choices: Dict[int, List[str]] = {}

    def visit(expr: ast.AST) -> None:
        nonlocal exact_len
        if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.And):
            for v in expr.values:
                visit(v)
            return
        if isinstance(expr, ast.Compare) and len(expr.ops) == 1 and len(expr.comparators) == 1:
            op = expr.ops[0]
            left, right = expr.left, expr.comparators[0]
            # len(parts) == N
            if (
                isinstance(op, ast.Eq)
                and isinstance(left, ast.Call)
                and isinstance(left.func, ast.Name)
                and left.func.id == "len"
                and len(left.args) == 1
                and isinstance(right, ast.Constant)
                and isinstance(right.value, int)
            ):
                exact_len = right.value
                return
            # parts[i] == "seg" or parts[i] in ("a", "b")
            if isinstance(left, ast.Subscript) and isinstance(left.slice, ast.Constant) and isinstance(left.slice.value, int):
                idx = left.slice.value
                if idx >= 0:
                    if isinstance(op, ast.Eq) and isinstance(right, ast.Constant) and isinstance(right.value, str):
                        seg_choices[idx] = [right.value]
                    elif isinstance(op, ast.In) and isinstance(right, (ast.Tuple, ast.List, ast.Set)):
                        vals = [e.value for e in right.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
                        if vals:
                            seg_choices[idx] = vals

    visit(node)
    if exact_len is None or exact_len <= 0 or not seg_choices:
        return []
    # Build cartesian product of constrained segments (bounded small)
    results: List[List[Optional[str]]] = [[None] * exact_len]
    for idx, vals in sorted(seg_choices.items()):
        if idx >= exact_len:
            continue
        next_res: List[List[Optional[str]]] = []
        for tpl in results:
            for val in vals:
                copy = list(tpl)
                copy[idx] = val
                next_res.append(copy)
        results = next_res[:64]
    return results


def _collect_routes_from_expr(
    expr: ast.AST,
    method: str,
    regex_map: Dict[str, str],
    out: _ServerRouteSet,
) -> None:
    """Collect route patterns from a boolean condition expression inside do_<METHOD>."""
    # Check segment-based `parts` dispatch
    for tpl in _extract_parts_constraints(expr):
        out.add_template(method, tpl)

    # Check compound startswith + endswith/in in BoolOp(And)
    if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.And):
        prefixes: List[str] = []
        suffixes: List[str] = []
        contains: List[str] = []
        for v in expr.values:
            if isinstance(v, ast.Call) and isinstance(v.func, ast.Attribute) and v.args:
                if v.func.attr == "startswith" and isinstance(v.args[0], ast.Constant) and isinstance(v.args[0].value, str):
                    if v.args[0].value.startswith("/"):
                        prefixes.append(v.args[0].value)
                elif v.func.attr == "endswith" and isinstance(v.args[0], ast.Constant) and isinstance(v.args[0].value, str):
                    suffixes.append(v.args[0].value)
            elif isinstance(v, ast.Compare) and len(v.ops) == 1 and isinstance(v.ops[0], ast.In):
                if isinstance(v.left, ast.Constant) and isinstance(v.left.value, str) and "/" in v.left.value:
                    contains.append(v.left.value)
        if prefixes and (suffixes or contains):
            for p in prefixes:
                out.add_prefix(method, p, suffixes[0] if suffixes else None, contains[0] if contains else None)
            # Continue descending into sub-expressions too

    for node in ast.walk(expr):
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and len(node.comparators) == 1:
            op = node.ops[0]
            left, right = node.left, node.comparators[0]
            if isinstance(op, ast.Eq):
                for side in (right, left):
                    if isinstance(side, ast.Constant) and isinstance(side.value, str) and side.value.startswith("/"):
                        out.add_exact(method, side.value)
            elif isinstance(op, ast.In):
                if isinstance(right, (ast.Tuple, ast.List, ast.Set)):
                    for elt in right.elts:
                        if isinstance(elt, ast.Constant) and isinstance(elt.value, str) and elt.value.startswith("/"):
                            out.add_exact(method, elt.value)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            attr = node.func.attr
            if attr == "startswith" and node.args:
                arg0 = node.args[0]
                if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str) and arg0.value.startswith("/"):
                    out.add_prefix(method, arg0.value)
                elif isinstance(arg0, ast.Tuple):
                    for elt in arg0.elts:
                        if isinstance(elt, ast.Constant) and isinstance(elt.value, str) and elt.value.startswith("/"):
                            out.add_prefix(method, elt.value)
            elif attr in ("match", "fullmatch"):
                if isinstance(node.func.value, ast.Name) and node.func.value.id in regex_map:
                    out.add_regex(method, regex_map[node.func.value.id])
                elif (
                    isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "re"
                    and node.args
                    and isinstance(node.args[0], ast.Constant)
                    and isinstance(node.args[0].value, str)
                ):
                    out.add_regex(method, node.args[0].value)


def extract_server_routes(server_path: Path) -> Tuple[Optional[_ServerRouteSet], Optional[str]]:
    """Parse a Python HTTP server file via ast.parse() and extract all declared HTTP routes."""
    if not server_path.is_file():
        return None, f"Server file not found: {server_path}"
    src = server_path.read_text("utf-8", errors="replace")
    try:
        tree = ast.parse(src, filename=str(server_path))
    except SyntaxError as exc:
        return None, f"Failed to AST-parse server Python file {server_path}: {exc}"

    routes = _ServerRouteSet()
    # 1. Explicit # maat-route: METHOD /pattern comments
    for m in _MAAT_ROUTE_COMMENT_RE.finditer(src):
        routes.add_exact(m.group(1).upper(), m.group(2))

    # 2. Module-level (and nested) re.compile(...) definitions
    regex_map: Dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            if (
                isinstance(node.value.func, ast.Attribute)
                and node.value.func.attr == "compile"
                and node.value.args
                and isinstance(node.value.args[0], ast.Constant)
                and isinstance(node.value.args[0].value, str)
            ):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        regex_map[tgt.id] = node.value.args[0].value

    # 3. Walk ALL ast.ClassDef nodes (including nested classes inside create_server())
    for cls in ast.walk(tree):
        if not isinstance(cls, ast.ClassDef):
            continue
        method_defs: Dict[str, ast.FunctionDef] = {
            n.name: n for n in cls.body if isinstance(n, ast.FunctionDef)
        }
        for fn_name, fn_node in method_defs.items():
            if not fn_name.startswith("do_"):
                continue
            http_method = fn_name[3:].upper()
            if http_method not in _HTTP_METHODS:
                continue

            visited_fns: Set[str] = set()
            queue: List[ast.FunctionDef] = [fn_node]
            while queue:
                cur_fn = queue.pop(0)
                if cur_fn.name in visited_fns:
                    continue
                visited_fns.add(cur_fn.name)
                for sub in ast.walk(cur_fn):
                    if isinstance(sub, ast.If):
                        _collect_routes_from_expr(sub.test, http_method, regex_map, routes)
                    elif isinstance(sub, ast.Assign) and isinstance(sub.value, (ast.Call, ast.BoolOp)):
                        # e.g., m = _V2_ENV_GET_RE.match(path) or _V1_RE.fullmatch(path)
                        _collect_routes_from_expr(sub.value, http_method, regex_map, routes)
                    elif isinstance(sub, ast.NamedExpr):
                        _collect_routes_from_expr(sub.value, http_method, regex_map, routes)
                    elif (
                        isinstance(sub, ast.Call)
                        and isinstance(sub.func, ast.Attribute)
                        and isinstance(sub.func.value, ast.Name)
                        and sub.func.value.id == "self"
                        and sub.func.attr in method_defs
                        and sub.func.attr not in visited_fns
                        and not sub.func.attr.startswith("do_")
                    ):
                        queue.append(method_defs[sub.func.attr])

    return routes, None


def _check_maat_05(
    tokenized_scripts: List[Tuple[Dict[str, Any], List[Tuple[str, str, bool]]]],
    server_routes: _ServerRouteSet,
    surface: str,
    sso_routes: Optional[_ServerRouteSet],
    findings: List[Dict[str, str]],
) -> None:
    """MAAT-05: Elysia-style JS-to-Server Route Parity."""
    js_routes = extract_js_routes(tokenized_scripts)
    for method, path, lbl in js_routes:
        if surface in ("sign", "social", "finance", "developers", "live", "call") and path.startswith("/mail/api/v1/auth/"):
            if sso_routes is not None:
                stripped = path[len("/mail"):]
                if sso_routes.matches(method, path) or sso_routes.matches(method, stripped):
                    continue
            elif (method, path) in _CANONICAL_SSO_ROUTES:
                continue
        if server_routes.matches(method, path):
            continue
        if path.endswith("{param}") and not path.endswith("/{param}"):
            base_path = path[:-len("{param}")]
            if base_path and server_routes.matches(method, base_path):
                continue
        _adding_finding(findings, "MAAT-05", f"{lbl}: JS route '{method} {path}' has no matching server route")


def _scan_jargon_text(text: str, source_lbl: str, findings: List[Dict[str, str]], strip_dkim: bool = False) -> None:
    filtered = re.sub(r"v=DKIM1;[^\n]*", "", text) if strip_dkim else text
    for label, pat in JARGON_PATTERNS:
        flags = 0 if label in _JARGON_CASE_SENSITIVE else re.IGNORECASE
        m = re.search(pat, filtered, flags=flags)
        if m:
            _adding_finding(findings, "MAAT-06", f"{source_lbl}: crypto/programmer jargon '{label}' matched {m.group(0)!r}")


def _check_maat_06(
    dom: _DomInspector,
    tokenized_scripts: List[Tuple[Dict[str, Any], List[Tuple[str, str, bool]]]],
    findings: List[Dict[str, str]],
) -> None:
    """MAAT-06: Zero raw crypto/programmer jargon in visible HTML text and JS dialog/toast strings."""
    visible_text = "\n".join(dom.visible_chunks)
    _scan_jargon_text(visible_text, "HTML visible text", findings, strip_dkim=True)

    for sc, toks in tokenized_scripts:
        idx_lbl = f"script[{sc['index']}]@L{sc['line']}"
        n = len(toks)
        for i, (k, v, _) in enumerate(toks):
            if k == "ident" and v in _JS_DIALOG_CALLERS and i + 1 < n and toks[i + 1][1] == "(":
                args, _ = _split_call_args(toks, i + 1)
                for arg in args:
                    for ak, av, _ in arg:
                        if ak == "str":
                            _scan_jargon_text(_unquote_js_string(av), f"{idx_lbl}:{v}()", findings, strip_dkim=True)
                        elif ak == "tmpl":
                            _scan_jargon_text(av[1:-1], f"{idx_lbl}:{v}()", findings, strip_dkim=True)


def _check_maat_07(paths: Sequence[Tuple[str, Path]], findings: List[Dict[str, str]]) -> None:
    """MAAT-07: 100% 7-bit ASCII and zero dot-clamp calls across --ui, --server, --maat."""
    seen_real: Set[Path] = set()
    for lbl, p in paths:
        if not p.is_file():
            continue
        rp = p.resolve()
        if rp in seen_real:
            continue
        seen_real.add(rp)
        raw = p.read_bytes()
        non_ascii = sum(1 for b in raw if b > 0x7F)
        if non_ascii > 0:
            _adding_finding(findings, "MAAT-07", f"{lbl} ({p.name}): found {non_ascii} non-ASCII byte(s)")
        text = raw.decode("utf-8", errors="replace")
        if _CLAMP_RE.search(text):
            _adding_finding(findings, "MAAT-07", f"{lbl} ({p.name}): forbidden dot-clamp call detected")


def _extract_js_function_body(toks: List[Tuple[str, str, bool]], fn_name: str) -> List[Tuple[str, str, bool]]:
    """Extract token slice for a named JS function body."""
    n = len(toks)
    for i, (k, v, _) in enumerate(toks):
        if k == "ident" and v == "function" and i + 2 < n and toks[i + 1][0] == "ident" and toks[i + 1][1] == fn_name:
            j = i + 2
            while j < n and toks[j][1] != "{":
                j += 1
            if j >= n:
                return []
            depth = 1
            start = j + 1
            j += 1
            while j < n and depth > 0:
                if toks[j][1] == "{":
                    depth += 1
                elif toks[j][1] == "}":
                    depth -= 1
                j += 1
            return toks[start:j - 1]
    return []


def _check_maat_08(
    surface: str,
    html: str,
    dom: _DomInspector,
    tokenized_scripts: List[Tuple[Dict[str, Any], List[Tuple[str, str, bool]]]],
    findings: List[Dict[str, str]],
) -> None:
    """MAAT-08: Mail Admin-Key exposure check (active ONLY when --surface == 'mail')."""
    if surface != "mail":
        return
    for bad_id in ("mb-admin-key", "modal-mb-admin-key", "cmp-api-key"):
        if bad_id in dom.all_ids or bad_id in html:
            _adding_finding(findings, "MAAT-08", f"Mail HTML exposes forbidden admin-key control/identifier '{bad_id}'")
    visible_text = "\n".join(dom.visible_chunks)
    if re.search(r"\badmin\s+key\b", visible_text, re.IGNORECASE):
        _adding_finding(findings, "MAAT-08", "Mail visible HTML contains 'Admin Key' exposure")

    for sc, toks in tokenized_scripts:
        idx_lbl = f"script[{sc['index']}]@L{sc['line']}"
        for fn_name in sorted(_MAIL_ADMIN_FLOW_FNS):
            body = _extract_js_function_body(toks, fn_name)
            for tk, tv, _ in body:
                if tk in ("str", "tmpl") and "x-api-key" in tv.lower():
                    _adding_finding(findings, "MAAT-08", f"{idx_lbl}: {fn_name}() assembles X-API-Key header")
                    break


def _check_maat_09(
    maat_path: Optional[Path],
    ui_path: Path,
    server_path: Optional[Path],
    findings: List[Dict[str, str]],
) -> None:
    """MAAT-09: Bundle budget (< 28672 B), deterministic build parity, and vendored SHA-256 parity."""
    if maat_path is None:
        return
    if not maat_path.is_file():
        _adding_finding(findings, "MAAT-09", f"--maat/--maat target not found: {maat_path}")
        return
    raw = maat_path.read_bytes()
    if len(raw) >= build_maat.MAX_BUNDLE_BYTES:
        _adding_finding(
            findings,
            "MAAT-09",
            f"{maat_path.name} size {len(raw)} B >= budget {build_maat.MAX_BUNDLE_BYTES} B",
        )
    src_candidate: Optional[Path] = None
    for cand_name in ("maat.js", "maat.js"):
        c = maat_path.with_name(cand_name)
        if c.is_file():
            src_candidate = c
            break
    if src_candidate is None:
        for cand_name in ("maat.js", "maat.js"):
            c = _HERE / cand_name
            if c.is_file():
                src_candidate = c
                break
    if src_candidate is not None and src_candidate.is_file():
        res = build_maat.build_and_verify(
            src_path=src_candidate,
            out_path=maat_path,
            check_only=True,
            require_node=True,
        )
        if not res["ok"]:
            for err in res["errors"]:
                _adding_finding(findings, "MAAT-09", f"build_and_verify: {err}")
    else:
        for err in build_maat.validate_bundle_text(raw.decode("utf-8", errors="replace"), maat_path.name, enforce_size=True):
            _adding_finding(findings, "MAAT-09", err)

    expected_sha = hashlib.sha256(raw).hexdigest()
    checked_siblings: Set[Path] = {maat_path.resolve()}
    parents = [ui_path.resolve().parent]
    if server_path is not None:
        parents.append(server_path.resolve().parent)
    for parent in parents:
        for sib_name in ("maat.min.js", "maat.min.js"):
            sib = parent / sib_name
            if sib.is_file() and sib.resolve() not in checked_siblings:
                checked_siblings.add(sib.resolve())
                sib_sha = hashlib.sha256(sib.read_bytes()).hexdigest()
                if sib_sha != expected_sha:
                    _adding_finding(
                        findings,
                        "MAAT-09",
                        f"Vendored {sib} sha256 ({sib_sha[:12]}) != {maat_path} ({expected_sha[:12]})",
                    )


def _check_maat_10(
    server_path: Path,
    scripts: List[Dict[str, Any]],
    findings: List[Dict[str, str]],
) -> None:
    """MAAT-10: Required security headers and multi-script integrity check (findall vs search)."""
    if not server_path.is_file():
        return
    src = server_path.read_text("utf-8", errors="replace")
    required_headers = (
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "no-referrer"),
        ("Content-Security-Policy", None),
    )
    for hdr, expected_val in required_headers:
        if hdr.lower() not in src.lower():
            _adding_finding(findings, "MAAT-10", f"Server missing required security header '{hdr}'")
        elif expected_val is not None:
            pat = re.compile(re.escape(hdr) + r"[^\n]{0,120}" + re.escape(expected_val), re.IGNORECASE)
            if not pat.search(src):
                _adding_finding(findings, "MAAT-10", f"Server header '{hdr}' missing expected value '{expected_val}'")

    js_scripts = [s for s in scripts if s["is_js"] and s["body"].strip()]
    if len(js_scripts) > 1:
        has_script_search = bool(re.search(r"(?:\bscript[^>]*|INLINE_SCRIPT|SCRIPT_RE)[^\n]{0,80}\.search\s*\(|re\.search\s*\([^\n]*<script", src, re.IGNORECASE))
        has_script_findall = bool(re.search(r"(?:\bscript[^>]*|INLINE_SCRIPT|SCRIPT_RE)[^\n]{0,80}\.findall\s*\(|re\.findall\s*\([^\n]*<script", src, re.IGNORECASE))
        if has_script_search and not has_script_findall:
            _adding_finding(
                findings,
                "MAAT-10",
                f"HTML has {len(js_scripts)} <script> blocks but server integrity check uses single .search() instead of findall()",
            )


_STYLE_BLOCK_RE = re.compile(r"<style\b[^>]*>([\s\S]*?)</style>", re.IGNORECASE)
_LINK_CSS_RE = re.compile(r"<link\b([^>]+)>", re.IGNORECASE)
_VOID_TAGS = frozenset({
    "area", "base", "br", "col", "embed", "hr", "img", "input",
    "link", "meta", "param", "source", "track", "wbr",
})
_BUI11_NEG_MARGIN_SEL_RE = re.compile(
    r"(?:\b(?:button|a|input)\b|\.(?:[a-z0-9_-]*(?:btn|star|chip|tab|pill|badge|link|action|msg-row|list-item|nav-item)[a-z0-9_-]*))",
    re.IGNORECASE,
)
_BUI11_FAB_NAV_RE = re.compile(
    r"(?:fab|bottom-nav|bottom-bar|tab-bar|sticky-bar|footer-bar|dock)",
    re.IGNORECASE,
)
_BUI11_LIST_SCROLL_RE = re.compile(
    r"(?:list|feed|inbox|timeline|stream|rows|threads|messages)",
    re.IGNORECASE,
)
_BUI11_OVERLAY_SCROLL_RE = re.compile(
    r"(?:drawer|modal|dialog|overlay|compose|editor|sheet|popover)",
    re.IGNORECASE,
)


def _strip_css_comments(css: str) -> str:
    return re.sub(r"/\*[\s\S]*?\*/", "", css)


def _parse_css_decls(body: str) -> Dict[str, str]:
    decls: Dict[str, str] = {}
    for part in body.split(";"):
        if ":" not in part:
            continue
        k, v = part.split(":", 1)
        kl = k.strip().lower()
        vl = v.strip()
        if kl and vl:
            decls[kl] = vl
    return decls


def _split_css_selectors(header: str) -> List[str]:
    """Split CSS selector list on top-level commas (preserving commas inside :is(...) / [...])."""
    parts: List[str] = []
    cur: List[str] = []
    p_depth = 0
    b_depth = 0
    for ch in header:
        if ch == "(":
            p_depth += 1
        elif ch == ")" and p_depth > 0:
            p_depth -= 1
        elif ch == "[":
            b_depth += 1
        elif ch == "]" and b_depth > 0:
            b_depth -= 1
        elif ch == "," and p_depth == 0 and b_depth == 0:
            parts.append("".join(cur))
            cur = []
            continue
        cur.append(ch)
    parts.append("".join(cur))
    return parts


def _parse_css_rules(css: str, scope: str = "base") -> List[Tuple[str, str, Dict[str, str]]]:
    """Recursively parse CSS blocks into [(scope, selector, decls_dict), ...]."""
    out: List[Tuple[str, str, Dict[str, str]]] = []
    n = len(css)
    i = 0
    while i < n:
        while i < n and css[i] in " \t\r\n":
            i += 1
        if i >= n:
            break
        start = i
        while i < n and css[i] not in "{;":
            i += 1
        if i >= n:
            break
        if css[i] == ";":
            i += 1
            continue
        header = re.sub(r"\s+", " ", css[start:i]).strip()
        depth = 1
        i += 1
        bstart = i
        while i < n and depth > 0:
            if css[i] == "{":
                depth += 1
            elif css[i] == "}":
                depth -= 1
            i += 1
        body = css[bstart:i - 1]
        if not header:
            continue
        if header.startswith("@"):
            low_h = header.lower()
            if low_h.startswith(("@media", "@supports", "@layer", "@container")):
                out.extend(_parse_css_rules(body, scope=header))
            continue
        decls = _parse_css_decls(body)
        if not decls:
            continue
        for raw_sel in _split_css_selectors(header):
            sel = re.sub(r"\s+", " ", raw_sel).strip()
            if sel:
                out.append((scope, sel, decls))
    return out


def _css_len_px(tok: str) -> Optional[float]:
    t = tok.strip().lower()
    if t == "0":
        return 0.0
    m = re.match(r"^(-?\d+(?:\.\d+)?)(px|rem|em)$", t)
    if not m:
        return None
    val = float(m.group(1))
    unit = m.group(2)
    return val * 16.0 if unit in ("rem", "em") else val


def _extract_neg_margins(decls: Dict[str, str]) -> List[Tuple[str, str, float]]:
    hits: List[Tuple[str, str, float]] = []
    for prop in ("margin-top", "margin-bottom", "margin-left", "margin-right"):
        if prop in decls:
            raw = decls[prop].replace("!important", "").strip()
            px = _css_len_px(raw)
            if px is not None and px <= -4.0:
                hits.append((prop, decls[prop], px))
    if "margin" in decls:
        raw = decls["margin"].replace("!important", "").strip()
        parts = raw.split()
        if 1 <= len(parts) <= 4:
            for tok in parts:
                px = _css_len_px(tok)
                if px is not None and px <= -4.0:
                    hits.append(("margin", decls["margin"], px))
                    break
    return hits


def _has_no_shrink(decls: Dict[str, str]) -> bool:
    fs = decls.get("flex-shrink", "").replace("!important", "").strip().lower()
    if fs == "0" or (fs.startswith("0.") and float(fs) == 0.0):
        return True
    fx = decls.get("flex", "").replace("!important", "").strip().lower()
    if fx == "none":
        return True
    if fx:
        parts = fx.split()
        if len(parts) >= 2 and parts[1] == "0":
            return True
    return False


def _is_flex_grow_fill(decls: Dict[str, str]) -> bool:
    """Return True if an element explicitly flex-grows to fill remaining space (e.g. flex: 1)."""
    fg = decls.get("flex-grow", "").replace("!important", "").strip().lower()
    if fg and fg != "0":
        return True
    fx = decls.get("flex", "").replace("!important", "").strip().lower()
    if fx and fx not in ("none", "initial", "0"):
        parts = fx.split()
        if parts and parts[0] not in ("0", "auto", "none") and not parts[0].endswith(("px", "%", "rem", "em", "vh", "vw")):
            return True
    return False


def _sel_leaf_tokens(sel: str) -> Set[str]:
    """Return class/id tokens from the rightmost compound selector (ignoring pseudo-classes)."""
    right = re.split(r"[\s>+~]+", sel.strip())[-1]
    right = re.sub(r"::?(?:[a-zA-Z0-9_-]+(?:\([^)]*\))?)", "", right)
    toks: Set[str] = set()
    for m in re.finditer(r"([.#][A-Za-z0-9_-]+)", right):
        toks.add(m.group(1))
    return toks


class _NestingParser(HTMLParser):
    """Collect static HTML parent->child class/id relationships and id->classes mapping."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: List[Tuple[str, Set[str]]] = []
        self.edges: Dict[str, Set[str]] = {}
        self.id_classes: Dict[str, Set[str]] = {}
        self.in_raw = 0

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        if t in ("script", "style"):
            self.in_raw += 1
            return
        if self.in_raw:
            return
        toks: Set[str] = set()
        el_id = ""
        cls_set: Set[str] = set()
        for k, v in attrs:
            kl = k.lower()
            val = (v or "").strip()
            if kl == "id" and val:
                el_id = "#" + val
                toks.add(el_id)
            elif kl == "class" and val:
                for c in val.split():
                    cls_set.add("." + c)
                    toks.add("." + c)
        if el_id and cls_set:
            self.id_classes.setdefault(el_id, set()).update(cls_set)
        if self.stack and toks:
            ptoks = self.stack[-1][1]
            for pt in ptoks:
                self.edges.setdefault(pt, set()).update(toks)
        if t not in _VOID_TAGS:
            self.stack.append((t, toks))

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in ("script", "style"):
            if self.in_raw > 0:
                self.in_raw -= 1
            return
        if self.in_raw:
            return
        for idx in range(len(self.stack) - 1, -1, -1):
            if self.stack[idx][0] == t:
                del self.stack[idx:]
                break


def _extract_js_dom_edges(
    tokenized_scripts: List[Tuple[Dict[str, Any], List[Tuple[str, str, bool]]]],
    id_classes: Dict[str, Set[str]],
) -> Dict[str, Set[str]]:
    """Correlate JS getElementById/querySelector/className with appendChild/append calls in order."""
    edges: Dict[str, Set[str]] = {}
    for _, toks in tokenized_scripts:
        var_toks: Dict[str, Set[str]] = {}
        n = len(toks)
        for i, (k, v, _) in enumerate(toks):
            # const listEl = document.getElementById("inbox-list") / querySelector("#x" / ".y")
            if k == "ident" and v in ("getElementById", "querySelector") and i + 3 < n and toks[i + 1][1] == "(" and toks[i + 2][0] == "str":
                arg = _unquote_js_string(toks[i + 2][1]).strip()
                target_toks: Set[str] = set()
                if v == "getElementById" and arg:
                    el_id = "#" + arg
                    target_toks.add(el_id)
                    target_toks.update(id_classes.get(el_id, ()))
                elif arg:
                    target_toks.update(_sel_leaf_tokens(arg))
                    for tok in list(target_toks):
                        if tok.startswith("#"):
                            target_toks.update(id_classes.get(tok, ()))
                j = i - 1
                while j >= 1 and toks[j][1] != "=" and i - j < 8:
                    j -= 1
                if j >= 1 and toks[j][1] == "=" and toks[j - 1][0] == "ident":
                    var_toks[toks[j - 1][1]] = set(target_toks)
            # const wrap = document.createElement("div") -> reset binding for this variable
            elif k == "ident" and v == "createElement" and i + 3 < n and toks[i + 1][1] == "(":
                j = i - 1
                while j >= 1 and toks[j][1] != "=" and i - j < 8:
                    j -= 1
                if j >= 1 and toks[j][1] == "=" and toks[j - 1][0] == "ident":
                    var_toks[toks[j - 1][1]] = set()
            # wrap.className = "msg-swipe-wrap"
            elif k == "ident" and v == "className" and i >= 2 and toks[i - 1][1] == "." and toks[i - 2][0] == "ident":
                if i + 2 < n and toks[i + 1][1] == "=" and toks[i + 2][0] == "str":
                    var = toks[i - 2][1]
                    var_toks[var] = {"." + c for c in _unquote_js_string(toks[i + 2][1]).split() if c}
            # wrap.classList.add("msg-swipe-wrap")
            elif k == "ident" and v == "add" and i >= 4 and toks[i - 1][1] == "." and toks[i - 2][1] == "classList" and toks[i - 3][1] == "." and toks[i - 4][0] == "ident":
                if i + 1 < n and toks[i + 1][1] == "(":
                    args, _ = _split_call_args(toks, i + 1)
                    var = toks[i - 4][1]
                    for arg in args:
                        if len(arg) == 1 and arg[0][0] == "str":
                            for c in _unquote_js_string(arg[0][1]).split():
                                var_toks.setdefault(var, set()).add("." + c)
            # parent.appendChild(child) / parent.append(child)
            elif k == "ident" and v in ("appendChild", "append") and i >= 2 and toks[i - 1][1] == "." and toks[i - 2][0] == "ident":
                if i + 1 < n and toks[i + 1][1] == "(":
                    pvar = toks[i - 2][1]
                    ptoks = var_toks.get(pvar)
                    if not ptoks:
                        continue
                    args, _ = _split_call_args(toks, i + 1)
                    for arg in args:
                        if len(arg) == 1 and arg[0][0] == "ident":
                            ctoks = var_toks.get(arg[0][1])
                            if ctoks:
                                for pt in ptoks:
                                    edges.setdefault(pt, set()).update(ctoks)
    return edges


def _check_maat_11(
    html: str,
    ui_path: Path,
    tokenized_scripts: List[Tuple[Dict[str, Any], List[Tuple[str, str, bool]]]],
    findings: List[Dict[str, str]],
) -> None:
    """MAAT-11: Static CSS layout & overlap guard (flex-scroll, neg margins, FAB clearance, grid spill, label hijack, row symmetry)."""
    css_chunks, _ = _load_local_css_chunks(html, ui_path)
    if not css_chunks:
        return

    all_rules: List[Tuple[str, str, Dict[str, str]]] = []
    for chunk in css_chunks:
        all_rules.extend(_parse_css_rules(_strip_css_comments(chunk)))
    if not all_rules:
        return

    # Merge declarations per (scope, selector) and compute effective maps (base + scope override).
    by_scope: Dict[str, Dict[str, Dict[str, str]]] = {}
    for sc, sel, decls in all_rules:
        by_scope.setdefault(sc, {}).setdefault(sel, {}).update(decls)
    base_map = by_scope.get("base", {})
    scopes = list(by_scope.keys())

    # Collect HTML + JS parent -> child relationships.
    nest = _NestingParser()
    nest.feed(html)
    nest.close()
    edges: Dict[str, Set[str]] = {k: set(v) for k, v in nest.edges.items()}
    for k, v in _extract_js_dom_edges(tokenized_scripts, nest.id_classes).items():
        edges.setdefault(k, set()).update(v)

    seen_flex: Set[Tuple[str, str, str]] = set()
    seen_neg: Set[Tuple[str, str, str]] = set()
    seen_fab: Set[Tuple[str, str]] = set()

    for sc in scopes:
        eff: Dict[str, Dict[str, str]] = {}
        all_sels = set(base_map.keys()) | set(by_scope.get(sc, {}).keys())
        for sel in all_sels:
            merged: Dict[str, str] = {}
            if sel in base_map:
                merged.update(base_map[sel])
            if sc != "base" and sel in by_scope.get(sc, {}):
                merged.update(by_scope[sc][sel])
            eff[sel] = merged

        # 1. Flex-scroll child shrink/clip trap
        flex_scroll_parents: List[Tuple[str, Set[str]]] = []
        for sel, decls in eff.items():
            disp = decls.get("display", "").replace("!important", "").strip().lower()
            fdir = decls.get("flex-direction", "").replace("!important", "").strip().lower()
            fflow = decls.get("flex-flow", "").replace("!important", "").strip().lower()
            ovy = decls.get("overflow-y", "").replace("!important", "").strip().lower()
            ov = decls.get("overflow", "").replace("!important", "").strip().lower()
            is_flex = disp in ("flex", "inline-flex")
            is_col = fdir.startswith("column") or "column" in fflow
            is_scroll = ovy in ("auto", "scroll") or ov in ("auto", "scroll")
            if is_flex and is_col and is_scroll:
                ptoks = _sel_leaf_tokens(sel)
                if ptoks:
                    flex_scroll_parents.append((sel, ptoks))

        for p_sel, ptoks in flex_scroll_parents:
            if _BUI11_OVERLAY_SCROLL_RE.search(p_sel):
                continue
            child_toks: Set[str] = set()
            for pt in ptoks:
                child_toks.update(edges.get(pt, ()))
            if not child_toks:
                continue
            for c_sel, c_decls in eff.items():
                if c_sel == p_sel:
                    continue
                ctoks = _sel_leaf_tokens(c_sel)
                if not (ctoks & child_toks):
                    continue
                c_disp = c_decls.get("display", "").replace("!important", "").strip().lower()
                c_pos = c_decls.get("position", "").replace("!important", "").strip().lower()
                if c_disp in ("none", "contents") or c_pos in ("absolute", "fixed"):
                    continue
                if _is_flex_grow_fill(c_decls) or "aspect-ratio" in c_decls:
                    continue
                c_ov = c_decls.get("overflow", "").replace("!important", "").strip().lower()
                c_ovy = c_decls.get("overflow-y", "").replace("!important", "").strip().lower()
                if (c_ov in ("hidden", "clip") or c_ovy in ("hidden", "clip")) and not _has_no_shrink(c_decls):
                    key = (sc, p_sel, c_sel)
                    if key not in seen_flex:
                        seen_flex.add(key)
                        _adding_finding(
                            findings,
                            "MAAT-11",
                            f"Flex-scroll child '{c_sel}' inside '{p_sel}' ({sc}) sets overflow hidden without flex-shrink: 0 (CSS Flexbox 4.5 collapse trap)",
                            suggested_fix=f"Add 'flex-shrink: 0;' to {c_sel} inside flex scroll container {p_sel}",
                        )

        # 2. Negative-margin sibling/interactive collision (check declarations introduced in this scope)
        for sel, decls in by_scope.get(sc, {}).items():
            if not _BUI11_NEG_MARGIN_SEL_RE.search(sel):
                continue
            for prop, val, _ in _extract_neg_margins(decls):
                key = (sc, sel, prop)
                if key not in seen_neg:
                    seen_neg.add(key)
                    _adding_finding(
                        findings,
                        "MAAT-11",
                        f"Negative margin ({prop}: {val}) on '{sel}' ({sc}) risks overlapping adjacent siblings",
                        suggested_fix=f"Remove negative margin on {sel} and use padding or parent flex/grid gap instead",
                    )

        # 3. Fixed bottom FAB/nav overlapping scroll container lacking bottom padding clearance
        fixed_bottom_bars: List[str] = []
        for sel, decls in eff.items():
            if not _BUI11_FAB_NAV_RE.search(sel):
                continue
            disp = decls.get("display", "").replace("!important", "").strip().lower()
            pos = decls.get("position", "").replace("!important", "").strip().lower()
            if disp == "none" or pos != "fixed":
                continue
            if "inset" in decls or ("top" in decls and "bottom" in decls):
                continue
            if "bottom" in decls:
                fixed_bottom_bars.append(sel)

        if fixed_bottom_bars:
            for p_sel, _ in flex_scroll_parents:
                if _BUI11_OVERLAY_SCROLL_RE.search(p_sel) or not _BUI11_LIST_SCROLL_RE.search(p_sel):
                    continue
                p_decls = eff.get(p_sel, {})
                pb_raw = p_decls.get("padding-bottom", "")
                pad_raw = p_decls.get("padding", "")
                has_clearance = False
                if "calc(" in pb_raw or "env(" in pb_raw or "calc(" in pad_raw or "env(" in pad_raw:
                    has_clearance = True
                elif pb_raw:
                    px = _css_len_px(pb_raw.replace("!important", "").strip())
                    if px is not None and px >= 48.0:
                        has_clearance = True
                elif pad_raw:
                    parts = pad_raw.replace("!important", "").strip().split()
                    btok = parts[0] if len(parts) == 1 else (parts[0] if len(parts) == 2 else parts[2])
                    px = _css_len_px(btok)
                    if px is not None and px >= 48.0:
                        has_clearance = True
                if not has_clearance:
                    key = (sc, p_sel)
                    if key not in seen_fab:
                        seen_fab.add(key)
                        _adding_finding(
                            findings,
                            "MAAT-11",
                            f"Scroll container '{p_sel}' ({sc}) lacks bottom padding clearance for fixed {fixed_bottom_bars[0]}",
                            suggested_fix=f"Add bottom padding (e.g. 'padding-bottom: calc(120px + env(safe-area-inset-bottom));') to {p_sel}",
                        )

    _check_maat11_grid_and_cascade_laws(html, base_map, findings)


_CSS_HIDDEN_CLASS_RE = re.compile(r"(?:^|[-_])(?:hidden|collapsed|sr-only)(?:$|[-_])", re.IGNORECASE)
_CSS_PSEUDO_STRIP_RE = re.compile(r"::?[a-zA-Z-]+(?:\([^)]*\))?")
_CSS_SIMPLE_PART_RE = re.compile(r"(?:#[A-Za-z0-9_-]+|\.[A-Za-z0-9_-]+|^[A-Za-z][A-Za-z0-9-]*)")


def _split_top_level_ws(val: str) -> List[str]:
    tokens: List[str] = []
    cur: List[str] = []
    depth = 0
    in_br = False
    for ch in val:
        if ch == "[":
            in_br = True
            continue
        if ch == "]":
            in_br = False
            continue
        if in_br:
            continue
        if ch == "(":
            depth += 1
            cur.append(ch)
        elif ch == ")":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch.isspace() and depth == 0:
            if cur:
                tokens.append("".join(cur))
                cur = []
        else:
            cur.append(ch)
    if cur:
        tokens.append("".join(cur))
    return tokens


def _parse_grid_track_spec(raw_gtc: str) -> Tuple[Optional[int], bool, bool]:
    """Return (col_count, has_auto_track, is_equal_repeat) for explicit grid-template-columns."""
    val = raw_gtc.replace("!important", "").strip().lower()
    if not val or val in ("none", "subgrid", "masonry", "inherit", "initial", "unset"):
        return None, False, False
    if "auto-fill" in val or "auto-fit" in val:
        return None, False, False
    toks = _split_top_level_ws(val)
    if not toks:
        return None, False, False
    count = 0
    has_auto = False
    is_repeat = False
    for tok in toks:
        m = re.match(r"^repeat\(\s*(\d+)\s*,\s*(.+)\)$", tok)
        if m:
            is_repeat = True
            rep_n = int(m.group(1))
            inner = _split_top_level_ws(m.group(2).strip())
            count += rep_n * max(1, len(inner))
            if any(t in ("auto", "max-content", "min-content") or t.startswith("fit-content(") for t in inner):
                has_auto = True
        else:
            count += 1
            if tok in ("auto", "max-content", "min-content") or tok.startswith("fit-content("):
                has_auto = True
    return count, has_auto, (is_repeat and len(toks) == 1)


def _selector_specificity(sel: str) -> Tuple[int, int, int]:
    clean = _CSS_PSEUDO_STRIP_RE.sub("", sel)
    ids = len(re.findall(r"#[A-Za-z0-9_-]+", clean))
    classes = len(re.findall(r"\.[A-Za-z0-9_-]+|\[[^\]]+\]", clean))
    no_attr = re.sub(r"\[[^\]]+\]", " ", clean)
    no_ic = re.sub(r"[#.][A-Za-z0-9_-]+", " ", no_attr)
    tags = len(re.findall(r"\b[A-Za-z][A-Za-z0-9-]*\b", no_ic))
    return (ids, classes, tags)


def _node_matches_compound(node: _StorefrontNode, compound: str) -> bool:
    c = _CSS_PSEUDO_STRIP_RE.sub("", compound).strip()
    if not c or c == "*":
        return True
    if "[" in c:
        c = re.sub(r"\[[^\]]+\]", "", c).strip()
        if not c:
            return False
    m_tag = re.match(r"^([A-Za-z][A-Za-z0-9-]*)", c)
    if m_tag and node.tag != m_tag.group(1).lower():
        return False
    for m_id in re.finditer(r"#([A-Za-z0-9_-]+)", c):
        if node.id != m_id.group(1):
            return False
    for m_cl in re.finditer(r"\.([A-Za-z0-9_-]+)", c):
        if m_cl.group(1) not in node.classes:
            return False
    return True


def _node_matches_selector(node: _StorefrontNode, sel: str) -> bool:
    s = sel.strip()
    if not s or any(ch in s for ch in ("+", "~")):
        return False
    parts = [p for p in re.split(r"\s+", s.replace(">", " > ")) if p]
    if not parts:
        return False
    cur: Optional[_StorefrontNode] = node
    idx = len(parts) - 1
    if not cur or not _node_matches_compound(cur, parts[idx]):
        return False
    idx -= 1
    while idx >= 0:
        direct = False
        if parts[idx] == ">":
            direct = True
            idx -= 1
            if idx < 0:
                return False
        want = parts[idx]
        if direct:
            cur = cur.parent if cur else None
            if not cur or cur.tag == "root" or not _node_matches_compound(cur, want):
                return False
        else:
            cur = cur.parent if cur else None
            found = False
            while cur and cur.tag != "root":
                if _node_matches_compound(cur, want):
                    found = True
                    break
                cur = cur.parent
            if not found:
                return False
        idx -= 1
    return True


def _is_node_hidden(node: _StorefrontNode) -> bool:
    if "hidden" in node.attrs:
        return True
    if node.tag == "input" and node.attrs.get("type", "").strip().lower() == "hidden":
        return True
    return any(_CSS_HIDDEN_CLASS_RE.search(c) for c in node.classes)


def _node_desc(node: _StorefrontNode) -> str:
    if node.id:
        return f"{node.tag}#{node.id}"
    if node.classes:
        return f"{node.tag}.{sorted(node.classes)[0]}"
    return node.tag


def _check_maat11_grid_and_cascade_laws(
    html: str,
    base_map: Dict[str, Dict[str, str]],
    findings: List[Dict[str, str]],
) -> None:
    """MAAT-11d/e/f: General CSS+HTML grid track spill, inline-label column hijack, and sibling card symmetry."""
    dom = _StorefrontParser()
    dom.feed(html)
    dom.close()
    if not dom.all_nodes:
        return

    # Pre-index base grid rules and label column-stacking rules.
    action_grids: List[Tuple[str, int, str]] = []
    equal_row_grids: List[Tuple[str, int]] = []
    label_col_rules: List[Tuple[str, Tuple[int, int, int]]] = []
    label_row_rules: List[Tuple[str, Tuple[int, int, int]]] = []
    inline_flex_rules: List[Tuple[str, Tuple[int, int, int], str]] = []

    for sel, decls in base_map.items():
        disp = decls.get("display", "").replace("!important", "").strip().lower()
        gtc = decls.get("grid-template-columns", "")
        if disp == "grid" and gtc:
            cnt, has_auto, is_eq_rep = _parse_grid_track_spec(gtc)
            if cnt is not None and cnt >= 2:
                if has_auto and not is_eq_rep:
                    action_grids.append((sel, cnt, gtc.strip()))
                elif not has_auto and (is_eq_rep or cnt in (2, 3)):
                    equal_row_grids.append((sel, cnt))

        fdir = decls.get("flex-direction", "").replace("!important", "").strip().lower()
        fflow = decls.get("flex-flow", "").replace("!important", "").strip().lower()
        is_col = fdir.startswith("column") or "column" in fflow
        is_row = fdir.startswith("row") or ("row" in fflow and "column" not in fflow)
        spec = _selector_specificity(sel)
        if re.search(r"(?:^|[\s>])label(?:$|:)", sel.strip(), re.IGNORECASE):
            if is_col:
                label_col_rules.append((sel, spec))
            elif is_row:
                label_row_rules.append((sel, spec))
        if disp in ("flex", "inline-flex") and not is_col:
            inline_flex_rules.append((sel, spec, fdir))

    # MAAT-11d: Grid action-row track overflow (orphan wrapped controls/CTA)
    seen_11d: Set[Tuple[str, str]] = set()
    for sel, col_cnt, gtc_str in action_grids:
        for node in dom.all_nodes:
            if _is_node_hidden(node) or not _node_matches_selector(node, sel):
                continue
            vis_kids = [c for c in node.children if not _is_node_hidden(c)]
            if len(vis_kids) <= col_cnt or (len(vis_kids) % col_cnt == 0):
                continue
            has_btn = any(
                c.tag == "button" or (c.tag == "input" and c.attrs.get("type", "").lower() == "submit")
                for c in vis_kids
            )
            has_field = any(c.tag in ("input", "select", "textarea") for c in vis_kids)
            if has_btn and has_field:
                key = (sel, _node_desc(node))
                if key not in seen_11d:
                    seen_11d.add(key)
                    _adding_finding(
                        findings,
                        "MAAT-11",
                        f"MAAT-11d: Grid action row '{_node_desc(node)}' ({sel}) has {len(vis_kids)} controls in {col_cnt}-column grid-template-columns ('{gtc_str}'), wrapping CTA/inputs onto an orphan row",
                        suggested_fix=f"Update {sel} grid-template-columns to {len(vis_kids)} tracks matching its {len(vis_kids)} direct controls",
                    )

    # MAAT-11e: CSS specificity hijack stacking an inline flex <label> vertically
    seen_11e: Set[Tuple[str, str]] = set()
    if label_col_rules:
        for node in dom.all_nodes:
            if node.tag != "label" or _is_node_hidden(node) or len(node.children) < 2:
                continue
            col_hits = [(s, sp) for s, sp in label_col_rules if _node_matches_selector(node, s)]
            if not col_hits:
                continue
            max_col_sel, max_col_spec = max(col_hits, key=lambda x: x[1])
            flex_hits = [(s, sp, fd) for s, sp, fd in inline_flex_rules if _node_matches_selector(node, s)]
            if not flex_hits:
                continue
            # Check if any matching rule explicitly sets flex-direction: row with specificity >= max_col_spec
            row_specs = [sp for s, sp in label_row_rules if _node_matches_selector(node, s)]
            row_specs.extend(sp for _, sp, fd in flex_hits if fd.startswith("row"))
            best_row_spec = max(row_specs) if row_specs else (0, 0, 0)
            if max_col_spec > best_row_spec:
                key = (max_col_sel, _node_desc(node))
                if key not in seen_11e:
                    seen_11e.add(key)
                    _adding_finding(
                        findings,
                        "MAAT-11",
                        f"MAAT-11e: Inline flex <label> '{_node_desc(node)}' is hijacked into vertical stacking by higher-specificity '{max_col_sel} {{ flex-direction: column }}' (spec {max_col_spec} > {best_row_spec})",
                        suggested_fix=f"Use a non-<label> inline container or override flex-direction: row with specificity >= {max_col_spec} on {_node_desc(node)}",
                    )

    # MAAT-11f: Side-by-side equal-column card row symmetry (exposed input strip next to collapsed custom drawer)
    def _card_input_profile(card: _StorefrontNode) -> Tuple[bool, int]:
        has_hidden_custom = False
        vis_inputs = 0
        stack: List[Tuple[_StorefrontNode, bool]] = [(c, _is_node_hidden(c)) for c in card.children]
        while stack:
            cur, in_hid = stack.pop()
            hid_now = in_hid or _is_node_hidden(cur)
            if cur.tag in ("input", "select"):
                if cur.attrs.get("type", "").strip().lower() != "hidden":
                    if hid_now:
                        has_hidden_custom = True
                    else:
                        vis_inputs += 1
            for ch in cur.children:
                stack.append((ch, hid_now))
        return has_hidden_custom, vis_inputs

    seen_11f: Set[Tuple[str, str]] = set()
    for sel, col_cnt in equal_row_grids:
        if col_cnt not in (2, 3):
            continue
        for node in dom.all_nodes:
            if _is_node_hidden(node) or not _node_matches_selector(node, sel):
                continue
            cards = [c for c in node.children if not _is_node_hidden(c) and c.tag in ("div", "section", "article")]
            if len(cards) < 2 or len(cards) > col_cnt:
                continue
            profiles = [(c, *_card_input_profile(c)) for c in cards]
            chip_only = [c for c, _hc, vi in profiles if vi == 0]
            if not chip_only:
                continue
            for c, hc, vi in profiles:
                if hc and vi > 0:
                    key = (sel, _node_desc(c))
                    if key not in seen_11f:
                        seen_11f.add(key)
                        _adding_finding(
                            findings,
                            "MAAT-11",
                            f"MAAT-11f: Side-by-side card '{_node_desc(c)}' in '{sel}' exposes {vi} always-visible input(s) alongside its collapsed custom drawer while sibling '{_node_desc(chip_only[0])}' has 0 visible inputs",
                            suggested_fix=f"Move exposed inputs in {_node_desc(c)} inside its collapsible Custom inline drawer to preserve side-by-side row symmetry",
                        )


_BOOT_FN_RE = re.compile(r"^(?:boot|init)(?:[A-Z0-9_].*)?$")
_RENDER_FN_RE = re.compile(r"^(?:render|mount|paint|draw|shell)(?:[A-Z0-9_].*)?$")
_MAAT15_ROW_SEL_RE = re.compile(
    r"^\.[a-z0-9_-]*(?:inbox-row|thread-row|mail-row|msg-row|file-row|feed-row|list-row)$",
    re.IGNORECASE,
)
_MAAT15_MOBILE_ROW_SEL_RE = re.compile(
    r"^\.[a-z0-9_-]*(?:list-row|list-item|inbox-row|thread-row|mail-row|msg-row|file-row|feed-row)$",
    re.IGNORECASE,
)
_MAAT15_SWIPE_SEL_RE = re.compile(
    r"^(?:\.[a-z0-9_-]*swipe-(?:wrap|row)|\[data-swipe\])$",
    re.IGNORECASE,
)


def _load_local_css_chunks(html: str, ui_path: Path) -> Tuple[List[str], List[Path]]:
    css_chunks: List[str] = [m.group(1) for m in _STYLE_BLOCK_RE.finditer(html)]
    css_files: List[Path] = []
    base_dir = ui_path.resolve().parent
    for m in _LINK_CSS_RE.finditer(html):
        attrs = m.group(1)
        if not re.search(r'\brel\s*=\s*["\']?stylesheet\b', attrs, re.IGNORECASE):
            continue
        hm = re.search(r'\bhref\s*=\s*["\']([^"\']+)["\']', attrs, re.IGNORECASE)
        if not hm:
            continue
        href = hm.group(1).strip()
        if href.lower().startswith(("http://", "https://", "//", "data:")):
            continue
        clean_href = href.split("?", 1)[0].split("#", 1)[0]
        css_p = (base_dir / clean_href.lstrip("/")).resolve() if not clean_href.startswith("./") else (base_dir / clean_href).resolve()
        if not css_p.is_file():
            css_p = (base_dir / clean_href).resolve()
        if not css_p.is_file():
            rel_name = clean_href.lstrip("./").lstrip("/")
            static_cand = (base_dir / "static" / rel_name).resolve()
            if static_cand.is_file():
                css_p = static_cand
        if not css_p.is_file() and clean_href.startswith("/"):
            trimmed = clean_href.lstrip("/")
            if "/" in trimmed:
                stripped = trimmed.split("/", 1)[1]
                for trial in (
                    (base_dir / stripped).resolve(),
                    (base_dir.parent / stripped).resolve(),
                ):
                    if trial.is_file():
                        css_p = trial
                        break
        if css_p.is_file():
            try:
                css_p.relative_to(base_dir)
            except ValueError:
                continue
            css_files.append(css_p)
            css_chunks.append(css_p.read_text("utf-8", errors="replace"))
    return css_chunks, css_files


def _scan_async_boot_body(
    body: List[Tuple[str, str, bool]],
    idx_lbl: str,
    fn_label: str,
    findings: List[Dict[str, str]],
) -> None:
    first_await: Optional[int] = None
    first_render: Optional[int] = None
    m = len(body)
    for j, (tk, tv, _) in enumerate(body):
        if tk == "ident" and tv == "await" and first_await is None:
            first_await = j
        elif tk == "ident" and _RENDER_FN_RE.match(tv) and j + 1 < m and body[j + 1][1] == "(":
            if first_render is None:
                first_render = j
    if first_await is not None and (first_render is None or first_await < first_render):
        _adding_finding(
            findings,
            "MAAT-12",
            f"{idx_lbl}: async {fn_label} awaits before first synchronous render() (blocks frame-1 paint)",
            suggested_fix="Render the initial shell synchronously on frame 1, then run async crypto/network hydration in the background.",
        )


def _extract_brace_block(toks: List[Tuple[str, str, bool]], open_idx: int) -> List[Tuple[str, str, bool]]:
    n = len(toks)
    if open_idx >= n or toks[open_idx][1] != "{":
        return []
    depth = 1
    j = open_idx + 1
    while j < n and depth > 0:
        if toks[j][1] == "{":
            depth += 1
        elif toks[j][1] == "}":
            depth -= 1
        j += 1
    return toks[open_idx + 1:j - 1]


def _check_maat_12(
    dom: _DomInspector,
    tokenized_scripts: List[Tuple[Dict[str, Any], List[Tuple[str, str, bool]]]],
    findings: List[Dict[str, str]],
) -> None:
    """MAAT-12 (NO-ASYNC-BOOT-WATERFALL): No await before frame-1 render, <= 2 module scripts/stylesheets."""
    if len(dom.module_script_srcs) > 2:
        _adding_finding(
            findings,
            "MAAT-12",
            f"Entry HTML loads {len(dom.module_script_srcs)} external <script type='module'> waterfall tags (max 2)",
            suggested_fix="Bundle application code into a single synchronous ./app.bundle.js without module waterfall chains.",
        )
    if len(dom.stylesheet_links) > 2:
        _adding_finding(
            findings,
            "MAAT-12",
            f"Entry HTML loads {len(dom.stylesheet_links)} external <link rel='stylesheet'> waterfall tags (max 2)",
            suggested_fix="Consolidate stylesheets into <= 2 local files (e.g. ./maat-tokens.css and ./app.bundle.css).",
        )

    for sc, toks in tokenized_scripts:
        idx_lbl = sc.get("label") or f"script[{sc['index']}]@L{sc['line']}"
        n = len(toks)
        for i, (k, v, _) in enumerate(toks):
            # async function boot(...) { ... }
            if k == "ident" and v == "async" and i + 2 < n and toks[i + 1][1] == "function" and toks[i + 2][0] == "ident":
                fn_name = toks[i + 2][1]
                if _BOOT_FN_RE.match(fn_name):
                    j = i + 3
                    while j < n and toks[j][1] != "{":
                        j += 1
                    body = _extract_brace_block(toks, j)
                    _scan_async_boot_body(body, idx_lbl, f"{fn_name}()", findings)
            # const boot = async () => { ... }
            elif k == "ident" and _BOOT_FN_RE.match(v) and i + 2 < n and toks[i + 1][1] == "=" and toks[i + 2][1] == "async":
                j = i + 3
                while j < n and toks[j][1] not in ("{", ";"):
                    j += 1
                if j < n and toks[j][1] == "{":
                    body = _extract_brace_block(toks, j)
                    _scan_async_boot_body(body, idx_lbl, f"{v}()", findings)
            # addEventListener("DOMContentLoaded", async () => { ... })
            elif k == "ident" and v == "addEventListener" and i + 1 < n and toks[i + 1][1] == "(":
                args, _ = _split_call_args(toks, i + 1)
                if len(args) >= 2 and len(args[0]) == 1 and args[0][0][0] == "str":
                    evt = _unquote_js_string(args[0][0][1])
                    if evt in ("DOMContentLoaded", "load") and args[1] and args[1][0][1] == "async":
                        b_idx = next((ix for ix, tk in enumerate(args[1]) if tk[1] == "{"), -1)
                        if b_idx >= 0:
                            body = _extract_brace_block(args[1], b_idx)
                            _scan_async_boot_body(body, idx_lbl, f"{evt} handler", findings)


def _check_maat_13(
    combined_texts: Sequence[Tuple[str, str]],
    findings: List[Dict[str, str]],
) -> None:
    """MAAT-13 (NO-VENDOR-TRADEMARK-CLONES): Flag vendor 4-color hex combos or trademark Drive triangle paths."""
    merged_low = "\n".join(txt for _, txt in combined_texts).lower()
    matched_hexes = [hx for hx in _VENDOR_HEX_COMBO if hx in merged_low]
    if len(matched_hexes) >= 3:
        _adding_finding(
            findings,
            "MAAT-13",
            f"Detected third-party lookalike multi-color brand palette ({len(matched_hexes)}/4 trademark hex colors)",
            suggested_fix="Replace third-party trademark palette hexes with Maat obsidian tokens (--maat-accent) and original brand colors.",
        )
    norm_ws = re.sub(r"\s+", " ", merged_low)
    if _VENDOR_TRIANGLE_PATH in norm_ws:
        _adding_finding(
            findings,
            "MAAT-13",
            "Detected third-party lookalike Drive triangle SVG path",
            suggested_fix="Replace third-party triangle SVG paths with bespoke geometric Maat.kit.icon() vectors.",
        )


def _check_maat_14(
    dom: _DomInspector,
    css_chunks: Sequence[str],
    findings: List[Dict[str, str]],
    scripts: Optional[Sequence[Dict[str, Any]]] = None,
    surface: str = "app",
) -> None:
    """MAAT-14 (STRICT-CSP-PORTABILITY): Flag <iframe src=...>, non-data: <img src=...>, and external CDN/font URLs."""
    if surface == "storefront" and scripts is not None:
        for sc in scripts:
            if not sc.get("is_js") or not sc.get("body", "").strip():
                continue
            if not re.search(r"\bsrc\s*=", sc.get("attrs", ""), re.IGNORECASE):
                _adding_finding(
                    findings,
                    "MAAT-14",
                    f"Executable inline <script> at L{sc.get('line', 1)} violates strict-CSP storefront portability",
                    suggested_fix="Move executable JS into an external ./ script file; keep only type='application/json' data islands inline.",
                )
    for src_v in dom.iframe_srcs:
        _adding_finding(
            findings,
            "MAAT-14",
            f"Disallowed <iframe src={src_v[:60]!r}> violates strict CSP frame-src 'none' portability",
            suggested_fix="Remove <iframe src=...> or render content natively via Maat Safe-DOM primitives.",
        )
    for src_v in dom.bad_img_srcs:
        _adding_finding(
            findings,
            "MAAT-14",
            f"External/path <img src={src_v[:60]!r}> violates strict CSP img-src data: portability",
            suggested_fix="Replace external or path-based <img> tags with inline Maat.svg() vectors or data: URIs.",
        )
    for url in dom.external_script_srcs:
        _adding_finding(
            findings,
            "MAAT-14",
            f"External script URL {url[:64]!r} violates zero-dependency strict CSP portability",
            suggested_fix="Vendor or bundle scripts locally with relative ./ paths and zero third-party CDNs.",
        )
    for url in dom.external_link_hrefs:
        _adding_finding(
            findings,
            "MAAT-14",
            f"External <link href={url[:64]!r}> violates zero-dependency offline CSP portability",
            suggested_fix="Remove external font/CDN links and use local Maat CSS + system font stacks.",
        )
    for chunk in css_chunks:
        m_imp = _CSS_EXTERNAL_IMPORT_RE.search(chunk)
        if m_imp:
            _adding_finding(
                findings,
                "MAAT-14",
                f"CSS external @import {m_imp.group(0)[:64]!r} violates strict CSP portability",
                suggested_fix="Remove external CSS @import rules and inline local styles into app.bundle.css.",
            )
        m_cdn = _EXTERNAL_CDN_RE.search(chunk)
        if m_cdn:
            _adding_finding(
                findings,
                "MAAT-14",
                f"CSS references external font/CDN host {m_cdn.group(0)!r}",
                suggested_fix="Use local assets and system-ui / ui-monospace fonts instead of external CDNs.",
            )


def _check_maat_15(
    dom: _DomInspector,
    css_chunks: Sequence[str],
    tokenized_scripts: List[Tuple[Dict[str, Any], List[Tuple[str, str, bool]]]],
    findings: List[Dict[str, str]],
) -> None:
    """MAAT-15 (TACTILE-MOBILE-AND-SVG-SAFETY): SVG midpoint text offsets & mobile row flex-shrink/touch containment."""
    for tid in dom.svg_raw_midpoint_texts:
        _adding_finding(
            findings,
            "MAAT-15",
            f"SVG <text> ({tid}) placed at raw midpoint without collision offset or pill wrapper",
            suggested_fix="Wrap edge labels in <g class='erd-edge-lbl'> with a .erd-lbl-bg pill or add explicit dy/transform collision offsets.",
        )

    # Check JS for raw midpoint SVG <text> creation without offset/pill
    for sc, toks in tokenized_scripts:
        idx_lbl = sc.get("label") or f"script[{sc['index']}]@L{sc['line']}"
        body = sc.get("body", "")
        if "text" in body and "/ 2" in body:
            has_svg_text = bool(re.search(r'(?:svg|createElementNS)\s*\([^)]*["\']text["\']', body))
            has_midpoint_calc = bool(re.search(r"\(\s*[a-zA-Z0-9_.]+\s*\+\s*[a-zA-Z0-9_.]+\s*\)\s*/\s*2", body))
            has_offset = bool(re.search(r"(?:erd-edge-lbl|erd-lbl-bg|\bdy\b|\btransform\b|labelOffset|collisionOffset)", body))
            if has_svg_text and has_midpoint_calc and not has_offset:
                _adding_finding(
                    findings,
                    "MAAT-15",
                    f"{idx_lbl}: SVG <text> computed at raw midpoint (/ 2) without collision offset or pill container",
                    suggested_fix="Add explicit dy/collisionOffset or wrap SVG edge text inside <g class='erd-edge-lbl'> with a .erd-lbl-bg pill.",
                )

    # Check CSS mobile list rows lacking flex-shrink: 0 and swipe rows lacking touch-action
    if not css_chunks:
        return
    all_rules: List[Tuple[str, str, Dict[str, str]]] = []
    for chunk in css_chunks:
        all_rules.extend(_parse_css_rules(_strip_css_comments(chunk)))
    if not all_rules:
        return

    by_scope: Dict[str, Dict[str, Dict[str, str]]] = {}
    for sc, sel, decls in all_rules:
        by_scope.setdefault(sc, {}).setdefault(sel.strip(), {}).update(decls)
    base_map = by_scope.get("base", {})
    mobile_scopes = [sc for sc in by_scope if sc != "base" and "max-width" in sc.lower()]
    other_scopes = [sc for sc in by_scope if sc != "base" and sc not in mobile_scopes]

    all_sels: Set[str] = set(base_map.keys())
    for scope_map in by_scope.values():
        all_sels.update(scope_map.keys())

    for sel in sorted(all_sels):
        merged: Dict[str, str] = {}
        if sel in base_map:
            merged.update(base_map[sel])
        for sc in other_scopes:
            if sel in by_scope[sc]:
                merged.update(by_scope[sc][sel])
        in_mobile = False
        for sc in mobile_scopes:
            if sel in by_scope[sc]:
                merged.update(by_scope[sc][sel])
                in_mobile = True

        disp = merged.get("display", "").replace("!important", "").strip().lower()
        is_row = bool(_MAAT15_ROW_SEL_RE.match(sel)) or (in_mobile and bool(_MAAT15_MOBILE_ROW_SEL_RE.match(sel)))
        if is_row and disp in ("flex", "inline-flex", "grid") and not _has_no_shrink(merged):
            _adding_finding(
                findings,
                "MAAT-15",
                f"Mobile/list row '{sel}' missing flex-shrink: 0 (risks flex-column compression)",
                suggested_fix=f"Add 'flex-shrink: 0; touch-action: pan-y;' to {sel}.",
            )
        if _MAAT15_SWIPE_SEL_RE.match(sel) and disp not in ("none", "contents"):
            ov = merged.get("overflow", "").replace("!important", "").strip().lower()
            ovx = merged.get("overflow-x", "").replace("!important", "").strip().lower()
            has_contain = ("touch-action" in merged) or (ov in ("hidden", "clip")) or (ovx in ("hidden", "clip"))
            if not has_contain:
                _adding_finding(
                    findings,
                    "MAAT-15",
                    f"Swipe container '{sel}' missing touch-action containment",
                    suggested_fix=f"Add 'touch-action: pan-y; overflow: hidden;' to {sel} to prevent horizontal gesture scroll bleed.",
                )
            if not _has_no_shrink(merged):
                _adding_finding(
                    findings,
                    "MAAT-15",
                    f"Swipe container '{sel}' missing flex-shrink: 0 (risks mobile flex-column collapse)",
                    suggested_fix=f"Add 'flex-shrink: 0; touch-action: pan-y;' to {sel}.",
                )



_MAAT17_QUERY_CAP_RE = re.compile(
    r"(?:[?&](?:blind_)?cap=|searchParams\.get\s*\(\s*['\"](?:blind_)?cap['\"]|location\.search[^;\n]{0,80}\b(?:blind_)?cap\b)",
    re.IGNORECASE,
)
_MAAT17_HASH_CAP_RE = re.compile(r"location\.hash", re.IGNORECASE)
_MAAT17_CAP_IDENT_RE = re.compile(r"(?:#cap=|['\"]cap['\"]|\bcap\b)", re.IGNORECASE)
_MAAT17_SCRUB_RE = re.compile(r"(?:history\.replaceState|Maat\.bridge)", re.IGNORECASE)
_MAAT17_LOOPBACK_MUT_RE = re.compile(
    r"fetch\s*\([^)]*(?:127\.0\.0\.1|localhost|/api/(?:toggle|connect|disconnect|route|exit))",
    re.IGNORECASE,
)
_MAAT17_MUT_VERB_RE = re.compile(r"(?:['\"](?:POST|PUT|DELETE)['\"]|/api/(?:toggle|connect|disconnect))", re.IGNORECASE)
_MAAT17_CAP_AUTH_RE = re.compile(r"(?:x-blind-cap|x-cap-token|Maat\.bridge|cap_token|requireCap)", re.IGNORECASE)
_MAAT17_NATIVE_CALL_RE = re.compile(
    r"(?:BlindNative\.invoke|webkit\.messageHandlers(?:\.[A-Za-z0-9_]+|\[[^\]]+\])\.postMessage)",
    re.IGNORECASE,
)
_MAAT17_NATIVE_CAP_RE = re.compile(r"(?:['\"]cap['\"]\s*:|\bcap\s*[,}:]|Maat\.bridge)", re.IGNORECASE)
_MAAT17_NATIVE_SEQ_RE = re.compile(r"(?:['\"]seq['\"]\s*:|\bseq\s*[,}:]|Maat\.bridge)", re.IGNORECASE)
_MAAT17_VPN_CTRL_RE = re.compile(r"(?:vpn|tunnel|VpnService|NEPacketTunnel)", re.IGNORECASE)
_MAAT17_VPN_ACTION_RE = re.compile(r"(?:connect|toggle|disconnect|startTunnel|BlindVpn)", re.IGNORECASE)
_MAAT17_DISCLOSURE_RE = re.compile(
    r"(?:prominent[-_\s]?disclosure|accept[_-]?disclosure|disclosure[_-]?accepted|disclosure[_-]?(?:modal|consent|sheet|gate)|vpn[-_\s]?disclosure)",
    re.IGNORECASE,
)


def _check_maat_17(
    html: str,
    tokenized_scripts: List[Tuple[Dict[str, Any], List[Tuple[str, str, bool]]]],
    surface: str,
    findings: List[Dict[str, str]],
) -> None:
    """MAAT-17 (NATIVE-BRIDGE-AND-CAPABILITY-SECURITY): Audit query-string cap leaks, unauth bridge mutators, and VPN Prominent Disclosure."""
    all_bodies = [sc.get("body", "") for sc, _ in tokenized_scripts]
    joined_js = "\n".join(all_bodies)
    combined = html + "\n" + joined_js

    # 1. Query-string capability token leak (?cap= / &cap= / searchParams.get("cap"))
    m_qcap = _MAAT17_QUERY_CAP_RE.search(combined)
    if m_qcap:
        _adding_finding(
            findings,
            "MAAT-17",
            f"Capability token leaked via URL query string ({m_qcap.group(0)[:48]!r}); query parameters leak to Referer and browser history",
            suggested_fix="Pass session capability only in URL fragment (#cap=<hex>) and scrub immediately via Maat.bridge() or history.replaceState().",
        )

    # 2. Reading #cap= from location.hash without Frame-1 history.replaceState / Maat.bridge scrub
    if _MAAT17_HASH_CAP_RE.search(joined_js) and _MAAT17_CAP_IDENT_RE.search(joined_js) and not _MAAT17_SCRUB_RE.search(joined_js):
        _adding_finding(
            findings,
            "MAAT-17",
            "URL fragment #cap read from location.hash without history.replaceState() or Maat.bridge() scrub",
            suggested_fix="Call Maat.bridge() or window.history.replaceState(null, '', location.pathname) on Frame 1 immediately after reading #cap.",
        )

    has_cap_auth = bool(_MAAT17_CAP_AUTH_RE.search(joined_js))
    has_native_bridge = bool(_MAAT17_NATIVE_CALL_RE.search(joined_js) or re.search(r"\bBlindNative\b", joined_js))

    # 3. Unauthenticated loopback or native bridge mutators
    for sc, _ in tokenized_scripts:
        idx_lbl = sc.get("label") or f"script[{sc['index']}]@L{sc['line']}"
        body = sc.get("body", "")
        if _MAAT17_LOOPBACK_MUT_RE.search(body) and _MAAT17_MUT_VERB_RE.search(body) and not has_cap_auth:
            _adding_finding(
                findings,
                "MAAT-17",
                f"{idx_lbl}: unauthenticated loopback/bridge mutation via fetch() without X-Blind-Cap or Maat.bridge() capability auth",
                suggested_fix="Route loopback mutations through Maat.bridge() + Maat.api(..., { auth: 'cap_token' }) or attach X-Blind-Cap header.",
            )
        if _MAAT17_NATIVE_CALL_RE.search(body):
            has_n_cap = bool(_MAAT17_NATIVE_CAP_RE.search(body))
            has_n_seq = bool(_MAAT17_NATIVE_SEQ_RE.search(body))
            if not (has_n_cap and has_n_seq):
                missing = "cap and seq" if not has_n_cap and not has_n_seq else ("cap" if not has_n_cap else "seq")
                _adding_finding(
                    findings,
                    "MAAT-17",
                    f"{idx_lbl}: native bridge call missing capability/anti-replay field(s): {missing}",
                    suggested_fix="Dispatch native bridge calls through Maat.bridge({ requireNative: true }) so every envelope carries cap + monotonic seq.",
                )

    # 4. Prominent Disclosure consent latch on native VPN bridge surfaces
    is_vpn_native_surface = (surface == "vpn") or (
        has_native_bridge and bool(_MAAT17_VPN_CTRL_RE.search(combined)) and bool(_MAAT17_VPN_ACTION_RE.search(combined))
    )
    if is_vpn_native_surface and not _MAAT17_DISCLOSURE_RE.search(combined):
        _adding_finding(
            findings,
            "MAAT-17",
            "Native VPN bridge surface missing Prominent Disclosure consent gate before tunnel activation",
            suggested_fix="Add an explicit Prominent Disclosure consent modal/latch (e.g. accept_disclosure / prominent-disclosure) gated before tunnel connect.",
        )


_RETAIL_JARGON_PATTERNS: Tuple[Tuple[str, str, int], ...] = (
    ("HTTP_API_route", r"\b(?:GET|POST|PUT|DELETE|PATCH)\s+(?:/[a-z0-9_.-]+)*/api/", re.IGNORECASE),
    ("snake_case_id", r"\b[a-z][a-z0-9]*_[a-z0-9_]+\b", 0),
    ("HMAC", r"\bHMAC(?:-[A-Z0-9]+)?\b", re.IGNORECASE),
    ("WASM", r"\bWASM\b", re.IGNORECASE),
    ("zstd", r"\bzstd\b", re.IGNORECASE),
    ("rANS", r"\brANS\b", re.IGNORECASE),
    ("telemetry", r"\btelemetry\b", re.IGNORECASE),
    ("country_code_list", r"\b[A-Z]{2}(?:\s*,\s*[A-Z]{2}){2,}\b", 0),
)
_DOLLAR_AMT_RE = re.compile(r"\$\s*([0-9]{1,3}(?:,[0-9]{3})*(?:\.[0-9]{1,2})?|[0-9]+(?:\.[0-9]{1,2})?)")
_MONTHLY_EQUIV_RE = re.compile(r"^\s*(?:/\s*mo(?:nth)?\b|per\s+month\b|a\s+month\b)", re.IGNORECASE)
_REFUND_CTX_RE = re.compile(r"\b(?:refund|guarantee|money[- ]?back|no[- ]?questions)\b", re.IGNORECASE)
_DAY_COUNT_RE = re.compile(r"\b([0-9]+)\s*[- ]?days?\b", re.IGNORECASE)
_DAY_GUARANTEE_RE = re.compile(r"\b([0-9]+)\s*[- ]?days?\s+(?:guarantee|refund|money[- ]?back)\b", re.IGNORECASE)
_MAAT19_COLD_FN_RE = re.compile(r"^(?:mount|init|boot)(?:[A-Z0-9_].*)?$")
_MAAT19_CTRL_KW = frozenset({"if", "for", "while", "switch", "catch", "with"})
_INTERACTIVE_PSEUDO_RE = re.compile(r":(?:hover|focus|focus-visible|focus-within|active)\b", re.IGNORECASE)


class _StorefrontNode:
    """Lightweight DOM node for MAAT-19 static storefront inspection."""

    def __init__(
        self,
        tag: str,
        attrs: Dict[str, str],
        parent: Optional[_StorefrontNode],
        in_membrane: bool,
    ) -> None:
        self.tag = tag
        self.attrs = attrs
        self.id = attrs.get("id", "").strip()
        self.classes: Set[str] = {c for c in attrs.get("class", "").split() if c}
        self.parent = parent
        self.in_membrane = in_membrane or ("st-membrane" in self.classes)
        self.children: List[_StorefrontNode] = []
        self.own_text: List[str] = []
        self.resolved_font_px: float = 16.0


class _StorefrontParser(HTMLParser):
    """Build lightweight node tree + media/code inventory for MAAT-19."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.root = _StorefrontNode("root", {}, None, False)
        self.stack: List[_StorefrontNode] = [self.root]
        self.in_raw = 0
        self.raw_tags: List[str] = []
        self.all_nodes: List[_StorefrontNode] = []
        self.media_nodes: List[Tuple[str, Dict[str, str]]] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): ("" if v is None else v) for k, v in attrs}
        if t in ("script", "style", "template"):
            self.in_raw += 1
            self.raw_tags.append(t)
            return
        if self.in_raw > 0:
            return
        parent = self.stack[-1]
        node = _StorefrontNode(t, attr_map, parent, parent.in_membrane)
        parent.children.append(node)
        self.all_nodes.append(node)
        if t in ("video", "audio"):
            self.media_nodes.append((t, attr_map))
        if t not in _VOID_TAGS:
            self.stack.append(node)

    def handle_startendtag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        if t in ("script", "style", "template") or self.in_raw > 0:
            return
        attr_map = {k.lower(): ("" if v is None else v) for k, v in attrs}
        parent = self.stack[-1]
        node = _StorefrontNode(t, attr_map, parent, parent.in_membrane)
        parent.children.append(node)
        self.all_nodes.append(node)
        if t in ("video", "audio"):
            self.media_nodes.append((t, attr_map))

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if self.raw_tags and t == self.raw_tags[-1]:
            self.raw_tags.pop()
            self.in_raw = max(0, self.in_raw - 1)
            return
        if self.in_raw > 0:
            return
        for idx in range(len(self.stack) - 1, 0, -1):
            if self.stack[idx].tag == t:
                del self.stack[idx:]
                break

    def handle_data(self, data: str) -> None:
        if self.in_raw > 0 or not data:
            return
        self.stack[-1].own_text.append(data)


def _node_text(node: _StorefrontNode, exclude_membrane: bool = False) -> str:
    if exclude_membrane and node.in_membrane:
        return ""
    parts: List[str] = list(node.own_text)
    for ch in node.children:
        sub = _node_text(ch, exclude_membrane=exclude_membrane)
        if sub:
            parts.append(sub)
    return " ".join(parts)


def _iter_subtree(node: _StorefrontNode) -> List[_StorefrontNode]:
    out: List[_StorefrontNode] = []
    stack = list(reversed(node.children))
    while stack:
        cur = stack.pop()
        out.append(cur)
        for ch in reversed(cur.children):
            stack.append(ch)
    return out


def _parse_storefront_json_island(html: str, island_id: str) -> Tuple[bool, Optional[Dict[str, Any]], str]:
    """Extract and parse <script type='application/json' id='<island_id>'>."""
    for sc in extract_scripts(html):
        attrs = sc.get("attrs", "")
        id_m = re.search(r'\bid\s*=\s*["\']?([^"\'\s>]+)', attrs, re.IGNORECASE)
        if not id_m or id_m.group(1) != island_id:
            continue
        type_m = re.search(r'\btype\s*=\s*["\']?([^"\'\s>]+)', attrs, re.IGNORECASE)
        stype = type_m.group(1).lower() if type_m else ""
        if stype != "application/json":
            return True, None, f"#{island_id} must declare type='application/json'"
        try:
            data = json.loads(sc["body"])
        except Exception as exc:
            return True, None, f"#{island_id} has invalid JSON: {exc}"
        if not isinstance(data, dict):
            return True, None, f"#{island_id} JSON root must be an object"
        return True, data, ""
    return False, None, f"Missing <script type='application/json' id='{island_id}'> data island"


def _match_compound_selector(comp: str, node: _StorefrontNode) -> Optional[Tuple[int, int, int]]:
    """Match one CSS compound selector against node -> (id_cnt, cls_cnt, tag_cnt) or None."""
    cleaned = re.sub(r"::?(?:[a-zA-Z0-9_-]+(?:\([^)]*\))?)", "", comp).strip()
    if not cleaned:
        return None
    if cleaned == "*":
        return (0, 0, 0)
    # Reject unsupported pseudo-only remnants
    id_cnt = 0
    cls_cnt = 0
    tag_cnt = 0
    pos = 0
    n = len(cleaned)
    while pos < n:
        ch = cleaned[pos]
        if ch == "#":
            m = re.match(r"#([A-Za-z0-9_-]+)", cleaned[pos:])
            if not m or node.id != m.group(1):
                return None
            id_cnt += 1
            pos += len(m.group(0))
        elif ch == ".":
            m = re.match(r"\.([A-Za-z0-9_-]+)", cleaned[pos:])
            if not m or m.group(1) not in node.classes:
                return None
            cls_cnt += 1
            pos += len(m.group(0))
        elif ch == "[":
            m = re.match(r"""\[\s*([A-Za-z0-9_-]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\]]*)))?\s*\]""", cleaned[pos:])
            if not m:
                return None
            attr_name = m.group(1).lower()
            if attr_name not in node.attrs:
                return None
            exp_val = m.group(2) if m.group(2) is not None else (m.group(3) if m.group(3) is not None else m.group(4))
            if exp_val is not None and node.attrs[attr_name] != exp_val.strip():
                return None
            cls_cnt += 1
            pos += len(m.group(0))
        else:
            m = re.match(r"([A-Za-z0-9_-]+)", cleaned[pos:])
            if not m:
                return None
            if node.tag != m.group(1).lower():
                return None
            tag_cnt += 1
            pos += len(m.group(0))
    return (id_cnt, cls_cnt, tag_cnt)


def _match_css_selector(sel: str, node: _StorefrontNode) -> Optional[Tuple[int, int, int]]:
    """Match a desktop CSS selector (space and > combinators) against node."""
    if _INTERACTIVE_PSEUDO_RE.search(sel) or "::" in sel:
        return None
    norm = re.sub(r"\s*>\s*", " > ", sel.strip())
    tokens = [t for t in norm.split() if t]
    if not tokens or tokens[-1] in (">", "+", "~"):
        return None
    if any(t in ("+", "~") for t in tokens):
        return None
    last_spec = _match_compound_selector(tokens[-1], node)
    if last_spec is None:
        return None
    tot = list(last_spec)
    cur = node
    idx = len(tokens) - 2
    while idx >= 0:
        if tokens[idx] == ">":
            idx -= 1
            if idx < 0 or cur.parent is None or cur.parent.tag == "root":
                return None
            spec = _match_compound_selector(tokens[idx], cur.parent)
            if spec is None:
                return None
            tot[0] += spec[0]
            tot[1] += spec[1]
            tot[2] += spec[2]
            cur = cur.parent
            idx -= 1
        else:
            anc = cur.parent
            matched = False
            while anc is not None and anc.tag != "root":
                spec = _match_compound_selector(tokens[idx], anc)
                if spec is not None:
                    tot[0] += spec[0]
                    tot[1] += spec[1]
                    tot[2] += spec[2]
                    cur = anc
                    matched = True
                    break
                anc = anc.parent
            if not matched:
                return None
            idx -= 1
    return (tot[0], tot[1], tot[2])


def _resolve_css_font_px(raw: str, css_vars: Dict[str, str], parent_px: float) -> Optional[float]:
    val = raw.replace("!important", "").strip()
    var_m = re.match(r"^var\(\s*(--[A-Za-z0-9_-]+)(?:\s*,\s*([^)]+))?\s*\)$", val)
    if var_m:
        resolved = css_vars.get(var_m.group(1), "").strip()
        if resolved:
            val = resolved
        elif var_m.group(2):
            val = var_m.group(2).strip()
        else:
            return None
    m = re.match(r"^([0-9]+(?:\.[0-9]+)?)\s*(px|rem|em)$", val, re.IGNORECASE)
    if not m:
        return None
    num = float(m.group(1))
    unit = m.group(2).lower()
    if unit == "px":
        return num
    if unit == "rem":
        return num * 16.0
    return num * parent_px


def _extract_font_size_from_decls(decls: Dict[str, str]) -> Optional[str]:
    if "font-size" in decls:
        return decls["font-size"]
    if "font" in decls:
        m = re.search(r"([0-9]+(?:\.[0-9]+)?\s*(?:px|rem|em)|var\(\s*--[A-Za-z0-9_-]+(?:\s*,\s*[^)]+)?\s*\))", decls["font"], re.IGNORECASE)
        if m:
            return m.group(1)
    return None


def _resolve_tree_font_sizes(root: _StorefrontNode, css_chunks: Sequence[str]) -> None:
    """Resolve inherited CSS font-size (px) for every node in _StorefrontNode tree."""
    css_vars: Dict[str, str] = {}
    font_rules: List[Tuple[int, str, str]] = []
    order = 0
    for chunk in css_chunks:
        for sc, sel, decls in _parse_css_rules(_strip_css_comments(chunk)):
            if sc != "base" and "max-width" in sc.lower():
                continue
            if sel in (":root", "html", "body"):
                for k, v in decls.items():
                    if k.startswith("--"):
                        css_vars[k] = v
            fs_raw = _extract_font_size_from_decls(decls)
            if fs_raw:
                font_rules.append((order, sel, fs_raw))
                order += 1

    def _walk(node: _StorefrontNode, parent_px: float) -> None:
        best_key: Optional[Tuple[int, int, int, int]] = None
        best_raw: Optional[str] = None
        for idx, sel, fraw in font_rules:
            spec = _match_css_selector(sel, node)
            if spec is not None:
                cand_key = (spec[0], spec[1], spec[2], idx)
                if best_key is None or cand_key > best_key:
                    best_key = cand_key
                    best_raw = fraw
        inline_style = node.attrs.get("style", "")
        if inline_style:
            inline_decls = _parse_css_decls(inline_style)
            ifs = _extract_font_size_from_decls(inline_decls)
            if ifs:
                best_raw = ifs
        px = _resolve_css_font_px(best_raw, css_vars, parent_px) if best_raw else None
        node.resolved_font_px = px if px is not None else parent_px
        for ch in node.children:
            _walk(ch, node.resolved_font_px)

    for top in root.children:
        _walk(top, 16.0)


def _find_matching_brace(toks: List[Tuple[str, str, bool]], open_idx: int) -> int:
    n = len(toks)
    depth = 1
    j = open_idx + 1
    while j < n and depth > 0:
        if toks[j][1] == "{":
            depth += 1
        elif toks[j][1] == "}":
            depth -= 1
        j += 1
    return j - 1


def _find_matching_paren_back(toks: List[Tuple[str, str, bool]], close_idx: int) -> int:
    depth = 1
    j = close_idx - 1
    while j >= 0 and depth > 0:
        if toks[j][1] == ")":
            depth += 1
        elif toks[j][1] == "(":
            depth -= 1
        j -= 1
    return j + 1


def _is_cold_event_listener(toks: List[Tuple[str, str, bool]], fn_start: int) -> bool:
    """Return True if a function expression starting at fn_start is passed directly to DOMContentLoaded/load."""
    j = fn_start - 1
    if j >= 0 and toks[j][1] == ",":
        # Walk backwards to matching '(' of addEventListener(...)
        depth = 0
        k = j - 1
        while k >= 0:
            if toks[k][1] in (")", "]", "}"):
                depth += 1
            elif toks[k][1] in ("(", "[", "{"):
                if depth == 0:
                    break
                depth -= 1
            k -= 1
        if k >= 1 and toks[k][1] == "(" and toks[k - 1][0] == "ident" and toks[k - 1][1] == "addEventListener":
            if k + 1 < j and toks[k + 1][0] == "str":
                evt = _unquote_js_string(toks[k + 1][1])
                return evt in ("DOMContentLoaded", "load")
    return False


def _scan_cold_load_motion(
    toks: List[Tuple[str, str, bool]],
    idx_lbl: str,
    findings: List[Dict[str, str]],
) -> None:
    """MAAT-19d: Flag requestAnimationFrame / setInterval called directly in cold-load JS bodies."""
    n = len(toks)
    scope_stack: List[bool] = [True]  # True => cold-load execution context

    for i, (k, v, _) in enumerate(toks):
        if k == "punct" and v == "{":
            cur_cold = scope_stack[-1]
            next_cold = cur_cold
            if i >= 1 and toks[i - 1][1] == "=>":
                # Arrow function body: locate param start and closing '}'
                close_b = _find_matching_brace(toks, i)
                fn_start = i - 2
                if fn_start >= 0 and toks[fn_start][1] == ")":
                    fn_start = _find_matching_paren_back(toks, fn_start)
                if fn_start >= 1 and toks[fn_start - 1][1] == "async":
                    fn_start -= 1
                is_iife = (
                    (close_b + 1 < n and toks[close_b + 1][1] == "(")
                    or (close_b + 2 < n and toks[close_b + 1][1] == ")" and toks[close_b + 2][1] == "(")
                )
                next_cold = True if (is_iife or _is_cold_event_listener(toks, fn_start)) else False
            elif i >= 1 and toks[i - 1][1] == ")":
                open_p = _find_matching_paren_back(toks, i - 1)
                if open_p >= 1 and toks[open_p - 1][1] == "function":
                    close_b = _find_matching_brace(toks, i)
                    fn_start = open_p - 2 if (open_p >= 2 and toks[open_p - 2][1] == "async") else (open_p - 1)
                    is_iife = (
                        (close_b + 1 < n and toks[close_b + 1][1] == "(")
                        or (close_b + 2 < n and toks[close_b + 1][1] == ")" and toks[close_b + 2][1] == "(")
                    )
                    next_cold = True if (is_iife or _is_cold_event_listener(toks, fn_start)) else False
                elif open_p >= 2 and toks[open_p - 1][0] == "ident" and toks[open_p - 2][1] == "function":
                    fn_name = toks[open_p - 1][1]
                    close_b = _find_matching_brace(toks, i)
                    is_iife = (
                        (close_b + 1 < n and toks[close_b + 1][1] == "(")
                        or (close_b + 2 < n and toks[close_b + 1][1] == ")" and toks[close_b + 2][1] == "(")
                    )
                    next_cold = bool(_MAAT19_COLD_FN_RE.match(fn_name)) or is_iife
                elif (
                    open_p >= 1
                    and toks[open_p - 1][0] == "ident"
                    and toks[open_p - 1][1] not in _MAAT19_CTRL_KW
                    and (open_p == 1 or toks[open_p - 2][1] in ("{", ",", ";") or toks[open_p - 2][0] == "ident")
                ):
                    fn_name = toks[open_p - 1][1]
                    next_cold = bool(_MAAT19_COLD_FN_RE.match(fn_name))
            scope_stack.append(next_cold)
            continue
        if k == "punct" and v == "}":
            if len(scope_stack) > 1:
                scope_stack.pop()
            continue

        if scope_stack[-1] and k == "ident" and v in ("requestAnimationFrame", "setInterval") and i + 1 < n and toks[i + 1][1] == "(":
            prev_v = toks[i - 1][1] if i > 0 else ""
            if prev_v not in (".", "?.") or (i >= 2 and toks[i - 2][1] in ("window", "globalThis")):
                _adding_finding(
                    findings,
                    "MAAT-19",
                    f"MAAT-19d: {idx_lbl}: cold-load {v}() called outside user interaction listener",
                    suggested_fix=f"Defer {v}() until an explicit user interaction (click/play event) or remove background polling.",
                )


def _check_maat_19(
    html: str,
    css_chunks: Sequence[str],
    tokenized_scripts: List[Tuple[Dict[str, Any], List[Tuple[str, str, bool]]]],
    surface: str,
    findings: List[Dict[str, str]],
) -> None:
    """MAAT-19 (STOREFRONT-INTEGRITY): Seven objective storefront gates (active ONLY when --surface storefront)."""
    if surface != "storefront":
        return

    parser = _StorefrontParser()
    parser.feed(html)
    parser.close()

    # MAAT-19a: At most 1 .st-act per [data-st] section, and exactly 1 in [data-st="1"]
    st_nodes = [nd for nd in parser.all_nodes if "data-st" in nd.attrs]
    hero_nodes = [nd for nd in st_nodes if nd.attrs.get("data-st", "").strip() == "1"]
    if not hero_nodes:
        _adding_finding(
            findings,
            "MAAT-19",
            "MAAT-19a: Missing hero stage [data-st='1'] with 1 primary .st-act CTA",
            suggested_fix="Wrap Stage 1 hero in <section class='st-hero' data-st='1'> with exactly one .st-act CTA.",
        )

    def _nearest_st(nd: _StorefrontNode) -> Optional[_StorefrontNode]:
        cur = nd.parent
        while cur is not None and cur.tag != "root":
            if "data-st" in cur.attrs:
                return cur
            cur = cur.parent
        return None

    act_counts: Dict[int, int] = {id(nd): 0 for nd in st_nodes}
    for nd in parser.all_nodes:
        if "st-act" in nd.classes and not nd.in_membrane:
            owner = _nearest_st(nd)
            if owner is not None and id(owner) in act_counts:
                act_counts[id(owner)] += 1

    for nd in st_nodes:
        st_val = nd.attrs.get("data-st", "").strip()
        cnt = act_counts[id(nd)]
        if cnt > 1:
            _adding_finding(
                findings,
                "MAAT-19",
                f"MAAT-19a: Stage [data-st={st_val!r}] has {cnt} .st-act primary CTAs (max 1)",
                suggested_fix="Keep at most one .st-act primary button per [data-st] section; use .st-ghost text links for secondary actions.",
            )
        if st_val == "1" and cnt != 1:
            _adding_finding(
                findings,
                "MAAT-19",
                f"MAAT-19a: Hero stage [data-st='1'] must have exactly 1 .st-act primary CTA (found {cnt})",
                suggested_fix="Provide exactly one .st-act CTA inside [data-st='1'].",
            )

    # MAAT-19b: Single source of offer facts (#st-offer JSON)
    has_offer, offer, offer_err = _parse_storefront_json_island(html, "st-offer")
    allowed_prices: Set[float] = set()
    refund_days: Optional[float] = None
    charge_val: Optional[float] = None
    if not has_offer or offer is None:
        _adding_finding(
            findings,
            "MAAT-19",
            f"MAAT-19b: {offer_err}",
            suggested_fix="Add <script type='application/json' id='st-offer'> with charge/chargedPrice, prices, refundDays, and devices.",
        )
    else:
        raw_prices = offer.get("prices")
        if not isinstance(raw_prices, list) or not raw_prices:
            _adding_finding(
                findings,
                "MAAT-19",
                "MAAT-19b: #st-offer.prices must be a non-empty JSON number list",
                suggested_fix="Populate #st-offer.prices with every numeric $ amount shown on the retail page.",
            )
        else:
            for p in raw_prices:
                if isinstance(p, (int, float)) and not isinstance(p, bool):
                    allowed_prices.add(round(float(p), 2))
        raw_rd = offer.get("refundDays")
        if not isinstance(raw_rd, (int, float)) or isinstance(raw_rd, bool) or raw_rd <= 0:
            _adding_finding(
                findings,
                "MAAT-19",
                "MAAT-19b: #st-offer.refundDays must be a positive number",
                suggested_fix="Set #st-offer.refundDays to the single unified refund window (e.g. 30).",
            )
        else:
            refund_days = float(raw_rd)
        raw_charge = offer.get("chargedPrice") if "chargedPrice" in offer else offer.get("charge")
        if isinstance(raw_charge, (int, float)) and not isinstance(raw_charge, bool) and raw_charge > 0:
            charge_val = round(float(raw_charge), 2)

        retail_text = _node_text(parser.root, exclude_membrane=True)
        for dm in _DOLLAR_AMT_RE.finditer(retail_text):
            amt = round(float(dm.group(1).replace(",", "")), 2)
            if allowed_prices and amt not in allowed_prices:
                _adding_finding(
                    findings,
                    "MAAT-19",
                    f"MAAT-19b: Retail price {dm.group(0)!r} not listed in #st-offer.prices ({sorted(allowed_prices)})",
                    suggested_fix="Keep all retail $ amounts synchronized with #st-offer.prices or move regional tables inside .st-membrane.",
                )

        if refund_days is not None:
            all_visible = _node_text(parser.root, exclude_membrane=False)
            seen_bad_days: Set[int] = set()
            for sent in re.split(r"[.!?\n]+", all_visible):
                if _REFUND_CTX_RE.search(sent):
                    for day_m in _DAY_COUNT_RE.finditer(sent):
                        d_val = int(day_m.group(1))
                        if float(d_val) != refund_days and d_val not in seen_bad_days:
                            seen_bad_days.add(d_val)
                            _adding_finding(
                                findings,
                                "MAAT-19",
                                f"MAAT-19b: Contradictory refund/guarantee window {day_m.group(0)!r} != #st-offer.refundDays ({int(refund_days)})",
                                suggested_fix=f"Unify all refund and guarantee copy on {int(refund_days)} days.",
                            )
            for dm in _DAY_GUARANTEE_RE.finditer(all_visible):
                d_val = int(dm.group(1))
                if float(d_val) != refund_days and d_val not in seen_bad_days:
                    seen_bad_days.add(d_val)
                    _adding_finding(
                        findings,
                        "MAAT-19",
                        f"MAAT-19b: Guarantee window {dm.group(0)!r} != #st-offer.refundDays ({int(refund_days)})",
                        suggested_fix=f"Unify all refund and guarantee copy on {int(refund_days)} days.",
                    )

    # MAAT-19c: Retail membrane rule (outside .st-membrane: zero <code>/<pre>, mono CSS, MAAT-06/retail jargon)
    for nd in parser.all_nodes:
        if nd.tag in ("code", "pre") and not nd.in_membrane:
            _adding_finding(
                findings,
                "MAAT-19",
                f"MAAT-19c: <{nd.tag}> element appears outside .st-membrane on retail surface",
                suggested_fix="Move <code>/<pre> technical blocks inside a collapsed <details class='st-membrane'> drawer.",
            )

    all_css_rules: List[Tuple[str, str, Dict[str, str]]] = []
    for chunk in css_chunks:
        all_css_rules.extend(_parse_css_rules(_strip_css_comments(chunk)))
    for _, sel, decls in all_css_rules:
        ff = (decls.get("font-family", "") + " " + decls.get("font", "")).lower()
        if ("monospace" in ff or "--st-mono" in ff or "--maat-mono" in ff) and ".st-membrane" not in sel:
            _adding_finding(
                findings,
                "MAAT-19",
                f"MAAT-19c: CSS rule '{sel}' applies monospace font outside .st-membrane",
                suggested_fix="Scope monospace font-family rules strictly under .st-membrane.",
            )

    retail_nodes_text = "\n".join(
        " ".join(nd.own_text) for nd in parser.all_nodes if not nd.in_membrane and nd.own_text
    )
    for label, pat in JARGON_PATTERNS:
        flags = 0 if label in _JARGON_CASE_SENSITIVE else re.IGNORECASE
        m = re.search(pat, retail_nodes_text, flags=flags)
        if m:
            _adding_finding(
                findings,
                "MAAT-19",
                f"MAAT-19c: Retail surface jargon '{label}' matched {m.group(0)!r} outside .st-membrane",
                suggested_fix="Rewrite retail copy in plain buyer language or move technical details inside .st-membrane.",
            )
    for label, pat, flags in _RETAIL_JARGON_PATTERNS:
        m = re.search(pat, retail_nodes_text, flags=flags)
        if m:
            _adding_finding(
                findings,
                "MAAT-19",
                f"MAAT-19c: Retail developer/telemetry leak '{label}' matched {m.group(0)!r} outside .st-membrane",
                suggested_fix="Keep API verbs, snake_case identifiers, codec/telemetry terms, and country-code lists inside .st-membrane.",
            )

    # MAAT-19d: Zero background motion
    for mtag, mattrs in parser.media_nodes:
        if "autoplay" in mattrs or "loop" in mattrs:
            bad_attr = "autoplay" if "autoplay" in mattrs else "loop"
            _adding_finding(
                findings,
                "MAAT-19",
                f"MAAT-19d: <{mtag}> uses disallowed background motion attribute '{bad_attr}'",
                suggested_fix="Remove autoplay and loop attributes from media elements.",
            )
        if mtag == "video":
            if not mattrs.get("poster", "").strip():
                _adding_finding(
                    findings,
                    "MAAT-19",
                    "MAAT-19d: <video> missing required poster attribute",
                    suggested_fix="Add a local data: URI poster image to <video> so no blank box or background load occurs.",
                )
            if mattrs.get("preload", "").strip().lower() != "none":
                _adding_finding(
                    findings,
                    "MAAT-19",
                    "MAAT-19d: <video> missing preload='none'",
                    suggested_fix="Set preload='none' on <video> to prevent background media prefetch.",
                )

    combined_css = "\n".join(css_chunks)
    if _KEYFRAMES_RE.search(combined_css):
        has_interactive_anim = False
        for _, sel, decls in all_css_rules:
            anim_v = (decls.get("animation") or decls.get("animation-name") or "").strip().lower()
            if anim_v and anim_v != "none":
                if _INTERACTIVE_PSEUDO_RE.search(sel):
                    has_interactive_anim = True
                else:
                    _adding_finding(
                        findings,
                        "MAAT-19",
                        f"MAAT-19d: Selector '{sel}' uses CSS animation outside :hover/:focus/:active",
                        suggested_fix="Restrict CSS @keyframes animations strictly to :hover/:focus/:active or remove background motion.",
                    )
        if not has_interactive_anim:
            _adding_finding(
                findings,
                "MAAT-19",
                "MAAT-19d: CSS declares @keyframes outside :hover/:focus/:active interaction states",
                suggested_fix="Remove ambient @keyframes rules or attach them only to :hover/:focus/:active states.",
            )
    for nd in parser.all_nodes:
        st_inline = nd.attrs.get("style", "")
        if st_inline:
            idecls = _parse_css_decls(st_inline)
            anim_v = (idecls.get("animation") or idecls.get("animation-name") or "").strip().lower()
            if anim_v and anim_v != "none":
                _adding_finding(
                    findings,
                    "MAAT-19",
                    f"MAAT-19d: Inline style on <{nd.tag}> declares ambient animation",
                    suggested_fix="Remove inline CSS animations on storefront elements.",
                )

    for sc, toks in tokenized_scripts:
        idx_lbl = sc.get("label") or f"script[{sc['index']}]@L{sc['line']}"
        _scan_cold_load_motion(toks, idx_lbl, findings)

    # MAAT-19e: Proof slot present in [data-st="3"]
    proof_nodes = [nd for nd in st_nodes if nd.attrs.get("data-st", "").strip() == "3"]
    proof_sec = [nd for nd in proof_nodes if nd.tag == "section"] or proof_nodes
    if not proof_sec:
        _adding_finding(
            findings,
            "MAAT-19",
            "MAAT-19e: Missing Stage 3 proof section [data-st='3']",
            suggested_fix="Add <section class='st-proof' data-st='3'> with .st-ba/.st-bars (before + after) and .st-limit.",
        )
    else:
        has_ba_pair = False
        has_limit = False
        for pnode in proof_sec:
            sub = _iter_subtree(pnode)
            for cand in sub:
                if "st-ba" in cand.classes or "st-bars" in cand.classes:
                    cand_sub = _iter_subtree(cand)
                    has_bef = any(c.attrs.get("data-side", "").strip().lower() == "before" for c in cand_sub)
                    has_aft = any(c.attrs.get("data-side", "").strip().lower() == "after" for c in cand_sub)
                    if has_bef and has_aft:
                        has_ba_pair = True
                if "st-limit" in cand.classes and _node_text(cand).strip():
                    has_limit = True
        if not has_ba_pair:
            _adding_finding(
                findings,
                "MAAT-19",
                "MAAT-19e: [data-st='3'] missing .st-ba or .st-bars with both [data-side='before'] and [data-side='after']",
                suggested_fix="Include .st-ba or .st-bars with [data-side='before'] and [data-side='after'] inside [data-st='3'].",
            )
        if not has_limit:
            _adding_finding(
                findings,
                "MAAT-19",
                "MAAT-19e: [data-st='3'] missing non-empty .st-limit scope boundary",
                suggested_fix="Add a visible <p class='st-limit'> stating where the product does not change much.",
            )

    # MAAT-19f: Promise ceiling ([data-claim="k"] vs #st-measured)
    has_meas, measured, meas_err = _parse_storefront_json_island(html, "st-measured")
    claim_nodes = [nd for nd in parser.all_nodes if "data-claim" in nd.attrs and not nd.in_membrane]
    if not has_meas or measured is None:
        _adding_finding(
            findings,
            "MAAT-19",
            f"MAAT-19f: {meas_err}",
            suggested_fix="Add <script type='application/json' id='st-measured'> mapping every [data-claim] key to {before, after}.",
        )
    elif not claim_nodes:
        _adding_finding(
            findings,
            "MAAT-19",
            "MAAT-19f: Storefront has zero [data-claim] elements anchored to #st-measured",
            suggested_fix="Tag measured retail claims with data-claim='<key>' matching #st-measured.",
        )
    else:
        for cnode in claim_nodes:
            ckey = cnode.attrs.get("data-claim", "").strip()
            entry = measured.get(ckey) if ckey else None
            if not isinstance(entry, dict) or not isinstance(entry.get("before"), (int, float)) or not isinstance(entry.get("after"), (int, float)):
                _adding_finding(
                    findings,
                    "MAAT-19",
                    f"MAAT-19f: [data-claim={ckey!r}] references missing or invalid #st-measured entry",
                    suggested_fix=f"Add numeric before/after entry '{ckey}' to #st-measured JSON.",
                )
                continue
            raw_cval = cnode.attrs.get("data-claim-val", "").strip()
            num_src = raw_cval if raw_cval else _node_text(cnode)
            num_m = re.search(r"-?[0-9]+(?:\.[0-9]+)?", num_src)
            if not num_m:
                _adding_finding(
                    findings,
                    "MAAT-19",
                    f"MAAT-19f: [data-claim={ckey!r}] has no numeric value or data-claim-val attribute",
                    suggested_fix=f"Provide a numeric value or data-claim-val on [data-claim={ckey!r}].",
                )
                continue
            cval = float(num_m.group(0))
            bef = float(entry["before"])
            aft = float(entry["after"])
            direction = str(entry.get("dir") or "").strip().lower()
            lower_is_better = (direction == "lower") or (not direction and aft < bef)
            if lower_is_better and cval + 1e-9 < aft:
                _adding_finding(
                    findings,
                    "MAAT-19",
                    f"MAAT-19f: [data-claim={ckey!r}] value {cval:g} beats measured after={aft:g} (lower is better)",
                    suggested_fix=f"Clamp [data-claim={ckey!r}] so it is >= measured after ({aft:g}).",
                )
            elif (not lower_is_better) and cval - 1e-9 > aft:
                _adding_finding(
                    findings,
                    "MAAT-19",
                    f"MAAT-19f: [data-claim={ckey!r}] value {cval:g} exceeds measured after={aft:g} (higher is better)",
                    suggested_fix=f"Clamp [data-claim={ckey!r}] so it is <= measured after ({aft:g}).",
                )

    # MAAT-19g: Biggest price on the page must equal actual charge (#st-offer.chargedPrice / charge)
    if charge_val is None:
        _adding_finding(
            findings,
            "MAAT-19",
            "MAAT-19g: #st-offer missing positive numeric chargedPrice / charge",
            suggested_fix="Set #st-offer.charge (or chargedPrice) to the actual charged amount (e.g. 12).",
        )
    else:
        _resolve_tree_font_sizes(parser.root, css_chunks)
        price_hits: List[Tuple[float, float, bool, str]] = []
        for nd in parser.all_nodes:
            if nd.in_membrane or not nd.own_text:
                continue
            own = " ".join(nd.own_text)
            for dm in _DOLLAR_AMT_RE.finditer(own):
                amt = round(float(dm.group(1).replace(",", "")), 2)
                tail = own[dm.end():dm.end() + 20]
                is_mo = bool(_MONTHLY_EQUIV_RE.match(tail))
                price_hits.append((nd.resolved_font_px, amt, is_mo, dm.group(0)))
        if not price_hits:
            _adding_finding(
                findings,
                "MAAT-19",
                "MAAT-19g: No retail $ price found outside .st-membrane",
                suggested_fix=f"Display the actual charge (${charge_val:g}) prominently in .st-price.",
            )
        else:
            max_px = max(hit[0] for hit in price_hits)
            top_hits = [hit for hit in price_hits if hit[0] >= max_px - 0.5]
            bad_top = [hit for hit in top_hits if abs(hit[1] - charge_val) > 1e-6 or hit[2]]
            if bad_top:
                sample = bad_top[0]
                _adding_finding(
                    findings,
                    "MAAT-19",
                    f"MAAT-19g: Largest retail price {sample[3]!r} at {sample[0]:g}px does not match #st-offer actual charge ${charge_val:g}",
                    suggested_fix=f"Make the actual charged amount (${charge_val:g}) the largest price on the page, never a /mo equivalent.",
                )

_HEX_COLOR_RE = re.compile(r"#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})\b")
_KEYFRAMES_RE = re.compile(r"@keyframes\b", re.IGNORECASE)
_REDUCED_MOTION_RE = re.compile(r"prefers-reduced-motion\s*:\s*reduce", re.IGNORECASE)
_PX_SIZE_RE = re.compile(r"([0-9]+(?:\.[0-9]+)?)\s*px\b", re.IGNORECASE)


def _parse_hex_rgb(val: str) -> Optional[Tuple[int, int, int]]:
    m = _HEX_COLOR_RE.search(val or "")
    if not m:
        return None
    h = m.group(1)
    if len(h) == 3:
        return (int(h[0] * 2, 16), int(h[1] * 2, 16), int(h[2] * 2, 16))
    return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16))


def apca_lc(fg_rgb: Tuple[int, int, int], bg_rgb: Tuple[int, int, int]) -> float:
    """Compute APCA-W3 perceptual lightness contrast L^c in [-108, 106]."""
    def _lum(rgb: Tuple[int, int, int]) -> float:
        r, g, b = (c / 255.0 for c in rgb)
        y = 0.2126729 * (r ** 2.4) + 0.7151522 * (g ** 2.4) + 0.0721750 * (b ** 2.4)
        return y if y >= 0.022 else y + ((0.022 - y) ** 1.414)

    yt = _lum(fg_rgb)
    yb = _lum(bg_rgb)
    if abs(yb - yt) < 0.0005:
        return 0.0
    if yb > yt:
        sapc = ((yb ** 0.56) - (yt ** 0.57)) * 1.14
        return 0.0 if sapc < 0.1 else (sapc - 0.027) * 100.0
    sapc = ((yb ** 0.65) - (yt ** 0.62)) * 1.14
    return 0.0 if sapc > -0.1 else (sapc + 0.027) * 100.0


def _check_maat_18(
    css_chunks: Sequence[str],
    findings: List[Dict[str, str]],
) -> None:
    """MAAT-18 (LEGIBILITY-AND-MOTION-SAFETY): APCA L^c legibility floor & prefers-reduced-motion guard."""
    if not css_chunks:
        return
    combined_css = "\n".join(css_chunks)
    if _KEYFRAMES_RE.search(combined_css) and not _REDUCED_MOTION_RE.search(combined_css):
        _adding_finding(
            findings,
            "MAAT-18",
            "CSS declares @keyframes animation without @media (prefers-reduced-motion: reduce) guard",
            suggested_fix="Add @media (prefers-reduced-motion: reduce) { *, *::before, *::after { animation: none !important; transition: none !important; } }.",
        )

    all_rules: List[Tuple[str, str, Dict[str, str]]] = []
    for chunk in css_chunks:
        all_rules.extend(_parse_css_rules(_strip_css_comments(chunk)))

    for _, sel, decls in all_rules:
        if any(tok in sel for tok in (":disabled", "[disabled]", "[aria-busy")):
            continue
        fg_raw = decls.get("color", "").strip()
        bg_raw = (decls.get("background-color") or decls.get("background") or "").strip()
        if not fg_raw or not bg_raw:
            continue
        if "gradient" in bg_raw.lower() or "var(" in fg_raw.lower() or "var(" in bg_raw.lower():
            continue
        fg_rgb = _parse_hex_rgb(fg_raw)
        bg_rgb = _parse_hex_rgb(bg_raw)
        if fg_rgb is None or bg_rgb is None:
            continue
        fsize_m = _PX_SIZE_RE.search(decls.get("font-size", ""))
        fsize = float(fsize_m.group(1)) if fsize_m else 14.0
        min_lc = 45.0 if fsize >= 18.0 else 60.0
        lc = abs(apca_lc(fg_rgb, bg_rgb))
        if lc < min_lc:
            _adding_finding(
                findings,
                "MAAT-18",
                f"Selector '{sel}' fails APCA legibility floor: |L^c|={lc:.1f} < {min_lc:.0f} ({fg_raw} on {bg_raw})",
                suggested_fix=f"Increase perceptual contrast on '{sel}' so APCA |L^c| >= {min_lc:.0f} (e.g. #f1f5f9 on obsidian #090b10).",
            )


def _check_maat_20(
    html: str,
    dom: _DomInspector,
    tokenized_scripts: List[Tuple[Dict[str, Any], List[Tuple[str, str, bool]]]],
    server_path: Optional[Path],
    server_routes: Optional[_ServerRouteSet],
    surface: str,
    findings: List[Dict[str, str]],
) -> None:
    """MAAT-20 (PROVISIONING-REFLINK-DELIVERY-CONTRACT): Guard free-pass retrieval, email delivery, ref binding, and partner sync."""
    has_free_pass_route = bool(
        server_routes is not None and server_routes.matches("POST", "/api/v1/free-passes")
    )
    if surface != "ops" and not has_free_pass_route:
        return

    # MAAT-20a: Forbid raw hash-entry UX (e.g. "Email SHA-256" / "64-char hex") in operator forms.
    raw_hash_input_re = re.compile(
        r"<(?:label|input)\b[^>]{0,240}(?:email\s*sha-?256|64-char\s+hex|fpEmailHash)[^>]{0,240}",
        re.IGNORECASE,
    )
    if raw_hash_input_re.search(html):
        _adding_finding(
            findings,
            "MAAT-20",
            "MAAT-20a: Operator form asks for a raw Email SHA-256 / 64-char hex instead of a real type='email' input",
            suggested_fix="Use <input type='email'> and hash/HMAC server-side so operators can email passes directly.",
        )

    # MAAT-20b: When /api/v1/free-passes exists, require reveal + email routes in BOTH server and JS + email input in form.
    if has_free_pass_route and server_routes is not None:
        js_literals: Set[str] = set()
        for _sc, toks in tokenized_scripts:
            for tk, tv, _ in toks:
                if tk == "str":
                    js_literals.add(_unquote_js_string(tv))
        for req_path, desc in (
            ("/api/v1/free-passes/reveal", "pass code retrieval"),
            ("/api/v1/free-passes/email", "direct pass email delivery"),
        ):
            if not server_routes.matches("POST", req_path):
                _adding_finding(
                    findings,
                    "MAAT-20",
                    f"MAAT-20b: Server exposes POST /api/v1/free-passes without POST {req_path} ({desc})",
                    suggested_fix=f"Expose POST {req_path} so operators are never stuck with order IDs only.",
                )
            if not any(req_path in lit for lit in js_literals):
                _adding_finding(
                    findings,
                    "MAAT-20",
                    f"MAAT-20b: Frontend JS does not wire POST {req_path} ({desc})",
                    suggested_fix=f"Wire a button/dialog calling {req_path} in the Issued Free Passes UI.",
                )
        fp_form_m = re.search(
            r"<form\b[^>]*\bid=[\"']freePassForm[\"'][^>]*>([\s\S]*?)</form>",
            html,
            re.IGNORECASE,
        )
        if fp_form_m and not re.search(r"<input\b[^>]*\btype=[\"']email[\"']", fp_form_m.group(1), re.IGNORECASE):
            _adding_finding(
                findings,
                "MAAT-20",
                "MAAT-20b: #freePassForm has no <input type='email'> field for direct pass delivery",
                suggested_fix="Add an optional type='email' field to #freePassForm to send the pass code + ref link.",
            )

    if server_path is None or not server_path.is_file():
        return

    py_files: List[Path] = [server_path]
    sibling_lc = server_path.parent / "lifecycle.py"
    if sibling_lc.is_file():
        py_files.append(sibling_lc)

    for pf in py_files:
        src = pf.read_text("utf-8", errors="replace")
        try:
            tree = ast.parse(src, filename=str(pf))
        except SyntaxError:
            continue

        # MAAT-20c: Every post_json(..., "/vpn/api/ops/partners", payload_dict) must provide top-level partner_id/slug/brand_name/wordmark.
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            fn = node.func
            is_post_json = (isinstance(fn, ast.Attribute) and fn.attr == "post_json")
            if not is_post_json or len(node.args) < 3:
                continue
            route_arg = node.args[1]
            if not (isinstance(route_arg, ast.Constant) and route_arg.value == "/vpn/api/ops/partners"):
                continue
            payload_arg = node.args[2]
            if isinstance(payload_arg, ast.Dict):
                keys = {
                    k.value
                    for k in payload_arg.keys
                    if isinstance(k, ast.Constant) and isinstance(k.value, str)
                }
                missing = [req for req in ("partner_id", "slug", "brand_name", "wordmark") if req not in keys]
                if missing:
                    _adding_finding(
                        findings,
                        "MAAT-20",
                        f"MAAT-20c: {pf.name} POST /vpn/api/ops/partners payload missing top-level keys {missing} (nested partner_record only causes HTTP 400)",
                        suggested_fix="Include top-level partner_id, slug, brand_name, and wordmark in the /vpn/api/ops/partners JSON body.",
                    )

        # MAAT-20d: Verify ref_handle forwarding on issue_free_pass/onboard_partner and code inclusion on email_partner_kit.
        for node in ast.walk(tree):
            if not isinstance(node, ast.FunctionDef):
                continue
            fn_src = ast.get_source_segment(src, node) or ""
            if node.name == "issue_free_pass" and "/vpn/api/ops/entitlement" in fn_src:
                if "ref_handle" not in fn_src:
                    _adding_finding(
                        findings,
                        "MAAT-20",
                        f"MAAT-20d: {pf.name}:issue_free_pass does not forward ref_handle to /vpn/api/ops/entitlement",
                        suggested_fix="Pass ref_handle to /vpn/api/ops/entitlement so the gifted pass owns its referral handle in /earn.",
                    )
                if "send_free_pass_email" not in fn_src and "/api/v1/emails" not in fn_src:
                    _adding_finding(
                        findings,
                        "MAAT-20",
                        f"MAAT-20d: {pf.name}:issue_free_pass does not support direct email delivery on issuance",
                        suggested_fix="Dispatch pass code + ref link via BlindMail when an optional email is supplied.",
                    )
            elif node.name == "onboard_partner" and "issue_free_pass" in fn_src:
                if "ref_handle" not in fn_src:
                    _adding_finding(
                        findings,
                        "MAAT-20",
                        f"MAAT-20d: {pf.name}:onboard_partner mints passes without binding ref_handle",
                        suggested_fix="Include ref_handle in mint_payload inside onboard_partner.",
                    )
            elif node.name == "email_partner_kit" and "_dispatch_kit_email" in fn_src:
                if re.search(r"_dispatch_kit_email\s*\([^)]*,\s*email\s*,\s*\(\s*\)", fn_src):
                    _adding_finding(
                        findings,
                        "MAAT-20",
                        f"MAAT-20d: {pf.name}:email_partner_kit passes empty minted_passes=() so recipients receive order IDs instead of bp1_ pass codes",
                        suggested_fix="Resolve active bp1_ pass codes via /vpn/api/ops/entitlement reveal before calling _dispatch_kit_email.",
                    )


def run_ops_api_e2e(
    server_path: Path,
    live_url: Optional[str] = None,
) -> Dict[str, Any]:
    """MAAT-20 Live/Ephemeral HTTP API End-to-End Prober for Ops Provisioning, Ref-Link, Reveal, Email & Partner Sync."""
    import base64
    import hmac
    import http.server
    import importlib
    import secrets
    import threading
    import urllib.error
    import urllib.request

    checks: List[Dict[str, Any]] = []

    def _rec(name: str, ok: bool, detail: str) -> None:
        checks.append({"check": name, "ok": ok, "detail": detail})

    if live_url:
        base = live_url.rstrip("/")
        for ep, expect in (("/health", (200,)), ("/api/v1/free-passes/reveal", (401, 403)), ("/api/v1/free-passes/email", (401, 403)), ("/api/v1/onboard", (401, 403))):
            req = urllib.request.Request(
                base + ep,
                data=(b"{}" if ep != "/health" else None),
                headers=({"Content-Type": "application/json"} if ep != "/health" else {}),
                method=("GET" if ep == "/health" else "POST"),
            )
            try:
                with urllib.request.urlopen(req, timeout=8) as r:
                    st = r.status
            except urllib.error.HTTPError as exc:
                st = exc.code
            except Exception as exc:
                _rec(f"live:{ep}", False, f"connection error: {exc}")
                continue
            _rec(f"live:{ep}", st in expect, f"HTTP {st} (expected {expect})")
        passed = sum(1 for c in checks if c["ok"])
        return {
            "ok": passed == len(checks) and len(checks) > 0,
            "mode": "live",
            "target": base,
            "passed": passed,
            "total": len(checks),
            "checks": checks,
        }

    pkg_root = server_path.resolve().parent.parent
    pkg_name = server_path.resolve().parent.name
    if str(pkg_root) not in sys.path:
        sys.path.insert(0, str(pkg_root))
    try:
        srv_mod = importlib.import_module(f"{pkg_name}.server")
        col_mod = importlib.import_module(f"{pkg_name}.collectors")
    except Exception as exc:
        return {"ok": False, "mode": "ephemeral", "passed": 0, "total": 1, "checks": [{"check": "import_server", "ok": False, "detail": str(exc)}]}

    vpn_secret = b"maat_e2e_signing_secret_32bytes!"
    mail_key = "maat_e2e_mail_key_01"
    ops_token = "maat_e2e_ops_token_01"
    vpn_orders: Dict[str, Dict[str, Any]] = {}
    vpn_partners: Dict[str, Dict[str, Any]] = {}
    captured_mails: List[Dict[str, Any]] = []

    def _mint_bp1(oid: str, plan: str) -> str:
        mac = hmac.new(vpn_secret, f"{oid}:{plan}".encode("ascii"), hashlib.sha256).hexdigest()
        return f"bp1_{mac}"

    class _StrictUpstreamHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *a: Any) -> None:
            return

        def _reply(self, code: int, obj: Dict[str, Any]) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            if self.path.startswith("/vpn/api/ops/partners"):
                self._reply(200, {"ok": True, "partners": list(vpn_partners.values()), "teams": [], "reps": []})
                return
            if self.path.startswith("/vpn/api/ops/commissions"):
                self._reply(200, {"ok": True, "count": 0, "total_cents": 0, "legs": []})
                return
            self._reply(200, {"ok": True, "status": "ok"})

        def do_POST(self) -> None:  # noqa: N802
            ln = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(ln) if ln > 0 else b"{}"
            body = json.loads(raw.decode("utf-8"))
            if self.path == "/vpn/api/ops/entitlement":
                act = str(body.get("action", "grant"))
                oid = str(body.get("order_id", "")).strip()
                if act == "grant":
                    plan = str(body.get("plan", "monthly"))
                    ref_h = str(body.get("ref_handle", "")).strip().lower()
                    if not ref_h:
                        ref_h = "u_" + hashlib.sha256(oid.encode("ascii")).hexdigest()[:12]
                    vpn_orders[oid] = {
                        "order_id": oid,
                        "plan": plan,
                        "status": "paid",
                        "rail": "operator",
                        "ops_vpn": bool(body.get("ops_vpn", False)),
                        "expires_unix": int(body.get("expires_unix", 0)),
                        "ref_code": ref_h,
                    }
                    bp = _mint_bp1(oid, plan)
                    self._reply(200, {
                        "ok": True, "action": "grant", "order_id": oid, "plan": plan,
                        "blindpass": bp, "ref_code": ref_h,
                        "referral_url": f"https://blindvpn.lol/?ref={ref_h}",
                    })
                    return
                if act == "reveal":
                    ord_rec = vpn_orders.get(oid)
                    if not ord_rec:
                        self._reply(404, {"ok": False, "error": "entitlement_not_found"})
                        return
                    if ord_rec["ops_vpn"]:
                        self._reply(403, {"ok": False, "error": "ops_vpn_pass_cannot_be_revealed"})
                        return
                    if ord_rec["status"] != "paid":
                        self._reply(409, {"ok": False, "error": "pass_not_active"})
                        return
                    req_ref = str(body.get("ref_handle", "")).strip().lower()
                    if req_ref:
                        ord_rec["ref_code"] = req_ref
                    rc = ord_rec["ref_code"]
                    bp = _mint_bp1(oid, ord_rec["plan"])
                    self._reply(200, {
                        "ok": True, "action": "reveal", "order_id": oid, "plan": ord_rec["plan"],
                        "blindpass": bp, "ref_code": rc,
                        "referral_url": f"https://blindvpn.lol/?ref={rc}",
                    })
                    return
                if act == "revoke":
                    if oid in vpn_orders:
                        vpn_orders[oid]["status"] = "revoked"
                    self._reply(200, {"ok": True, "action": "revoke", "order_id": oid, "revoked": True})
                    return
                self._reply(400, {"ok": False, "error": "unsupported_action"})
                return
            if self.path == "/vpn/api/ops/partners":
                for req_k in ("partner_id", "slug", "brand_name", "wordmark"):
                    if not str(body.get(req_k, "")).strip():
                        self._reply(400, {"ok": False, "error": f"invalid_{req_k}"})
                        return
                vpn_partners[str(body["partner_id"])] = dict(body)
                self._reply(200, {"ok": True, "entity": "partner", "partner_id": body["partner_id"]})
                return
            if self.path == "/api/v1/emails":
                if self.headers.get("X-API-Key", "") != mail_key:
                    self._reply(401, {"ok": False, "error": "unauthorized"})
                    return
                to_addr = str(body.get("to", ""))
                if "@" not in to_addr or not str(body.get("text", "")).strip():
                    self._reply(400, {"ok": False, "error": "invalid_to"})
                    return
                captured_mails.append(dict(body))
                self._reply(200, {"ok": True, "id": f"msg_{len(captured_mails)}"})
                return
            self._reply(404, {"ok": False, "error": "not_found"})

    upstream_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _StrictUpstreamHandler)
    up_port = upstream_srv.server_address[1]
    up_thr = threading.Thread(target=upstream_srv.serve_forever, daemon=True)
    up_thr.start()

    ops_srv = None
    with tempfile.TemporaryDirectory(prefix="maat_api_e2e_") as td:
        try:
            up_base = f"http://127.0.0.1:{up_port}"
            specs = {
                "blindvpn": col_mod.ServiceSpec("blindvpn", up_base, "/health", "BlindVPN"),
                "blindmail": col_mod.ServiceSpec("blindmail", up_base, "/health", "BlindMail"),
            }
            local_key = secrets.token_hex(32)
            cfg = srv_mod.OpsConfig(
                host="127.0.0.1",
                port=0,
                data_dir=td,
                local_key=local_key,
                mail_api_key=mail_key,
                upstream_token=ops_token,
            )
            ops_srv = srv_mod.build_server(cfg, specs=specs)
            ops_port = ops_srv.server_address[1]
            ops_thr = threading.Thread(target=ops_srv.serve_forever, daemon=True)
            ops_thr.start()

            def _ops_call(method: str, path: str, payload: Optional[Dict[str, Any]] = None) -> Tuple[int, Dict[str, Any]]:
                raw_b = json.dumps(payload).encode("utf-8") if payload is not None else b""
                hdrs = {"X-Ops-Local-Key": local_key}
                if payload is not None:
                    hdrs["Content-Type"] = "application/json"
                req = urllib.request.Request(
                    f"http://127.0.0.1:{ops_port}{path}",
                    data=(raw_b if method != "GET" else None),
                    headers=hdrs,
                    method=method,
                )
                try:
                    with urllib.request.urlopen(req, timeout=5) as r:
                        return r.status, json.loads(r.read().decode("utf-8"))
                except urllib.error.HTTPError as exc:
                    return exc.code, json.loads(exc.read().decode("utf-8"))

            # 1. Free pass issuance with email + ref_handle
            st1, d1 = _ops_call("POST", "/api/v1/free-passes", {
                "plan": "monthly", "days": 30, "campaign_tag": "maat_e2e",
                "recipient_tag": "jon", "ref_handle": "jon", "email": "jon@example.com",
            })
            code1 = str(d1.get("one_time_code", ""))
            oid1 = str(d1.get("order_id", ""))
            mail1_txt = captured_mails[-1]["text"] if captured_mails else ""
            _st_aud, aud = _ops_call("GET", "/api/v1/audit?limit=50")
            aud_json = json.dumps(aud)
            ok1 = (
                st1 == 200 and bool(d1.get("ok")) and code1.startswith("bp1_")
                and d1.get("ref_code") == "jon"
                and d1.get("referral_url") == "https://blindvpn.lol/?ref=jon"
                and d1.get("email_delivered") is True
                and code1 in mail1_txt and ("https://blindvpn.io/?ref=jon" in mail1_txt or "https://blindvpn.lol/?ref=jon" in mail1_txt)
                and "jon@example.com" not in aud_json and code1 not in aud_json
            )
            _rec("free_pass_issue_and_email", ok1, f"HTTP {st1}, code_ok={code1.startswith('bp1_')}, ref={d1.get('ref_code')}, delivered={d1.get('email_delivered')}")

            # 2. Pull / reveal exact deterministic bp1_ code + ref link for existing order_id
            st2, d2 = _ops_call("POST", "/api/v1/free-passes/reveal", {"order_id": oid1})
            ok2 = (
                st2 == 200 and d2.get("one_time_code") == code1
                and d2.get("referral_url") == "https://blindvpn.lol/?ref=jon"
                and code1 in str(d2.get("share_message", ""))
            )
            _rec("free_pass_reveal", ok2, f"HTTP {st2}, deterministic_match={d2.get('one_time_code') == code1}")

            # 3. Email existing free pass directly
            before_m = len(captured_mails)
            st3, d3 = _ops_call("POST", "/api/v1/free-passes/email", {"order_id": oid1, "email": "jon.alt@example.com"})
            mail3_txt = captured_mails[-1]["text"] if len(captured_mails) > before_m else ""
            ok3 = st3 == 200 and d3.get("email_delivered") is True and code1 in mail3_txt and ("https://blindvpn.io/?ref=jon" in mail3_txt or "https://blindvpn.lol/?ref=jon" in mail3_txt)
            _rec("free_pass_email_existing", ok3, f"HTTP {st3}, delivered={d3.get('email_delivered')}")

            # 4. Counterfactual knockout: revoked pass MUST fail closed (409) on reveal and email
            _st_rk, _d_rk = _ops_call("POST", "/api/v1/free-passes/lifecycle", {"action": "revoke", "order_id": oid1})
            st4a, _d4a = _ops_call("POST", "/api/v1/free-passes/reveal", {"order_id": oid1})
            st4b, _d4b = _ops_call("POST", "/api/v1/free-passes/email", {"order_id": oid1, "email": "jon@example.com"})
            ok4 = st4a == 409 and st4b == 409
            _rec("free_pass_revoke_knockout", ok4, f"reveal_after_revoke=HTTP {st4a}, email_after_revoke=HTTP {st4b}")

            # 5. Partner onboard + PDF + initial email + re-email kit (must include real bp1_ pass code!)
            before_m5 = len(captured_mails)
            st5, d5 = _ops_call("POST", "/api/v1/onboard", {
                "name": "Jon Creator", "referral_handle": "jon_kit",
                "platforms": ["youtube"], "pass_count": 1, "pass_plan": "monthly",
                "commission_bps": 3000, "email": "jon.kit@example.com",
            })
            codes5 = d5.get("one_time_codes") or []
            code5 = str(codes5[0]) if codes5 else ""
            pdf_raw = base64.b64decode(d5.get("pdf_b64", "")).decode("latin1", errors="replace") if d5.get("pdf_b64") else ""
            mail5a = captured_mails[-1]["text"] if len(captured_mails) > before_m5 else ""
            cid5 = str(d5.get("creator_id", ""))
            before_m5b = len(captured_mails)
            st5b, d5b = _ops_call("POST", "/api/v1/onboard/email", {"creator_id": cid5, "email": "jon.resend@example.com"})
            mail5b = captured_mails[-1]["text"] if len(captured_mails) > before_m5b else ""
            ok5 = (
                st5 == 200 and code5.startswith("bp1_")
                and pdf_raw.startswith("%PDF-1.4") and code5 in pdf_raw and ("https://blindvpn.io/?ref=jon_kit" in pdf_raw or "https://blindvpn.lol/?ref=jon_kit" in pdf_raw)
                and d5.get("email_delivered") is True and code5 in mail5a
                and st5b == 200 and d5b.get("email_delivered") is True and code5 in mail5b
            )
            _rec("onboard_pdf_and_reemail_kit", ok5, f"onboard=HTTP {st5}, reemail=HTTP {st5b}, code_in_reemail={code5 in mail5b}")

            # 6. Partner sync schema parity (/vpn/api/ops/partners strictly enforces top-level keys)
            st6, d6 = _ops_call("POST", "/api/v1/partners", {
                "kind": "partner", "partner_id": "p_0123456789abcdef", "slug": "maat-e2e-partner",
                "wordmark": "Maat Partner", "accent_hex": "#10b981", "commission_bps": 3000,
                "payout_rail": "base", "payout_address": "0x" + "ab" * 20,
            })
            ok6 = st6 == 200 and d6.get("upstream_status") == 200 and "p_0123456789abcdef" in vpn_partners
            _rec("partner_sync_schema_parity", ok6, f"HTTP {st6}, upstream_status={d6.get('upstream_status')}")
        finally:
            if ops_srv is not None:
                ops_srv.shutdown()
                ops_srv.server_close()
            upstream_srv.shutdown()
            upstream_srv.server_close()

    passed = sum(1 for c in checks if c["ok"])
    return {
        "ok": passed == len(checks) and len(checks) > 0,
        "mode": "ephemeral",
        "passed": passed,
        "total": len(checks),
        "checks": checks,
    }


def run_self_audit(root_dir: Optional[Path] = None) -> Dict[str, Any]:
    """MAAT-16 (SELF-IMMUNE-AUDIT): Audit Maat runtime, kit, linter, tokens, checker, and forge templates."""
    root = (root_dir or _HERE).resolve()
    findings: List[Dict[str, str]] = []

    # 1. Verify deterministic builds and strict byte budgets
    bundle_specs = [
        ("maat.js", "maat.min.js", build_maat.MAX_BUNDLE_BYTES, False),
        ("maat-kit.js", "maat-kit.min.js", build_maat.MAX_KIT_BYTES, True),
        ("maat-layout-lint.js", "maat-layout-lint.min.js", build_maat.MAX_LINT_BYTES, True),
    ]
    if (root / "maat-store.js").is_file() or hasattr(build_maat, "MAX_STORE_JS_BYTES"):
        bundle_specs.append(("maat-store.js", "maat-store.min.js", getattr(build_maat, "MAX_STORE_JS_BYTES", 6144), True))
    if (root / "maat-akasha.js").is_file() or hasattr(build_maat, "MAX_AKASHA_JS_BYTES"):
        bundle_specs.append(("maat-akasha.js", "maat-akasha.min.js", getattr(build_maat, "MAX_AKASHA_JS_BYTES", 16384), True))
    for src_n, out_n, budget, inc in bundle_specs:
        res = build_maat.build_and_verify(
            src_path=root / src_n,
            out_path=root / out_n,
            check_only=True,
            sync_paths=[],
            require_node=True,
            max_bytes=budget,
            inclusive=inc,
        )
        if not res["ok"]:
            for err in res["errors"]:
                _adding_finding(
                    findings,
                    "MAAT-16",
                    f"Bundle check ({out_n}): {err}",
                    suggested_fix="Run 'python3 build_maat.py --require-node' and ensure size stays within budget.",
                )

    tok_res = build_maat.validate_css_tokens(root / "maat-tokens.css", max_bytes=build_maat.MAX_TOKENS_BYTES)
    if not tok_res["ok"]:
        for err in tok_res["errors"]:
            _adding_finding(
                findings,
                "MAAT-16",
                f"Tokens check: {err}",
                suggested_fix="Keep maat-tokens.css 100% ASCII, balanced braces, and <= 4096 bytes.",
            )

    if (root / "maat-storefront.css").is_file() or hasattr(build_maat, "MAX_STOREFRONT_CSS_BYTES"):
        st_css_res = build_maat.validate_css_tokens(
            root / "maat-storefront.css",
            max_bytes=getattr(build_maat, "MAX_STOREFRONT_CSS_BYTES", 4096),
        )
        if not st_css_res["ok"]:
            for err in st_css_res["errors"]:
                _adding_finding(
                    findings,
                    "MAAT-16",
                    f"Storefront CSS check: {err}",
                    suggested_fix="Keep maat-storefront.css 100% ASCII, balanced braces, and <= 4096 bytes.",
                )

    # 2. Audit Maat's own Python/JS/CSS sources for ASCII, dot-clamp, XSS sinks, vendor hexes, and CDN URLs
    self_files = [
        "maat.js", "maat-kit.js", "maat-layout-lint.js", "maat-tokens.css",
        "build_maat.py", "maat_check.py",
    ]
    for extra_asset in ("maat-store.js", "maat-storefront.css", "maat-akasha.js"):
        if (root / extra_asset).is_file():
            self_files.append(extra_asset)
    for extra_py in ("maat_forge.py", "maat_mirror.py", "maat_native_gen.py"):
        if (root / extra_py).is_file():
            self_files.append(extra_py)

    e2e_dir = root / "maat_e2e"
    if e2e_dir.is_dir():
        for ep in sorted(e2e_dir.glob("*.py")):
            if ep.is_file():
                self_files.append(f"maat_e2e/{ep.name}")
    proofs_dir = root / "proofs"
    if proofs_dir.is_dir():
        for lp in sorted(proofs_dir.glob("*.lean")):
            if lp.is_file():
                self_files.append(f"proofs/{lp.name}")

    checked_files: List[str] = []
    for rel in self_files:
        fp = root / rel
        if not fp.is_file():
            _adding_finding(findings, "MAAT-16", f"Missing core Maat file: {rel}", suggested_fix=f"Restore {rel}.")
            continue
        checked_files.append(rel)
        raw = fp.read_bytes()
        if rel.startswith("maat_e2e/") and len(raw) >= 40960:
            _adding_finding(
                findings,
                "MAAT-16",
                f"{rel}: {len(raw)} bytes exceeds 40960-byte (40 KiB) module ceiling",
                suggested_fix=f"Split or trim {rel} strictly below 40960 bytes.",
            )
        non_ascii = sum(1 for b in raw if b > 0x7F)
        if non_ascii > 0:
            _adding_finding(findings, "MAAT-16", f"{rel}: contains {non_ascii} non-ASCII byte(s)", suggested_fix=f"Convert {rel} to 100% 7-bit ASCII.")
        text = raw.decode("utf-8", errors="replace")
        if _CLAMP_RE.search(text):
            _adding_finding(findings, "MAAT-16", f"{rel}: contains forbidden dot-clamp call", suggested_fix=f"Replace dot-clamp in {rel} with Math.min/Math.max.")
        low = text.lower()
        for needle in (_SINK_INNER_HTML, _SINK_OUTER_HTML, _SINK_INSERT_ADJ_HTML, _SINK_DOC_WRITE, _SINK_DOC_WRITELN):
            if needle.lower() in low:
                _adding_finding(findings, "MAAT-16", f"{rel}: contains raw forbidden sink literal ({needle})", suggested_fix=f"Remove or dynamically construct sink reference in {rel}.")
        if any(hx in low for hx in _VENDOR_HEX_COMBO) or _VENDOR_TRIANGLE_PATH in re.sub(r"\s+", " ", low):
            _adding_finding(findings, "MAAT-16", f"{rel}: contains raw vendor trademark hex/path literal", suggested_fix=f"Hex-decode or remove vendor trademark pattern in {rel}.")
        if rel.endswith((".js", ".css")) and _EXTERNAL_CDN_RE.search(text):
            _adding_finding(findings, "MAAT-16", f"{rel}: contains external CDN/font URL", suggested_fix=f"Remove external CDN URL from {rel}.")
        if rel.endswith(".lean"):
            for bad_kw in ("sorry", "sorryAx", "admit", "axiom", "native_decide", "ofReduceBool", "ofReduceNat"):
                if re.search(rf"\b{bad_kw}\b", text):
                    _adding_finding(
                        findings,
                        "MAAT-16",
                        f"{rel}: contains forbidden Lean proof shortcut '{bad_kw}'",
                        suggested_fix=f"Replace '{bad_kw}' in {rel} with a constructive Init-only proof.",
                    )

    # 3. Synthesize and self-lint every maat_forge archetype when maat_forge.py is present
    forged_archetypes: List[str] = []
    if (root / "maat_forge.py").is_file():
        import maat_forge  # noqa: E402
        with tempfile.TemporaryDirectory(prefix="maat_self_") as td:
            for arch in maat_forge.ARCHETYPES:
                out_dir = Path(td) / arch
                spec = {
                    "name": f"Self Audit {arch}",
                    "archetype": arch,
                    "brandColor": "#38bdf8",
                    "e2ee": True,
                    "tactileMobile": True,
                }
                maat_forge.forge_app(spec, out_dir)
                rep = check_app(
                    ui_path=out_dir / "index.html",
                    server_path=None,
                    surface="storefront" if arch == "storefront" else "app",
                    maat_path=out_dir / "maat.min.js",
                    rule_prefix="MAAT",
                )
                forged_archetypes.append(arch)
                if not rep["ok"]:
                    for sub_f in rep["findings"]:
                        _adding_finding(
                            findings,
                            "MAAT-16",
                            f"Forge template '{arch}' failed [{sub_f['rule']}]: {sub_f['detail']}",
                            suggested_fix=sub_f.get("suggested_fix") or f"Fix {arch} template in maat_forge.py.",
                        )

    by_rule: Dict[str, int] = {}
    for f in findings:
        by_rule[f["rule"]] = by_rule.get(f["rule"], 0) + 1
    return {
        "ok": len(findings) == 0,
        "mode": "self",
        "root": str(root),
        "checked_files": checked_files,
        "forged_archetypes": forged_archetypes,
        "findings_count": len(findings),
        "by_rule": by_rule,
        "findings": findings,
    }


def _expand_upstream_paths(raw_paths: Optional[Sequence[Path]]) -> List[Path]:
    exts = {".py", ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx", ".rs", ".go"}
    skip_dirs = {"__pycache__", ".git", "node_modules", "target", "tests"}
    out: List[Path] = []
    seen: Set[Path] = set()
    for raw_p in raw_paths or ():
        p = Path(raw_p)
        if p.is_file():
            rp = p.resolve()
            if rp not in seen:
                seen.add(rp)
                out.append(rp)
        elif p.is_dir():
            for cand in sorted(p.rglob("*")):
                if any(part in skip_dirs for part in cand.parts):
                    continue
                if cand.is_file() and cand.suffix.lower() in exts:
                    rc = cand.resolve()
                    if rc not in seen:
                        seen.add(rc)
                        out.append(rc)
    return out


def _run_maat_e2e_rules(
    html: str,
    ui_path: Path,
    surface: str,
    js_files: Sequence[Tuple[str, str]],
    local_js_paths: Sequence[Path],
    server_path: Optional[Path],
    sso_server_path: Optional[Path],
    upstream_paths: Optional[Sequence[Path]],
    findings: List[Dict[str, str]],
    consumer_paths: Optional[Sequence[Path]] = None,
    adapter_paths: Optional[Sequence[Path]] = None,
    contract_path: Optional[Path] = None,
) -> None:
    from maat_e2e.contract_ir import (  # noqa: E402
        check_maat_28,
        discover_contract_spec,
        load_contract_spec,
        merge_contract_specs,
    )
    from maat_e2e.race_money_a11y import check_maat_25, check_maat_26, check_maat_27  # noqa: E402
    from maat_e2e.taint_lifecycle import check_maat_22, check_maat_23  # noqa: E402
    from maat_e2e.wire_parity import check_maat_21  # noqa: E402

    srv_files: List[Path] = []
    if server_path is not None and server_path.is_file():
        srv_files.append(server_path)
        sibling_lc = server_path.parent / "lifecycle.py"
        if sibling_lc.is_file() and sibling_lc not in srv_files:
            srv_files.append(sibling_lc)
    ups_files = _expand_upstream_paths(upstream_paths)
    if sso_server_path is not None and sso_server_path.is_file():
        sso_res = sso_server_path.resolve()
        if sso_res not in srv_files and sso_res not in ups_files:
            ups_files.append(sso_res)
    ext_js_files: List[Tuple[str, str]] = [
        (str(p), p.read_text("utf-8", errors="replace"))
        for p in local_js_paths
        if p.is_file()
    ]
    code_files = list(srv_files) + [p for p in local_js_paths if p.is_file()] + [
        p for p in ups_files if p not in srv_files
    ]
    f21 = check_maat_21(js_files, srv_files, ups_files)
    if surface != "mail" and sso_server_path is None:
        sso_paths = {p for _m, p in _CANONICAL_SSO_ROUTES}
        f21 = [
            item for item in f21
            if not (item.get("subrule") == "MAAT-21d" and any(sp in item.get("detail", "") for sp in sso_paths))
        ]
    findings.extend(f21)
    findings.extend(check_maat_22(html, js_files, srv_files))
    findings.extend(check_maat_23(js_files, srv_files))
    findings.extend(check_maat_25(html, ext_js_files, srv_files))
    if code_files:
        findings.extend(check_maat_26(code_files))
    findings.extend(check_maat_27(html, js_files))
    cons_files = _expand_upstream_paths(consumer_paths)
    adap_files = _expand_upstream_paths(adapter_paths)
    ext_spec = merge_contract_specs(
        discover_contract_spec(ui_path),
        load_contract_spec(contract_path) if contract_path is not None else None,
    )
    findings.extend(check_maat_28(
        html,
        str(ui_path),
        ext_js_files or js_files,
        srv_files + ups_files,
        consumer_files=cons_files,
        adapter_files=adap_files,
        contract_spec=ext_spec,
    ))


def check_app(
    ui_path: Path,
    server_path: Optional[Path] = None,
    surface: str = "app",
    html_var: Optional[str] = None,
    maat_path: Optional[Path] = None,
    sso_server_path: Optional[Path] = None,
    rule_prefix: str = "MAAT",
    upstream_paths: Optional[Sequence[Path]] = None,
    consumer_paths: Optional[Sequence[Path]] = None,
    adapter_paths: Optional[Sequence[Path]] = None,
    contract_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Run all active MAAT-01..MAAT-28 rules and return a structured report."""
    findings: List[Dict[str, str]] = []

    html, html_err = extract_html_from_ui(ui_path, html_var=html_var)
    if html_err or html is None:
        _adding_finding(findings, "MAAT-00", html_err or "Failed to extract HTML")
        return {
            "ok": False,
            "surface": surface,
            "ui": str(ui_path),
            "server": str(server_path) if server_path is not None else None,
            "findings_count": len(findings),
            "by_rule": {findings[0]["rule"]: len(findings)},
            "findings": findings,
        }

    scripts = extract_scripts(html)
    dom = _DomInspector()
    dom.feed(html)
    dom.close()

    # Load local non-vendor <script src="./..."> files and recursively follow
    # static local ES module imports (import ... from "./...") so multi-module
    # strict-CSP apps are fully audited across MAAT-01..MAAT-18.
    base_dir = ui_path.resolve().parent
    local_js_paths: List[Path] = []
    local_js_seen: set = set()
    js_queue: List[Tuple[Path, str]] = []
    es_import_re = re.compile(
        r"""\b(?:import|export)\s+(?:type\s+)?(?:[\s\S]{0,600}?\bfrom\s*)?["'](\.[^"']+\.(?:m?js))["']"""
    )

    def _enqueue_js(parent_dir: Path, raw_ref: str) -> None:
        clean_ref = raw_ref.split("?", 1)[0].split("#", 1)[0]
        if Path(clean_ref).name.lower() in _VENDOR_JS_BASENAMES:
            return
        if clean_ref.startswith("./") or clean_ref.startswith("../"):
            cand = (parent_dir / clean_ref).resolve()
            if not cand.is_file():
                rel_name = clean_ref.lstrip("./")
                static_cand = (parent_dir / "static" / rel_name).resolve()
                if static_cand.is_file():
                    cand = static_cand
        else:
            cand = (parent_dir / clean_ref.lstrip("/")).resolve()
            if not cand.is_file():
                cand = (parent_dir / clean_ref).resolve()
            if not cand.is_file() and clean_ref.startswith("/"):
                trimmed = clean_ref.lstrip("/")
                if "/" in trimmed:
                    stripped = trimmed.split("/", 1)[1]
                    for trial in (
                        (parent_dir / stripped).resolve(),
                        (parent_dir.parent / stripped).resolve(),
                    ):
                        if trial.is_file():
                            cand = trial
                            break
        if not cand.is_file():
            return
        try:
            cand.relative_to(base_dir)
        except ValueError:
            return
        if cand not in local_js_seen and len(local_js_seen) < 64:
            local_js_seen.add(cand)
            js_queue.append((cand, raw_ref))

    for src_ref in dom.local_script_srcs:
        _enqueue_js(base_dir, src_ref)

    next_idx = len(scripts)
    q_idx = 0
    while q_idx < len(js_queue):
        js_p, src_ref = js_queue[q_idx]
        q_idx += 1
        js_body = js_p.read_text("utf-8", errors="replace")
        local_js_paths.append(js_p)
        scripts.append({
            "index": next_idx,
            "attrs": f'src="{src_ref}"',
            "body": js_body,
            "line": 1,
            "is_js": True,
            "label": js_p.name,
            "path": str(js_p),
        })
        next_idx += 1
        for imp_m in es_import_re.finditer(js_body):
            _enqueue_js(js_p.parent, imp_m.group(1))

    tokenized_scripts: List[Tuple[Dict[str, Any], List[Tuple[str, str, bool]]]] = []
    for sc in scripts:
        if not sc["is_js"] or not sc["body"].strip():
            continue
        try:
            toks = build_maat.tokenize_js(sc["body"])
        except ValueError as exc:
            lbl = sc.get("label") or f"script[{sc['index']}]@L{sc['line']}"
            _adding_finding(findings, "MAAT-03", f"{lbl}: JS tokenization error: {exc}")
            toks = []
        tokenized_scripts.append((sc, toks))

    server_routes: Optional[_ServerRouteSet] = None
    if server_path is not None:
        server_routes, srv_err = extract_server_routes(server_path)
        if srv_err or server_routes is None:
            _adding_finding(findings, "MAAT-05", srv_err or "Failed to parse server routes")
            server_routes = _ServerRouteSet()

    sso_routes: Optional[_ServerRouteSet] = None
    if sso_server_path is not None:
        sso_routes, sso_err = extract_server_routes(sso_server_path)
        if sso_err:
            _adding_finding(findings, "MAAT-05", sso_err)

    css_chunks, css_files = _load_local_css_chunks(html, ui_path)

    _check_maat_01(html, dom, tokenized_scripts, findings)
    _check_maat_02(tokenized_scripts, findings)
    _check_maat_03(scripts, maat_path, findings)
    _check_maat_04(dom, tokenized_scripts, findings)
    if server_routes is not None:
        _check_maat_05(tokenized_scripts, server_routes, surface, sso_routes, findings)
    _check_maat_06(dom, tokenized_scripts, findings)

    ascii_targets: List[Tuple[str, Path]] = [("ui", ui_path)]
    if server_path is not None:
        ascii_targets.append(("server", server_path))
    if maat_path is not None:
        ascii_targets.append(("maat", maat_path))
    for jp in local_js_paths:
        ascii_targets.append(("script", jp))
    for cp in css_files:
        ascii_targets.append(("style", cp))
    _check_maat_07(ascii_targets, findings)

    _check_maat_08(surface, html, dom, tokenized_scripts, findings)
    _check_maat_09(maat_path, ui_path, server_path, findings)
    if server_path is not None:
        _check_maat_10(server_path, scripts, findings)
    _check_maat_11(html, ui_path, tokenized_scripts, findings)

    # New Maat anti-bad-code rules (MAAT-12 .. MAAT-15)
    _check_maat_12(dom, tokenized_scripts, findings)
    combined_texts: List[Tuple[str, str]] = [("html", html)]
    for i, c in enumerate(css_chunks):
        combined_texts.append((f"css[{i}]", c))
    for sc, _ in tokenized_scripts:
        combined_texts.append((sc.get("label") or f"script[{sc['index']}]", sc["body"]))
    _check_maat_13(combined_texts, findings)
    _check_maat_14(dom, css_chunks, findings, scripts=scripts, surface=surface)
    _check_maat_15(dom, css_chunks, tokenized_scripts, findings)
    _check_maat_17(html, tokenized_scripts, surface, findings)
    _check_maat_18(css_chunks, findings)
    _check_maat_19(html, css_chunks, tokenized_scripts, surface, findings)
    _check_maat_20(html, dom, tokenized_scripts, server_path, server_routes, surface, findings)

    js_files_for_e2e: List[Tuple[str, str]] = [
        (sc.get("path") or sc.get("label") or f"{ui_path.name}#script[{sc['index']}]", sc["body"])
        for sc, _ in tokenized_scripts
    ]
    _run_maat_e2e_rules(
        html,
        ui_path,
        surface,
        js_files_for_e2e,
        local_js_paths,
        server_path,
        sso_server_path,
        upstream_paths,
        findings,
        consumer_paths=consumer_paths,
        adapter_paths=adapter_paths,
        contract_path=contract_path,
    )
    from maat_e2e.ontology_spec import rule_to_platonic_axis, summarize_platonic_shape

    if rule_prefix != "MAAT":
        for f in findings:
            if f.get("rule", "").startswith("MAAT-"):
                f["rule"] = rule_prefix + f["rule"][4:]

    by_rule: Dict[str, int] = {}
    for f in findings:
        f["shape_axis"] = rule_to_platonic_axis(f.get("rule", ""), f.get("subrule", ""))
        by_rule[f["rule"]] = by_rule.get(f["rule"], 0) + 1

    return {
        "ok": len(findings) == 0,
        "surface": surface,
        "ui": str(ui_path),
        "server": str(server_path) if server_path is not None else None,
        "scripts_count": len(scripts),
        "controls_count": len(dom.controls),
        "local_files": [str(p.resolve()) for p in local_js_paths + css_files],
        "findings_count": len(findings),
        "by_rule": by_rule,
        "platonic_shape": summarize_platonic_shape(findings),
        "findings": findings,
    }


def _git_repo_root(start_path: Path) -> Path:
    import subprocess

    base = start_path if start_path.is_dir() else start_path.parent
    proc = subprocess.run(
        ["git", "-C", str(base), "rev-parse", "--show-toplevel"],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    if proc.returncode == 0 and proc.stdout.strip():
        return Path(proc.stdout.strip()).resolve()
    return base.resolve()


def _filter_report_for_diff(
    report: Dict[str, Any],
    changed_paths: Sequence[Path],
    ui_path: Optional[Path],
    server_path: Optional[Path],
    upstream_paths: Sequence[Path],
) -> None:
    changed_set = {p.resolve() for p in changed_paths}
    watched: Set[Path] = set()
    if ui_path is not None:
        watched.add(ui_path.resolve())
    if server_path is not None:
        watched.add(server_path.resolve())
    for raw_lp in report.get("local_files", []):
        watched.add(Path(raw_lp).resolve())
    for up in _expand_upstream_paths(upstream_paths):
        watched.add(up.resolve())
    ui_changed = ui_path is not None and ui_path.resolve() in changed_set
    if not (watched & changed_set):
        report["findings"] = []
        report["diff_skipped"] = True
    else:
        kept: List[Dict[str, str]] = []
        for f in report.get("findings", []):
            raw_f = str(f.get("file", "") or "").strip()
            if not raw_f:
                if ui_changed:
                    kept.append(f)
                continue
            cand = Path(raw_f)
            if cand.is_absolute():
                in_diff = cand.resolve() in changed_set
            else:
                in_diff = any(p.name == cand.name or str(p).endswith("/" + raw_f) for p in changed_set)
            if in_diff:
                kept.append(f)
        report["findings"] = kept
        report["diff_skipped"] = False
    report["diff_changed_files"] = [str(p) for p in changed_paths]
    by_rule: Dict[str, int] = {}
    for f in report["findings"]:
        by_rule[f["rule"]] = by_rule.get(f["rule"], 0) + 1
    report["by_rule"] = by_rule
    report["findings_count"] = len(report["findings"])
    report["ok"] = report["findings_count"] == 0


def main(argv: Optional[List[str]] = None, default_rule_prefix: str = "MAAT") -> int:
    from maat_e2e.contract_runner import load_e2e_spec, run_e2e_contract  # noqa: E402
    from maat_e2e.sarif_cli import (  # noqa: E402
        apply_safe_fixes,
        build_receipt,
        findings_to_sarif,
        list_git_changed_files,
    )

    parser = argparse.ArgumentParser(description="Maat static validator & API E2E prober (MAAT-01..MAAT-27)")
    parser.add_argument("--self", dest="self_audit", action="store_true", help="Run MAAT-16 self-immune audit on Maat itself")
    parser.add_argument("--ui", default=None, help="Path to UI .py or .html file")
    parser.add_argument("--server", default=None, help="Optional path to server .py file for route/header parity")
    parser.add_argument(
        "--surface",
        default="app",
        choices=["app", "workspace", "studio", "openapi", "mail", "sign", "social", "finance", "developers", "live", "call", "vpn", "storefront", "ops"],
        help="Target app surface (default: app)",
    )
    parser.add_argument("--html-var", default=None, help="Python variable holding HTML (default: INDEX_HTML then INDEX_HTML_TEMPLATE then APP_HTML)")
    parser.add_argument("--maat", dest="maat", default=None, help="Path to maat.min.js bundle")
    parser.add_argument("--sso-server", default=None, help="Optional mail server.py for cross-surface SSO route parity")
    parser.add_argument("--upstream", action="append", default=[], help="Optional upstream file or directory for MAAT-21/MAAT-26/MAAT-28 parity")
    parser.add_argument("--consumer", action="append", default=[], help="Optional consumer UI/API file or directory for MAAT-28 producer->consumer closure")
    parser.add_argument("--adapter", action="append", default=[], help="Optional drop-in adapter file or directory for MAAT-28d contract audit")
    parser.add_argument("--contract", default=None, help="Optional client maat.contract.json spec routed into ContractIR (auto-discovers sibling maat.contract.json)")
    parser.add_argument("--api-e2e", action="store_true", help="Run MAAT-20 real HTTP API E2E contract & counterfactual checks")
    parser.add_argument("--api-e2e-url", default=None, help="Optional live base URL for --api-e2e or --e2e-spec probe")
    parser.add_argument("--consumer-url", default="", help="Optional consumer base URL for cross-app --e2e-spec steps (target='consumer')")
    parser.add_argument("--api-e2e-token", default=os.environ.get("MAAT_E2E_TOKEN", ""), help="Optional auth token header value for --e2e-spec")
    parser.add_argument("--e2e-spec", default=None, help="Path to declarative maat.e2e.json spec")
    parser.add_argument("--spec-pipeline", action="store_true", help="Explicitly force MAAT-29 spec pipeline (already automatic whenever --ui is passed)")
    parser.add_argument("--emit-spec", default=None, help="Write auto-generated canonical spec sheet to path")
    parser.add_argument("--live", default="", help="Unified live URL probe: checks 1440x900 geometry, SVG/topbar blowups, broken imgs, JS/HTTP errors, Akasha singleton conservation, and auto-escalates to 2-peer WebRTC when <video>+join is detected")
    parser.add_argument("--chrome-url", default="", help="Alias for --live (unified live Chrome probe)")
    parser.add_argument("--chrome-rtc-url", default="", help="Alias for --live forcing 2-peer isolated Chrome WebRTC verification")
    parser.add_argument("--ext", action="append", default=[], help="Optional custom middleware extension (module:func)")
    parser.add_argument("--service", action="append", default=[], help="Service file or directory for MAAT-30 cross-service side-effect, derivation-domain & timeout IR")
    parser.add_argument("--mesh-fuzz", default=None, help="Optional declarative JSON spec for MAAT-30e SplitMix64 side-effect & latency-jitter fuzzing")
    parser.add_argument("--mesh-seed", type=int, default=0x4D41415433300001, help="Deterministic SplitMix64 seed for --mesh-fuzz")
    parser.add_argument("--mesh-rounds", type=int, default=4, help="Number of randomized rounds for --mesh-fuzz")
    parser.add_argument("--knockouts", action="store_true", help="Enable 5-way counterfactual knockouts for --e2e-spec")
    parser.add_argument("--sarif", action="store_true", help="Emit SARIF 2.1.0 JSON report on stdout")
    parser.add_argument("--receipt", default=None, help="Write deterministic SHA-256 receipt JSON to path")
    parser.add_argument("--diff", default=None, help="Scope static checks or --fix to git-changed files vs <ref>")
    parser.add_argument("--fix", action="store_true", help="Apply deterministic safe codemods before validating")
    parser.add_argument("--fix-dry-run", action="store_true", help="Preview --fix codemods without writing files")
    parser.add_argument("--json", action="store_true", help="Emit JSON report")
    args = parser.parse_args(argv)

    if args.self_audit:
        report = run_self_audit()
        if args.receipt:
            rcpt = build_receipt(report)
            rp = Path(args.receipt)
            rp.parent.mkdir(parents=True, exist_ok=True)
            rp.write_text(json.dumps(rcpt, indent=2) + "\n", encoding="utf-8")
            report["receipt_sha256"] = rcpt["receipt_sha256"]
        if args.sarif:
            print(json.dumps(findings_to_sarif(report), indent=2))
        elif args.json:
            print(json.dumps(report, indent=2))
        else:
            if report["ok"]:
                print(
                    f"OK [MAAT-16 self-immune]: 0 findings "
                    f"(files={len(report['checked_files'])}, archetypes={len(report['forged_archetypes'])})"
                )
            else:
                print(f"FAIL [MAAT-16 self-immune]: {report['findings_count']} finding(s)", file=sys.stderr)
                for item in report["findings"]:
                    print(f"  [{item['rule']}] {item['detail']}", file=sys.stderr)
                    if item.get("suggested_fix"):
                        print(f"    Fix: {item['suggested_fix']}", file=sys.stderr)
        return 0 if report["ok"] else 1

    if not args.ui and not args.e2e_spec and not args.diff and not args.fix and not args.fix_dry_run and not args.service and not args.mesh_fuzz:
        parser.error("--ui is required unless --self, --e2e-spec, --diff, --fix, --service, or --mesh-fuzz is specified")

    changed_paths: Optional[List[Path]] = None
    if args.diff is not None:
        anchor = Path(args.ui).resolve() if args.ui else Path.cwd()
        changed_paths = list_git_changed_files(_git_repo_root(anchor), base_ref=args.diff)

    fix_report: Optional[Dict[str, Any]] = None
    if args.fix or args.fix_dry_run:
        fix_targets: List[Path] = []
        if changed_paths is not None:
            fix_targets.extend(changed_paths)
        else:
            if args.ui:
                fix_targets.append(Path(args.ui))
            if args.server:
                fix_targets.append(Path(args.server))
        fix_report = apply_safe_fixes(fix_targets, dry_run=bool(args.fix_dry_run))

    upstream_paths = [Path(u) for u in (args.upstream or [])]
    consumer_paths = [Path(c) for c in (args.consumer or [])]
    adapter_paths = [Path(a) for a in (args.adapter or [])]
    if args.ui:
        report = check_app(
            ui_path=Path(args.ui),
            server_path=Path(args.server) if args.server else None,
            surface=args.surface,
            html_var=args.html_var,
            maat_path=Path(args.maat) if args.maat else None,
            sso_server_path=Path(args.sso_server) if args.sso_server else None,
            rule_prefix=default_rule_prefix,
            upstream_paths=upstream_paths,
            consumer_paths=consumer_paths,
            adapter_paths=adapter_paths,
            contract_path=Path(args.contract) if args.contract else None,
        )
        if changed_paths is not None:
            _filter_report_for_diff(
                report,
                changed_paths,
                Path(args.ui),
                Path(args.server) if args.server else None,
                upstream_paths,
            )
    else:
        report = {
            "ok": True,
            "surface": args.surface,
            "ui": None,
            "server": args.server,
            "scripts_count": 0,
            "controls_count": 0,
            "findings_count": 0,
            "by_rule": {},
            "findings": [],
        }
        if changed_paths is not None:
            report["diff_changed_files"] = [str(p) for p in changed_paths]

    if fix_report is not None:
        report["fix"] = fix_report

    api_e2e_report: Optional[Dict[str, Any]] = None
    if args.api_e2e:
        if not args.server and not args.api_e2e_url:
            parser.error("--api-e2e requires --server or --api-e2e-url")
        api_e2e_report = run_ops_api_e2e(
            Path(args.server) if args.server else Path(args.ui),
            live_url=args.api_e2e_url,
        )
        report["api_e2e"] = api_e2e_report
        if not api_e2e_report["ok"]:
            report["ok"] = False
            for chk in api_e2e_report.get("checks", []):
                if not chk.get("ok"):
                    report["findings"].append({
                        "rule": "MAAT-20-E2E",
                        "detail": f"{chk['check']}: {chk['detail']}",
                    })
            report["findings_count"] = len(report["findings"])
            report["by_rule"]["MAAT-20-E2E"] = sum(
                1 for f in report["findings"] if f.get("rule") == "MAAT-20-E2E"
            )

    if args.ui:
        from maat_e2e.spec_pipeline import MaatSpecPipeline, load_extension_middleware  # noqa: E402

        sp_ui = Path(args.ui)
        sp_html_override = None
        if sp_ui.suffix.lower() in (".py", ".rs") or args.html_var:
            sp_html_override, _ = extract_html_from_ui(sp_ui, html_var=args.html_var)
        live_url = args.live or args.chrome_url or ""
        pipeline = MaatSpecPipeline.from_files(
            sp_ui,
            server_path=Path(args.server) if args.server else None,
            surface=args.surface,
            chrome_url=live_url,
            chrome_rtc_url=args.chrome_rtc_url or "",
            html_override=sp_html_override,
        ).with_default_laws()
        for ext_spec in args.ext or []:
            pipeline = pipeline.use(load_extension_middleware(ext_spec))
        s_rep = pipeline.verify()
        report["spec_pipeline"] = {
            "ok": s_rep["ok"],
            "spec_sha256": s_rep["spec_sha256"],
            "middlewares_count": s_rep["middlewares_count"],
            "nodes_audited": s_rep["nodes_audited"],
            "auto_e2e_steps": s_rep["auto_e2e_steps"],
        }
        if args.emit_spec:
            sp = Path(args.emit_spec)
            sp.parent.mkdir(parents=True, exist_ok=True)
            sp.write_text(s_rep["spec_text"] + "\n", encoding="utf-8")
            report["spec_pipeline"]["spec_path"] = str(sp)
        if not s_rep["ok"]:
            report["ok"] = False
            report["findings"].extend(s_rep["findings"])
            report["findings_count"] = len(report["findings"])
            report["by_rule"]["MAAT-29"] = sum(
                1 for f in report["findings"] if f.get("rule") == "MAAT-29"
            )

    if args.service or args.mesh_fuzz:
        from maat_e2e.service_mesh_fuzz import check_service_mesh  # noqa: E402

        svc_paths = [Path(s) for s in (args.service or [])]
        if args.ui and Path(args.ui) not in svc_paths:
            svc_paths.append(Path(args.ui))
        fuzz_spec_obj = None
        if args.mesh_fuzz:
            fuzz_spec_obj = json.loads(Path(args.mesh_fuzz).read_text("utf-8"))
        m_rep = check_service_mesh(
            svc_paths,
            fuzz_spec=fuzz_spec_obj,
            seed=args.mesh_seed,
            rounds=args.mesh_rounds,
        )
        report["service_mesh"] = {
            "ok": m_rep["ok"],
            "services": m_rep["services"],
            "derivations_count": m_rep["derivations_count"],
            "timeouts_count": m_rep["timeouts_count"],
            "side_effects_count": m_rep["side_effects_count"],
            "declarations_count": m_rep["declarations_count"],
            "fuzz_ok": None if m_rep["fuzz"] is None else m_rep["fuzz"]["ok"],
        }
        if not m_rep["ok"]:
            report["ok"] = False
            report["findings"].extend(m_rep["findings"])
            report["findings_count"] = len(report["findings"])
            report["by_rule"]["MAAT-30"] = sum(
                1 for f in report["findings"] if f.get("rule") == "MAAT-30"
            )

    if args.e2e_spec:
        try:
            spec_obj = load_e2e_spec(Path(args.e2e_spec))
        except Exception as exc:
            report["ok"] = False
            report["e2e_spec"] = {"ok": False, "spec": args.e2e_spec, "error": str(exc)}
            report["findings"].append({
                "rule": "MAAT-E2E",
                "subrule": "spec_validation",
                "detail": f"Invalid E2E spec {args.e2e_spec}: {exc}",
                "suggested_fix": "Fix declarative maat.e2e.json schema and template references.",
                "file": args.e2e_spec,
                "line": "1",
            })
            report["findings_count"] = len(report["findings"])
            report["by_rule"]["MAAT-E2E"] = report["by_rule"].get("MAAT-E2E", 0) + 1
        else:
            report["e2e_spec"] = {
                "ok": True,
                "spec": args.e2e_spec,
                "name": spec_obj["name"],
                "version": spec_obj["version"],
                "steps": len(spec_obj["steps"]),
                "knockouts": sorted((spec_obj.get("knockouts") or {}).keys()),
            }
            if args.api_e2e_url:
                e2e_rep = run_e2e_contract(
                    spec_obj,
                    args.api_e2e_url,
                    auth_token=args.api_e2e_token,
                    run_knockouts=bool(args.knockouts),
                    consumer_url=args.consumer_url,
                )
                report["e2e"] = e2e_rep
                if not e2e_rep["ok"]:
                    report["ok"] = False
                    report["findings"].extend(e2e_rep.get("findings") or [])
                    report["findings_count"] = len(report["findings"])
                    report["by_rule"]["MAAT-E2E"] = sum(
                        1 for f in report["findings"] if f.get("rule") == "MAAT-E2E"
                    )

    if args.receipt:
        rcpt = build_receipt(report)
        rp = Path(args.receipt)
        rp.parent.mkdir(parents=True, exist_ok=True)
        rp.write_text(json.dumps(rcpt, indent=2) + "\n", encoding="utf-8")
        report["receipt_sha256"] = rcpt["receipt_sha256"]

    if args.sarif:
        print(json.dumps(findings_to_sarif(report), indent=2))
    elif args.json:
        print(json.dumps(report, indent=2))
    else:
        if report["ok"]:
            e2e_note = (
                f", api_e2e={api_e2e_report['passed']}/{api_e2e_report['total']}"
                if api_e2e_report is not None
                else ""
            )
            fix_note = (
                f", fixed={fix_report['changes_count']}"
                if fix_report is not None
                else ""
            )
            print(
                f"OK [{report['surface']}]: 0 findings "
                f"(scripts={report['scripts_count']}, controls={report['controls_count']}{e2e_note}{fix_note})"
            )
        else:
            print(
                f"FAIL [{report['surface']}]: {report['findings_count']} finding(s) "
                f"({report['by_rule']})",
                file=sys.stderr,
            )
            for item in report["findings"]:
                loc = f" ({item['file']}:{item['line']})" if item.get("file") else ""
                print(f"  [{item['rule']}]{loc} {item['detail']}", file=sys.stderr)
                if item.get("suggested_fix"):
                    print(f"    Fix: {item['suggested_fix']}", file=sys.stderr)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
