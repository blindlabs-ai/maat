#!/usr/bin/env python3
"""
Maat Static Rules MAAT-25, MAAT-26, and MAAT-27.

- MAAT-25: Double-submit lock, silent error swallow, and payment idempotency guard.
- MAAT-26: Integer money invariant, webhook currency check, zero-decimal scaling.
- MAAT-27: Deterministic WCAG 2.2 AA labels, dialog close/label, interactive semantics, form button types.

Zero external dependencies (Python 3 stdlib only), 100% 7-bit ASCII.
"""

from __future__ import annotations

import ast
import re
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

try:
    from maat_e2e import make_finding as _shared_make_finding
except ImportError:
    _shared_make_finding = None


def _make_finding(
    rule: str,
    subrule: str,
    detail: str,
    suggested_fix: str = "",
    file: str = "",
    line: str = "1",
) -> Dict[str, str]:
    ln = str(line).strip() if line is not None else "1"
    if not ln.isdigit() or int(ln) < 1:
        ln = "1"
    if _shared_make_finding is not None:
        return _shared_make_finding(
            rule=rule, subrule=subrule, detail=detail,
            suggested_fix=suggested_fix, file=file, line=ln,
        )
    return {
        "rule": rule, "subrule": subrule, "detail": detail,
        "suggested_fix": suggested_fix, "file": file, "line": ln,
    }


def _emit(
    out: List[Dict[str, str]],
    rule: str,
    sub: str,
    detail: str,
    fix: str,
    path: Any,
    ln: int,
) -> None:
    out.append(_make_finding(rule, sub, detail, fix, str(path), str(ln)))


def _line_at(text: str, offset: int) -> int:
    return 1 if offset <= 0 else text.count("\n", 0, offset) + 1


_JS_LEX_RE = re.compile(
    r"//[^\n]*|/\*[\s\S]*?\*/"
    r"|'(?:\\[\s\S]|[^'\\])*'|\"(?:\\[\s\S]|[^\"\\])*\"|`(?:\\[\s\S]|[^`\\])*`",
)
_PY_LEX_RE = re.compile(
    r"'''[\s\S]*?'''|\"\"\"[\s\S]*?\"\"\"|'(?:\\[\s\S]|[^'\\])*'|\"(?:\\[\s\S]|[^\"\\])*\"|(#[^\n]*)",
)


def _blank_non_nl(s: str) -> str:
    return re.sub(r"[^\n]", " ", s)


def _strip_js_comments_and_strings(src: str) -> Tuple[str, str]:
    """Return (no_comments, code_only) preserving exact character offsets and newlines."""
    nc_parts: List[str] = []
    co_parts: List[str] = []
    pos = 0
    for m in _JS_LEX_RE.finditer(src):
        if m.start() > pos:
            seg = src[pos:m.start()]
            nc_parts.append(seg)
            co_parts.append(seg)
        tok = m.group(0)
        if tok.startswith("/"):
            blanked = _blank_non_nl(tok)
            nc_parts.append(blanked)
            co_parts.append(blanked)
        else:
            nc_parts.append(tok)
            co_parts.append(tok[0] + _blank_non_nl(tok[1:-1]) + tok[-1])
        pos = m.end()
    if pos < len(src):
        tail = src[pos:]
        nc_parts.append(tail)
        co_parts.append(tail)
    return "".join(nc_parts), "".join(co_parts)


def _strip_py_comments(src: str) -> str:
    out: List[str] = []
    pos = 0
    for m in _PY_LEX_RE.finditer(src):
        if m.start() > pos:
            out.append(src[pos:m.start()])
        if m.group(1) is not None:
            out.append(" " * len(m.group(0)))
        else:
            out.append(m.group(0))
        pos = m.end()
    if pos < len(src):
        out.append(src[pos:])
    return "".join(out)


def _find_matching_delim(code_only: str, open_idx: int, open_ch: str, close_ch: str) -> int:
    depth = 0
    for i in range(open_idx, len(code_only)):
        ch = code_only[i]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i
    return -1


def _split_top_level_args(code_only: str, start: int, end: int) -> List[Tuple[int, int]]:
    spans: List[Tuple[int, int]] = []
    cur = start
    p = b = k = 0
    for i in range(start, end):
        ch = code_only[i]
        if ch == "(":
            p += 1
        elif ch == ")":
            p = max(0, p - 1)
        elif ch == "{":
            b += 1
        elif ch == "}":
            b = max(0, b - 1)
        elif ch == "[":
            k += 1
        elif ch == "]":
            k = max(0, k - 1)
        elif ch == "," and p == 0 and b == 0 and k == 0:
            spans.append((cur, i))
            cur = i + 1
    if cur < end:
        spans.append((cur, end))
    return spans


class _ScriptExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.scripts: List[Tuple[int, str]] = []
        self._in_script = False
        self._line = 1
        self._buf: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        if tag.lower() == "script" and not any(k.lower() == "src" for k, _ in attrs):
            self._in_script = True
            self._line = self.getpos()[0]
            self._buf = []

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script" and self._in_script:
            self.scripts.append((self._line, "".join(self._buf)))
            self._in_script = False
            self._buf = []

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._buf.append(data)


def _extract_inline_scripts(html: str) -> List[Tuple[str, str]]:
    if not html:
        return []
    parser = _ScriptExtractor()
    parser.feed(html)
    parser.close()
    return [
        ("inline_script.html", ("\n" * max(0, ln - 1)) + body)
        for ln, body in parser.scripts
        if body.strip()
    ]


# ---------------------------------------------------------------------------
# MAAT-25: Double-Submit Lock, Silent Catch, Payment Idempotency
# ---------------------------------------------------------------------------

_JS_FN_DECL_RE = re.compile(r"\b(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\([^)]*\)\s*\{")
_JS_FN_EXPR_RE = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*"
    r"(?:async\s+)?(?:function\s*\([^)]*\)|(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)\s*=>)\s*\{",
)
_JS_EVENT_LISTENER_RE = re.compile(r"\.\s*addEventListener\s*\(")
_JS_CATCH_RE = re.compile(r"\.\s*catch\s*\(")
_JS_MUT_WRAPPER_RE = re.compile(
    r"\b(?:apiPost|apiPut|apiDelete|apiPatch|lcPost|httpPost|httpPut|httpDelete|httpPatch|"
    r"axios\.(?:post|put|delete|patch))\s*\(",
)
_JS_POST_CALL_RE = re.compile(
    r"(?<![A-Za-z0-9_$.])post\s*\(\s*(?:['\"`/]|EP\.|route|url|endpoint|path|[A-Za-z_$][A-Za-z0-9_$]*\s*,)",
)
_JS_FETCH_RE = re.compile(r"\bfetch\s*\(")
_JS_FETCH_MUT_RE = re.compile(r"\bmethod\s*:\s*['\"](?:POST|PUT|DELETE|PATCH)['\"]", re.IGNORECASE)
_JS_XHR_MUT_RE = re.compile(r"\.\s*open\s*\(\s*['\"](?:POST|PUT|DELETE|PATCH)['\"]", re.IGNORECASE)
_JS_CALL_IDENT_RE = re.compile(r"(?:[A-Za-z_$][A-Za-z0-9_$]*\.)*([A-Za-z_$][A-Za-z0-9_$]*)\s*\(")
_JS_LOCK_PATTERNS = (
    re.compile(r"\.\s*disabled\s*=\s*(?:true|!0)\b"),
    re.compile(r"\.\s*setAttribute\s*\(\s*['\"](?:disabled|aria-busy)['\"]"),
    re.compile(r"\.\s*prop\s*\(\s*['\"]disabled['\"]\s*,\s*(?:true|!0)\b"),
    re.compile(
        r"\b(?:in_?flight|is_?submitting|submitting|is_?busy|busy|is_?sending|sending|"
        r"is_?saving|saving|is_?locking|locked|pending|req_?active)\b\s*=\s*(?:true|!0)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\bif\s*\(\s*!?\s*(?:in_?flight|is_?submitting|submitting|is_?busy|busy|is_?sending|"
        r"sending|is_?saving|saving|is_?locking|locked|pending|req_?active)\b",
        re.IGNORECASE,
    ),
)
_JS_SKIP_CALLEES = frozenset(
    "if for while switch catch function return typeof el val setVal preventDefault stopPropagation "
    "trim parseInt Number String Boolean Array Object JSON Math Date setStatus setResult setRes "
    "setSt errText copyQuiet console log error warn then finally addEventListener querySelector "
    "querySelectorAll getElementById setAttribute getAttribute closest push map filter forEach slice join split replace".split()
)


def _collect_js_functions(js_units: Sequence[Tuple[str, str, str, str]]) -> Dict[str, List[Tuple[str, str, str]]]:
    fn_map: Dict[str, List[Tuple[str, str, str]]] = {}
    for fname, _raw, nc, co in js_units:
        for pat in (_JS_FN_DECL_RE, _JS_FN_EXPR_RE):
            for m in pat.finditer(co):
                brace = m.end() - 1
                close = _find_matching_delim(co, brace, "{", "}")
                if close != -1:
                    fn_map.setdefault(m.group(1), []).append((fname, nc[brace : close + 1], co[brace : close + 1]))
    return fn_map


def _has_mutating_http_call(nc: str, co: str) -> bool:
    if _JS_MUT_WRAPPER_RE.search(co) or _JS_POST_CALL_RE.search(nc) or _JS_XHR_MUT_RE.search(nc):
        return True
    for m in _JS_FETCH_RE.finditer(co):
        open_p = m.end() - 1
        close_p = _find_matching_delim(co, open_p, "(", ")")
        if close_p != -1:
            args = _split_top_level_args(co, open_p + 1, close_p)
            if _JS_FETCH_MUT_RE.search(nc[open_p : close_p + 1]):
                return True
            if len(args) >= 2 and _JS_FETCH_MUT_RE.search(nc):
                return True
    return False


def _has_inflight_lock(nc: str, co: str) -> bool:
    if any(p.search(nc) for p in _JS_LOCK_PATTERNS):
        return True
    for m in re.finditer(r"\blcPost\s*\(", co):
        open_p = m.end() - 1
        close_p = _find_matching_delim(co, open_p, "(", ")")
        if close_p != -1:
            args = _split_top_level_args(co, open_p + 1, close_p)
            if len(args) >= 6 and nc[args[5][0] : args[5][1]].strip():
                return True
    return False


def _extract_js_handler_body(h_nc: str, h_co: str) -> Optional[Tuple[str, str, Optional[str]]]:
    stripped = h_co.strip()
    if not stripped:
        return None
    if re.fullmatch(r"(?:[A-Za-z_$][A-Za-z0-9_$]*\.)*[A-Za-z_$][A-Za-z0-9_$]*", stripped):
        return "", "", stripped.split(".")[-1]
    brace = h_co.find("{")
    arrow = h_co.find("=>")
    if brace != -1 and (arrow == -1 or brace < arrow or h_co[arrow + 2 : brace + 1].strip() == "{"):
        close = _find_matching_delim(h_co, brace, "{", "}")
        if close != -1:
            return h_nc[brace : close + 1], h_co[brace : close + 1], None
    if arrow != -1:
        return h_nc[arrow + 2 :], h_co[arrow + 2 :], None
    return h_nc, h_co, None


def _resolve_callees(
    src_file: str,
    body_nc: str,
    body_co: str,
    ref_ident: Optional[str],
    fn_map: Dict[str, List[Tuple[str, str, str]]],
) -> List[Tuple[str, str]]:
    bodies: List[Tuple[str, str]] = []
    seen: Set[str] = set()
    queue = [ref_ident] if ref_ident else [
        m.group(1) for m in _JS_CALL_IDENT_RE.finditer(body_co) if m.group(1) not in _JS_SKIP_CALLEES
    ]
    for _ in range(2):
        if not queue:
            break
        next_q: List[str] = []
        for ident in queue:
            if ident in seen:
                continue
            seen.add(ident)
            cands = fn_map.get(ident, [])
            same = [c for c in cands if c[0] == src_file]
            for _fn_file, fn_nc, fn_co in (same or cands):
                bodies.append((fn_nc, fn_co))
                for m in _JS_CALL_IDENT_RE.finditer(fn_co):
                    sub = m.group(1)
                    if sub not in _JS_SKIP_CALLEES and sub not in seen:
                        next_q.append(sub)
        queue = next_q
    return bodies


def _is_empty_catch_cb(cb_nc: str, cb_co: str) -> bool:
    s_nc, s_co = cb_nc.strip(), cb_co.strip()
    if not s_nc:
        return False
    if re.match(r"^(?:async\s+)?function\b", s_co):
        brace = s_co.find("{")
        close = _find_matching_delim(s_co, brace, "{", "}") if brace != -1 else -1
        return close != -1 and s_nc[brace + 1 : close].strip() == ""
    arrow = s_co.find("=>")
    if arrow != -1:
        rhs = s_nc[arrow + 2 :].strip()
        if rhs.startswith("{"):
            brace = s_co.find("{", arrow)
            close = _find_matching_delim(s_co, brace, "{", "}") if brace != -1 else -1
            return close != -1 and s_nc[brace + 1 : close].strip() == ""
        return rhs in ("undefined", "null", "void 0", "void(0)")
    return False


def _trace_promise_chain_root(nc: str, co: str, dot_idx: int) -> Tuple[str, str]:
    i = dot_idx - 1
    while i >= 0:
        while i >= 0 and co[i].isspace():
            i -= 1
        if i < 0 or co[i] != ")":
            break
        depth, open_p = 0, -1
        for j in range(i, -1, -1):
            if co[j] == ")":
                depth += 1
            elif co[j] == "(":
                depth -= 1
                if depth == 0:
                    open_p = j
                    break
        if open_p == -1:
            break
        j = open_p - 1
        while j >= 0 and co[j].isspace():
            j -= 1
        ident_end = j + 1
        while j >= 0 and (co[j].isalnum() or co[j] in "_$."):
            j -= 1
        ident_start = j + 1
        chain_name = co[ident_start:ident_end].strip()
        if chain_name.split(".")[-1] in ("then", "finally", "catch") and "." in chain_name:
            i = ident_start + chain_name.rfind(".") - 1
            continue
        return nc[ident_start : i + 1], co[ident_start : i + 1]
    start = max(0, dot_idx - 120)
    return nc[start:dot_idx], co[start:dot_idx]


_BILLING_ENDPOINT_RE = re.compile(
    r"""(['"`])([^'"`\n]*(?:checkout/sessions|(?:/v1/|/|^)(?:invoices|payouts|charges)(?:/[^'"`\n]*)?))\1""",
)
_HTTP_CLIENT_HINT_RE = re.compile(
    r"\b(?:requests|httpx|urllib|fetch|axios|stripe|curl|http|client|api_post|post_form|post_json|newrequest)\b",
    re.IGNORECASE,
)
_IDEM_TOKEN_RE = re.compile(r"\b(?:idempotency[-_]?key|idem)\b", re.IGNORECASE)
_NON_BILLING_PATH_RE = re.compile(r"payouts\.(?:make|approve|export)|/api/v1/payout-batches", re.IGNORECASE)
_FN_BOUNDARY_RE = re.compile(r"^(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:def|fn|function)\s+")


def _find_enclosing_block(lines: List[str], idx0: int) -> str:
    start = max(0, idx0 - 15)
    for j in range(idx0, max(-1, idx0 - 120), -1):
        if _FN_BOUNDARY_RE.match(lines[j].lstrip()):
            start = j
            break
    end = min(len(lines), idx0 + 18)
    for j in range(idx0 + 1, min(len(lines), idx0 + 80)):
        if j > start and _FN_BOUNDARY_RE.match(lines[j].lstrip()):
            end = j
            break
    return "\n".join(lines[start:end])


def _collect_idem_wrappers(server_files: Sequence[Path]) -> Dict[str, int]:
    wrappers: Dict[str, int] = {}
    for sp in server_files:
        if not sp.is_file():
            continue
        text = sp.read_text(encoding="utf-8", errors="replace")
        for m in re.finditer(r"\b(?:def|fn|function)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]{0,400})\)", text):
            params = [p.strip() for p in m.group(2).split(",") if p.strip()]
            for idx, p in enumerate(params):
                if _IDEM_TOKEN_RE.search(p):
                    wrappers[m.group(1)] = idx
        for m in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", text):
            open_p = m.end() - 1
            close_p = _find_matching_delim(text, open_p, "(", ")")
            if close_p == -1:
                continue
            for idx, (a_s, a_e) in enumerate(_split_top_level_args(text, open_p + 1, close_p)):
                arg_txt = text[a_s:a_e].strip()
                if _IDEM_TOKEN_RE.search(arg_txt) and "=" not in arg_txt:
                    wrappers.setdefault(m.group(1), idx)
    return wrappers


def _check_maat_25c_server(server_files: Sequence[Path]) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []
    wrappers = _collect_idem_wrappers(server_files)
    for sp in server_files:
        if not sp.is_file():
            continue
        lines = sp.read_text(encoding="utf-8", errors="replace").splitlines()
        for idx0, line in enumerate(lines):
            if line.strip().startswith(("#", "//", "/*", "*")) or _NON_BILLING_PATH_RE.search(line):
                continue
            ep_match = _BILLING_ENDPOINT_RE.search(line)
            if not ep_match:
                continue
            ep_str = ep_match.group(2)
            ctx = "\n".join(lines[max(0, idx0 - 3) : min(len(lines), idx0 + 6)])
            if not _HTTP_CLIENT_HINT_RE.search(ctx) and not any(w in ctx for w in wrappers):
                continue
            has_idem, empty_explicit, call_found = False, False, False
            for w_name, arg_idx in wrappers.items():
                for wm in re.finditer(rf"\b{re.escape(w_name)}\s*\(", ctx):
                    open_p = wm.end() - 1
                    close_p = _find_matching_delim(ctx, open_p, "(", ")")
                    if close_p == -1 or ep_str not in ctx[wm.start() : close_p + 1]:
                        continue
                    call_found = True
                    args = _split_top_level_args(ctx, open_p + 1, close_p)
                    if arg_idx < len(args):
                        val_txt = ctx[args[arg_idx][0] : args[arg_idx][1]].strip()
                        if val_txt in ('""', "''", "None", "null", "undefined"):
                            empty_explicit = True
                        elif val_txt:
                            has_idem = True
                    break
            if not call_found and _IDEM_TOKEN_RE.search(_find_enclosing_block(lines, idx0)):
                if re.search(r"idempotency[-_]?key\s*[:=]\s*(?:['\"]{2}|None|null)", ctx, re.IGNORECASE):
                    empty_explicit = True
                else:
                    has_idem = True
            if empty_explicit or not has_idem:
                _emit(findings, "MAAT-25", "MAAT-25c", f"External payment call '{ep_str}' missing Idempotency-Key.", "Pass a deterministic Idempotency-Key header/token.", sp, idx0 + 1)
    return findings


def check_maat_25(
    html: str,
    js_files: Sequence[Tuple[str, str]],
    server_files: Sequence[Path] = (),
) -> List[Dict[str, str]]:
    """MAAT-25: Double-submit in-flight lock, silent catch on mutating fetch, billing idempotency."""
    findings: List[Dict[str, str]] = []
    js_units = [
        (fname, src, *_strip_js_comments_and_strings(src))
        for fname, src in list(js_files) + _extract_inline_scripts(html)
    ]
    fn_map = _collect_js_functions(js_units)

    for fname, _src, nc, co in js_units:
        for m in _JS_EVENT_LISTENER_RE.finditer(co):
            open_p = m.end() - 1
            close_p = _find_matching_delim(co, open_p, "(", ")")
            if close_p == -1:
                continue
            args = _split_top_level_args(co, open_p + 1, close_p)
            if len(args) < 2:
                continue
            ev_type = nc[args[0][0] : args[0][1]].strip().strip("'\"")
            if ev_type not in ("submit", "click"):
                continue
            extracted = _extract_js_handler_body(nc[args[1][0] : args[1][1]], co[args[1][0] : args[1][1]])
            if extracted is None:
                continue
            body_nc, body_co, ref_ident = extracted
            callees = _resolve_callees(fname, body_nc, body_co, ref_ident, fn_map)
            if not _has_mutating_http_call(body_nc, body_co) and not any(
                _has_mutating_http_call(c_nc, c_co) for c_nc, c_co in callees
            ):
                continue
            if not _has_inflight_lock(body_nc, body_co) and not any(
                _has_inflight_lock(c_nc, c_co) for c_nc, c_co in callees
            ):
                _emit(findings, "MAAT-25", "MAAT-25a", f"Mutating '{ev_type}' listener lacks in-flight lock.", "Set btn.disabled = true or aria-busy before mutating call and restore on settle.", fname, _line_at(co, m.start()))

        for m in _JS_CATCH_RE.finditer(co):
            open_p = m.end() - 1
            close_p = _find_matching_delim(co, open_p, "(", ")")
            if close_p == -1:
                continue
            if not _is_empty_catch_cb(nc[open_p + 1 : close_p], co[open_p + 1 : close_p]):
                continue
            root_nc, root_co = _trace_promise_chain_root(nc, co, m.start())
            if _has_mutating_http_call(root_nc, root_co):
                _emit(findings, "MAAT-25", "MAAT-25b", "Empty .catch() silently swallows errors on mutating HTTP request.", "Surface error state and unlock controls inside .catch(err => ...).", fname, _line_at(co, m.start()))

    if server_files:
        findings.extend(_check_maat_25c_server(server_files))
    return findings


# ---------------------------------------------------------------------------
# MAAT-26: Integer Money Arithmetic, Webhook Currency, Zero-Decimal Scaling
# ---------------------------------------------------------------------------

_MONEY_NON_NUM_SUFFIX = tuple(
    "_rows _list _dict _map _state _states _status _ok _count _counts _flag _label _text _str "
    "_html _el _id _ids _key _keys _bucket _buckets _summary _table _pct _display _url _msg".split()
)


def _is_money_var(name: str) -> bool:
    low = name.lower()
    if low.endswith(("_cents", "_bps")) or low in ("payout_cents", "earned_cents", "net_cents", "amount_cents"):
        return True
    return low.startswith("commission_") and not low.endswith(_MONEY_NON_NUM_SUFFIX)


def _py_expr_has_float_math(node: ast.AST) -> Optional[str]:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) and sub.func.id == "float":
            return "float(...)"
        if isinstance(sub, ast.Constant) and isinstance(sub.value, float):
            return f"float literal {sub.value}"
        if isinstance(sub, ast.BinOp) and isinstance(sub.op, ast.Div):
            return "float division '/'"
    return None


def _py_target_names(target: ast.AST) -> List[str]:
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, ast.Attribute):
        return [target.attr]
    if isinstance(target, ast.Subscript):
        sl = target.slice
        return [sl.value] if isinstance(sl, ast.Constant) and isinstance(sl.value, str) else []
    if isinstance(target, (ast.Tuple, ast.List)):
        out: List[str] = []
        for elt in target.elts:
            out.extend(_py_target_names(elt))
        return out
    return []


def _check_maat_26a_python(path: Path, text: str) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []
    try:
        tree = ast.parse(text, filename=str(path))
    except SyntaxError:
        return findings
    for node in ast.walk(tree):
        rhs: Optional[ast.AST] = None
        names: List[str] = []
        if isinstance(node, ast.Assign):
            rhs = node.value
            for tgt in node.targets:
                names.extend(_py_target_names(tgt))
        elif isinstance(node, ast.AugAssign):
            rhs = node.value
            names = _py_target_names(node.target)
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            rhs = node.value
            names = _py_target_names(node.target)
        if rhs is None:
            continue
        money_names = [n for n in names if _is_money_var(n)]
        if not money_names:
            continue
        reason = _py_expr_has_float_math(rhs)
        if reason:
            _emit(findings, "MAAT-26", "MAAT-26a", f"Money variable '{money_names[0]}' uses {reason}.", "Use exact integer math (e.g. (amount * bps) // 10000) without floats.", path, getattr(node, "lineno", 1))
    return findings


_NON_PY_ASSIGN_HEAD_RE = re.compile(
    r"^\s*(?:(?:var|let|const)\s+(?:mut\s+)?)?([A-Za-z_][A-Za-z0-9_]*)\s*"
    r"(?::\s*([A-Za-z0-9_<>]+)\s*)?(?:\+|-|\*|/)?=(?!=)\s*(.+)$",
    re.DOTALL,
)
_FLOAT_RHS_RE = re.compile(r"\b(?:float|parseFloat)\s*\(|\bas\s+f(?:32|64)\b|\b\d+\.\d+\b")
_UI_DISPLAY_FORMAT_RE = re.compile(r"\.toFixed\s*\(|formatCents\s*\(")


def _iter_non_py_statements(nc: str, co: str) -> List[Tuple[int, str, str]]:
    out: List[Tuple[int, str, str]] = []
    n = len(co)
    p = b = k = start = 0
    for i, ch in enumerate(co):
        if ch == "(":
            p += 1
        elif ch == ")":
            p = max(0, p - 1)
        elif ch == "{":
            b += 1
        elif ch == "}":
            b = max(0, b - 1)
            if p == 0 and k == 0 and start < i:
                out.append((start, nc[start:i], co[start:i]))
                start = i + 1
        elif ch == "[":
            k += 1
        elif ch == "]":
            k = max(0, k - 1)
        elif ch == ";" and p == 0 and k == 0:
            out.append((start, nc[start:i], co[start:i]))
            start = i + 1
        elif ch == "\n" and p == 0 and k == 0:
            prev = i - 1
            while prev >= start and co[prev] in " \t\r":
                prev -= 1
            j = i + 1
            while j < n and co[j] in " \t\r":
                j += 1
            if not (prev >= start and co[prev] in "=+-*/,:?&|") and not (j < n and co[j] in ".+-*/?:&|)"):
                out.append((start, nc[start:i], co[start:i]))
                start = i + 1
    if start < n:
        out.append((start, nc[start:n], co[start:n]))
    return out


def _check_maat_26a_non_py(path: Path, text: str) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []
    nc, co = _strip_js_comments_and_strings(text)
    for start_off, stmt_nc, stmt_co in _iter_non_py_statements(nc, co):
        m = _NON_PY_ASSIGN_HEAD_RE.match(stmt_co)
        if not m or not _is_money_var(m.group(1)):
            continue
        rhs_nc = stmt_nc[m.start(3) : m.end(3)].strip()
        rhs_co = stmt_co[m.start(3) : m.end(3)].strip()
        if _UI_DISPLAY_FORMAT_RE.search(rhs_nc):
            continue
        if (m.group(2) or "") in ("f32", "f64") or _FLOAT_RHS_RE.search(rhs_co):
            _emit(findings, "MAAT-26", "MAAT-26a", f"Money variable '{m.group(1)}' assigns float/decimal arithmetic.", "Use exact integer arithmetic (u64/i64/BigInt/Math.floor).", path, _line_at(co, start_off + m.start(1)))
    return findings


_AMOUNT_TOTAL_RE = re.compile(r"""\b(?:amount_total|amount_paid)\b|['"](?:amount_total|amount_paid)['"]""")
_CURRENCY_RE = re.compile(r"\bcurrency\b|['\"]currency['\"]", re.IGNORECASE)
_WEBHOOK_HINT_RE = re.compile(
    r"webhook|checkout\.session\.completed|invoice\.paid|invoice\.payment_succeeded|charge\.succeeded",
    re.IGNORECASE,
)
_ZERO_DEC_TOKEN_RE = re.compile(r"(?:\b|_)((?:jpy|krw|vnd|clp))(?:\b|_)|['\"](?:jpy|krw|vnd|clp)['\"]", re.IGNORECASE)
_ZERO_DEC_CONST_RE = re.compile(
    r"^\s*(?:pub\s+)?(?:const\s+|let\s+|static\s+)?([A-Z][A-Z0-9_]{2,})\s*(?::[^=]+)?=\s*(?:new\s+Set\s*\(|frozenset\s*\(|set\s*\(|[\{\[\(&])",
)
_IF_GUARD_HDR_RE = re.compile(r"^\s*(?:if|elif|else\s+if)\b")
_EARLY_EXIT_RE = re.compile(r"\b(?:return|raise|throw|continue|break)\b")
_MUL_100_RE = re.compile(
    r"(?:\*\s*100(?:\.0+)?(?:_?(?:u64|u32|i64|i32|f64|f32))?\b|"
    r"\b100(?:\.0+)?(?:_?(?:u64|u32|i64|i32|f64|f32))?\s*\*)",
)


def _zero_dec_set_names(lines: List[str]) -> Set[str]:
    names: Set[str] = set()
    for i, ln in enumerate(lines):
        m = _ZERO_DEC_CONST_RE.match(ln)
        if m and _ZERO_DEC_TOKEN_RE.search("\n".join(lines[i : min(len(lines), i + 4)])):
            names.add(m.group(1))
    return names


def _maat_26c_context_hit(
    lines: List[str],
    idx0: int,
    fn_start: int,
    is_py: bool,
    zd_sets: Set[str],
) -> Optional[str]:
    ln = lines[idx0]
    direct = _ZERO_DEC_TOKEN_RE.search(ln)
    if direct:
        return (direct.group(1) or direct.group(0).strip("'\"")).upper()

    ln_ind = len(ln) - len(ln.lstrip())
    set_re = re.compile(r"\b(?:" + "|".join(re.escape(s) for s in sorted(zd_sets)) + r")\b") if zd_sets else None
    low_bound = max(fn_start, idx0 - 10)
    min_ind = ln_ind

    for j in range(idx0 - 1, low_bound - 1, -1):
        prev = lines[j]
        s = prev.strip()
        if not s or _ZERO_DEC_CONST_RE.match(prev):
            continue
        if _FN_BOUNDARY_RE.match(prev.lstrip()):
            break
        p_ind = len(prev) - len(prev.lstrip())
        zd_m = _ZERO_DEC_TOKEN_RE.search(prev)
        zd_set_m = set_re.search(prev) if set_re else None

        if _IF_GUARD_HDR_RE.match(prev):
            if zd_m or zd_set_m:
                sym = (zd_m.group(1) or zd_m.group(0).strip("'\"")).upper() if zd_m else "JPY"
                if is_py:
                    if p_ind < min_ind:
                        branch = lines[j + 1 : idx0]
                        closed = any(
                            b.strip() and (len(b) - len(b.lstrip()) <= p_ind or re.match(r"^\s*(?:else\b|elif\b)", b))
                            for b in branch
                        )
                        if not closed:
                            return sym
                    return None
                seg = "\n".join(lines[j:idx0])
                has_else = bool(re.search(r"\belse\b", seg))
                depth = seg.count("{") - seg.count("}")
                if depth > 0 and not has_else:
                    return sym
                if depth <= 0 and (_EARLY_EXIT_RE.search(seg) or has_else):
                    return None
            if p_ind < min_ind:
                min_ind = p_ind
            continue

        if is_py and p_ind < min_ind:
            min_ind = p_ind
        if (zd_m or zd_set_m) and not _EARLY_EXIT_RE.search(prev):
            if re.search(r"^\s*(?:let\s+|const\s+|var\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=", prev) and p_ind == ln_ind:
                return (zd_m.group(1) or zd_m.group(0).strip("'\"")).upper() if zd_m else "JPY"
    return None


def _extract_fn_spans(lines: List[str], is_py: bool) -> List[Tuple[int, int, str]]:
    spans: List[Tuple[int, int, str]] = []
    if is_py:
        starts = [
            (i, len(m.group(1)), ln)
            for i, ln in enumerate(lines)
            for m in [re.match(r"^(\s*)(?:async\s+)?def\s+[A-Za-z_][A-Za-z0-9_]*", ln)]
            if m
        ]
        for idx, (s_ln, indent, hdr) in enumerate(starts):
            end = next((nl for nl, ni, _ in starts[idx + 1 :] if ni <= indent), len(lines))
            spans.append((s_ln, end, hdr))
    else:
        text = "\n".join(lines)
        _nc, co = _strip_js_comments_and_strings(text)
        pat = re.compile(r"(?:^|\n)\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:fn|function)\s+[A-Za-z_][A-Za-z0-9_]*[^{;]*\{")
        for m in pat.finditer(co):
            close = _find_matching_delim(co, m.end() - 1, "{", "}")
            if close != -1:
                s_ln = _line_at(co, m.start()) - 1
                spans.append((s_ln, _line_at(co, close), lines[s_ln] if s_ln < len(lines) else ""))
    return spans


def _find_scope(fn_spans: List[Tuple[int, int, str]], idx0: int) -> Tuple[int, int, str]:
    for s_ln, e_ln, hdr in fn_spans:
        if s_ln <= idx0 < e_ln:
            return s_ln, e_ln, hdr
    return 0, 0, ""


def _check_maat_26b_and_c(path: Path, text: str) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []
    is_py = path.suffix == ".py"
    clean_text = _strip_py_comments(text) if is_py else _strip_js_comments_and_strings(text)[0]
    lines = clean_text.splitlines()
    fn_spans = _extract_fn_spans(lines, is_py)
    is_wh_file = bool(_WEBHOOK_HINT_RE.search(path.name))
    zd_sets: Optional[Set[str]] = None

    for idx0, ln in enumerate(lines):
        if _AMOUNT_TOTAL_RE.search(ln):
            s_ln, e_ln, hdr = _find_scope(fn_spans, idx0)
            if e_ln > s_ln:
                scope_txt = "\n".join(lines[s_ln:e_ln])
                is_wh = is_wh_file or bool(_WEBHOOK_HINT_RE.search(hdr) or _WEBHOOK_HINT_RE.search(scope_txt))
            else:
                scope_txt = "\n".join(lines[max(0, idx0 - 20) : min(len(lines), idx0 + 20)])
                is_wh = is_wh_file or bool(_WEBHOOK_HINT_RE.search(scope_txt))
            if is_wh and not _CURRENCY_RE.search(scope_txt):
                _emit(findings, "MAAT-26", "MAAT-26b", "Webhook reads amount_total/amount_paid without checking currency.", "Check event currency before using amount_total/amount_paid.", path, idx0 + 1)

        if _MUL_100_RE.search(ln):
            if zd_sets is None:
                zd_sets = _zero_dec_set_names(lines)
            fn_start, _e, _h = _find_scope(fn_spans, idx0)
            sym = _maat_26c_context_hit(lines, idx0, fn_start, is_py, zd_sets)
            if sym:
                _emit(findings, "MAAT-26", "MAAT-26c", f"Zero-decimal currency '{sym}' multiplied by 100.", "Do not multiply zero-decimal currencies (JPY, KRW, VND, CLP) by 100.", path, idx0 + 1)
    return findings


def check_maat_26(code_files: Sequence[Path]) -> List[Dict[str, str]]:
    """MAAT-26: Integer money invariant, webhook currency check, zero-decimal x100 trap."""
    findings: List[Dict[str, str]] = []
    for cp in code_files:
        if not cp.is_file():
            continue
        text = cp.read_text(encoding="utf-8", errors="replace")
        if cp.suffix == ".py":
            findings.extend(_check_maat_26a_python(cp, text))
        elif cp.suffix in (".js", ".mjs", ".ts", ".tsx", ".rs"):
            findings.extend(_check_maat_26a_non_py(cp, text))
        findings.extend(_check_maat_26b_and_c(cp, text))
    return findings


# ---------------------------------------------------------------------------
# MAAT-27: Deterministic WCAG 2.2 AA & Keyboard-Trap Gate
# ---------------------------------------------------------------------------

_EXCLUDED_INPUT_TYPES = frozenset({"hidden", "submit", "button", "reset", "image"})


class _WcagParser(HTMLParser):
    def __init__(self, html_file: str) -> None:
        super().__init__(convert_charrefs=True)
        self.html_file = html_file
        self.label_fors: Set[str] = set()
        self.form_stack: List[str] = []
        self.label_depth = 0
        self.dialog_stack: List[Dict[str, Any]] = []
        self.controls: List[Tuple[int, str, Dict[str, str], bool]] = []
        self.findings: List[Dict[str, str]] = []
        self._btn_stack: List[Tuple[bool, bool]] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        ln = self.getpos()[0]
        raw_keys = {k.lower() for k, _ in attrs}
        amap = {k.lower(): ("" if v is None else str(v)) for k, v in attrs}

        if t == "form":
            self.form_stack.append(amap.get("method", "").strip().lower())
        elif t == "label":
            self.label_depth += 1
            fid = amap.get("for", "").strip()
            if fid:
                self.label_fors.add(fid)
        elif t == "dialog":
            has_lbl = bool(amap.get("aria-label", "").strip() or amap.get("aria-labelledby", "").strip())
            self.dialog_stack.append({"line": ln, "has_label": has_lbl, "has_close": False})
        elif t in ("input", "select", "textarea"):
            itype = amap.get("type", "").strip().lower()
            hidden = (t == "input" and itype in _EXCLUDED_INPUT_TYPES) or "hidden" in raw_keys or amap.get("aria-hidden", "").strip().lower() == "true"
            if not hidden:
                self.controls.append((ln, t, amap, self.label_depth > 0))
        elif t == "button":
            btype = amap.get("type", "").strip().lower()
            if self.form_stack and not btype:
                _emit(self.findings, "MAAT-27", "MAAT-27d", "<button> inside <form> missing explicit type attribute.", 'Add type="button" or type="submit" to <button> inside <form>.', self.html_file, ln)
            is_close = (
                btype == "button"
                or amap.get("formmethod", "").strip().lower() == "dialog"
                or bool(self.form_stack and self.form_stack[-1] == "dialog")
            )
            self._btn_stack.append((bool(self.dialog_stack), is_close))
        elif t in ("div", "span"):
            if "onclick" in raw_keys:
                _emit(self.findings, "MAAT-27", "MAAT-27c", f"Non-semantic <{t} onclick> used as interactive control.", f'Replace <{t} onclick> with <button type="button">.', self.html_file, ln)
            elif amap.get("role", "").strip().lower() == "button" and not amap.get("tabindex", "").strip():
                _emit(self.findings, "MAAT-27", "MAAT-27c", f'Interactive <{t} role="button"> is missing tabindex.', f'Use <button type="button"> or add tabindex="0" to <{t}>.', self.html_file, ln)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "button" and self._btn_stack:
            in_dlg, is_close = self._btn_stack.pop()
            if in_dlg and is_close and self.dialog_stack:
                self.dialog_stack[-1]["has_close"] = True
        elif t == "form" and self.form_stack:
            self.form_stack.pop()
        elif t == "label" and self.label_depth > 0:
            self.label_depth -= 1
        elif t == "dialog" and self.dialog_stack:
            self._finalize_dialog(self.dialog_stack.pop())

    def _finalize_dialog(self, dlg: Dict[str, Any]) -> None:
        if not dlg["has_label"] or not dlg["has_close"]:
            missing = []
            if not dlg["has_label"]:
                missing.append("aria-label/aria-labelledby")
            if not dlg["has_close"]:
                missing.append('close <button type="button"> or method="dialog"')
            _emit(self.findings, "MAAT-27", "MAAT-27b", f"<dialog> missing {' and '.join(missing)}.", 'Add aria-label/aria-labelledby and <button type="button">Close</button>.', self.html_file, dlg["line"])

    def finalize(self) -> None:
        while self.dialog_stack:
            self._finalize_dialog(self.dialog_stack.pop())
        for ln, tag, amap, in_label in self.controls:
            cid = amap.get("id", "").strip()
            has_lbl = (
                in_label
                or (cid != "" and cid in self.label_fors)
                or bool(amap.get("aria-label", "").strip() or amap.get("aria-labelledby", "").strip())
            )
            if not has_lbl:
                desc = cid or amap.get("name", "") or tag
                _emit(self.findings, "MAAT-27", "MAAT-27a", f"Visible <{tag}> control '{desc}' lacks label or aria-label.", 'Wrap in <label>, link <label for="...">, or add aria-label.', self.html_file, ln)


def _check_maat_27_js(js_files: Sequence[Tuple[str, str]]) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []
    ctor_re = re.compile(r"""(?:createElement|make)\s*\(\s*['"](?:div|span)['"]""")
    role_re = re.compile(r"""setAttribute\s*\(\s*['"]role['"]\s*,\s*['"]button['"]\s*\)""")
    for fname, src in js_files:
        lines = _strip_js_comments_and_strings(src)[0].splitlines()
        for idx0, ln in enumerate(lines):
            if ctor_re.search(ln):
                block = "\n".join(lines[idx0 : min(len(lines), idx0 + 8)])
                if role_re.search(block) and not re.search(r"tabindex", block, re.IGNORECASE):
                    _emit(findings, "MAAT-27", "MAAT-27c", "JS creates div/span with role='button' without tabindex.", "Use <button type='button'> or set tabIndex = 0.", fname, idx0 + 1)
    return findings


def check_maat_27(html: str, js_files: Sequence[Tuple[str, str]] = ()) -> List[Dict[str, str]]:
    """MAAT-27: Deterministic WCAG 2.2 AA labels, dialog close/label, interactive semantics, form button types."""
    findings: List[Dict[str, str]] = []
    if html:
        parser = _WcagParser("ui.html")
        parser.feed(html)
        parser.close()
        parser.finalize()
        findings.extend(parser.findings)
    if js_files:
        findings.extend(_check_maat_27_js(js_files))
    return findings


__all__ = ["check_maat_25", "check_maat_26", "check_maat_27"]
