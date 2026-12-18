"""MAAT-22 & MAAT-23: Lifecycle Completeness, Auth Guard, PII Taint & Upstream Swallow."""

from __future__ import annotations

import ast
from html.parser import HTMLParser
from pathlib import Path
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from . import make_finding

_ARTIFACT_KEYS = frozenset({
    "one_time_code", "invite_token", "api_key", "pass_token", "share_code", "pass_code",
})
_CREATE_SUFFIXES = ("/create", "/issue", "/mint", "/generate", "/new")
_RECOVERY_PATH_TOKENS = (
    "reveal", "retrieve", "rotate", "redeliver", "re-deliver",
    "email", "resend", "recover", "reissue", "refresh",
)
_DESTRUCTIVE_ACTION_RE = re.compile(
    r"""(?:["']?action["']?\s*:\s*["'](delete|revoke|refund|purge)["'])"""
)
_ARMING_GATE_TOKENS = (
    "confirm", "armedIconBtn", "armedButton", "dialog", "is-armed",
    "Armed", "showModal", "setDialogOpen", "modal(", "maat-armed:",
)
_MINT_TOKENS = (
    "mint", "entitlement", "pass_hash", "one_time_code", "grant",
    "issue_pass", "create_order", "insert_order", "fulfill", "activate_pass", "upsert_order",
)
_MUTATING_CALL_NAMES = frozenset({
    "append_audit", "write", "insert", "delete", "post_json",
    "upsert", "issue", "revoke", "commit", "execute", "executemany",
})
_MUTATING_PREFIXES = (
    "upsert_", "delete_", "revoke_", "issue_", "insert_", "write_", "mutate_",
    "create_", "update_", "save_", "remove_", "purge_", "settle_", "mark_",
    "onboard_", "email_", "provision",
)
_AUTH_CALL_EXACT = frozenset({
    "_auth", "_auth_any", "_authenticate", "require", "require_any",
    "authenticate", "check_auth", "authorize",
})
_PUBLIC_AUTH_SEGMENTS = (
    "enroll", "login", "request-login", "register", "oauth", "webhook", "callback",
)
_TAINTED_VARS = frozenset({
    "email", "password", "passwd", "secret", "private_key",
    "one_time_code", "pass_token", "api_key", "token",
})
_SAFE_DERIVED_SUFFIXES = (
    "_hash", "_hmac", "_len", "_count", "_digest", "_sha256",
    "_masked", "_redacted", "_preview", "_exists", "_set", "_ok", "_delivered", "_status",
)
_SAFE_DERIVED_PREFIXES = ("is_", "has_", "bool_")
_SAFE_CALL_NAMES = frozenset({"bool", "len"})
_LOGGING_METHODS = frozenset({
    "debug", "info", "warning", "warn", "error", "exception", "critical", "fatal", "log",
})
_URL_QUERY_TAINT_RE = re.compile(
    r"""[?&](token|email|pass|password|passwd|secret|api_key|private_key|one_time_code|pass_token|pass_key)=""",
    re.IGNORECASE,
)


def _dedup_findings(items: List[Dict[str, str]]) -> List[Dict[str, str]]:
    seen: Set[Tuple[str, str, str, str, str]] = set()
    out: List[Dict[str, str]] = []
    for item in items:
        key = (item["rule"], item["subrule"], item["file"], item["line"], item["detail"])
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def _read_text(path: Path) -> str:
    try:
        return path.read_text("utf-8", errors="replace")
    except OSError:
        return ""


class _InlineScriptExtractor(HTMLParser):
    """Extract inline <script> bodies from HTML."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.scripts: List[Tuple[str, str]] = []
        self._in_script = False
        self._is_js = True
        self._chunks: List[str] = []
        self._idx = 0

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        if tag.lower() != "script":
            return
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if attr_map.get("src"):
            self._in_script = False
            return
        stype = attr_map.get("type", "").strip().lower()
        self._is_js = stype in ("", "text/javascript", "application/javascript", "module")
        self._in_script = True
        self._chunks = []

    def handle_data(self, data: str) -> None:
        if self._in_script and self._is_js:
            self._chunks.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script" and self._in_script:
            body = "".join(self._chunks)
            if body.strip():
                self.scripts.append((f"inline_script[{self._idx}]", body))
                self._idx += 1
            self._in_script = False
            self._chunks = []


def _merge_js_sources(html: str, js_files: Sequence[Tuple[str, str]]) -> List[Tuple[str, str]]:
    merged: List[Tuple[str, str]] = list(js_files)
    if not html:
        return merged
    known = {body.strip() for _, body in merged if body}
    parser = _InlineScriptExtractor()
    parser.feed(html)
    parser.close()
    for name, body in parser.scripts:
        if body.strip() not in known:
            merged.append((name, body))
    return merged


def _strip_js_comments(src: str) -> str:
    """Replace JS/Rust comments with spaces while preserving line count."""
    out: List[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if ch in ("'", '"', "`"):
            q = ch
            out.append(ch)
            i += 1
            while i < n:
                c = src[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(src[i + 1])
                    i += 2
                    continue
                i += 1
                if c == q:
                    break
            continue
        if ch == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n:
                if src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if src[i] == "\n" else " ")
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _full_call_chain(node: ast.AST) -> str:
    parts: List[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


def _is_auth_call_name(name: str) -> bool:
    return name in _AUTH_CALL_EXACT or name.startswith("verify_")


def _is_mutating_call_name(name: str) -> bool:
    return name in _MUTATING_CALL_NAMES or any(name.startswith(pfx) for pfx in _MUTATING_PREFIXES)


def _is_safe_derived_name(name: str) -> bool:
    low = name.lower()
    return low.endswith(_SAFE_DERIVED_SUFFIXES) or low.startswith(_SAFE_DERIVED_PREFIXES)


def _extract_route_from_test(test: ast.AST, regex_map: Dict[str, str]) -> Optional[str]:
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.Eq):
        left, right = test.left, test.comparators[0]
        if isinstance(left, ast.Name) and left.id == "path" and isinstance(right, ast.Constant) and isinstance(right.value, str):
            return right.value
        if isinstance(right, ast.Name) and right.id == "path" and isinstance(left, ast.Constant) and isinstance(left.value, str):
            return left.value
    if isinstance(test, ast.Call) and isinstance(test.func, ast.Attribute):
        attr = test.func.attr
        if attr == "startswith" and isinstance(test.func.value, ast.Name) and test.func.value.id == "path":
            if test.args and isinstance(test.args[0], ast.Constant) and isinstance(test.args[0].value, str):
                return test.args[0].value.rstrip("/") + "/*"
        if attr in ("match", "fullmatch") and isinstance(test.func.value, ast.Name):
            pat = regex_map.get(test.func.value.id, "")
            if pat.startswith("^/"):
                return re.sub(r"\([^)]*\)", "{id}", pat.lstrip("^").rstrip("$"))
    if isinstance(test, ast.BoolOp):
        for val in test.values:
            found = _extract_route_from_test(val, regex_map)
            if found:
                return found
    return None


def _collect_regex_map(tree: ast.AST) -> Dict[str, str]:
    regex_map: Dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            fn = node.value.func
            if isinstance(fn, ast.Attribute) and fn.attr == "compile" and node.value.args:
                arg0 = node.value.args[0]
                if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                    for tgt in node.targets:
                        if isinstance(tgt, ast.Name):
                            regex_map[tgt.id] = arg0.value
    return regex_map


def _index_python_functions(
    server_files: Sequence[Path],
) -> Dict[str, Tuple[Path, ast.FunctionDef, List[str]]]:
    fn_index: Dict[str, Tuple[Path, ast.FunctionDef, List[str]]] = {}
    for path in server_files:
        if path.suffix != ".py" or not path.is_file():
            continue
        src = _read_text(path)
        lines = src.splitlines()
        try:
            tree = ast.parse(src, filename=str(path))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fn_index.setdefault(node.name, (path, node, lines))
    return fn_index


def _collect_artifact_keys_in_node(node: ast.AST) -> Set[str]:
    found: Set[str] = set()
    for sub in ast.walk(node):
        if isinstance(sub, ast.Dict):
            for k in sub.keys:
                if isinstance(k, ast.Constant) and isinstance(k.value, str) and k.value in _ARTIFACT_KEYS:
                    found.add(k.value)
        elif isinstance(sub, ast.Subscript) and isinstance(sub.ctx, ast.Store):
            sl = sub.slice
            if isinstance(sl, ast.Constant) and isinstance(sl.value, str) and sl.value in _ARTIFACT_KEYS:
                found.add(sl.value)
    return found


def _extract_decorator_routes(tree: ast.AST) -> List[Tuple[str, str, int, ast.FunctionDef]]:
    out: List[Tuple[str, str, int, ast.FunctionDef]] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for dec in node.decorator_list:
            if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute):
                continue
            m = dec.func.attr.upper()
            if m in ("GET", "POST", "PUT", "DELETE", "PATCH"):
                if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
                    out.append((m, dec.args[0].value, node.lineno, node))
            elif dec.func.attr == "route" and dec.args and isinstance(dec.args[0], ast.Constant):
                route_path = str(dec.args[0].value)
                methods = ["GET"]
                for kw in dec.keywords:
                    if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple)):
                        methods = [
                            str(elt.value).upper()
                            for elt in kw.value.elts
                            if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
                        ] or ["GET"]
                for hm in methods:
                    out.append((hm, route_path, node.lineno, node))
    return out


def _iter_if_branches(stmts: Sequence[ast.stmt]) -> Iterable[Tuple[ast.If, Sequence[ast.stmt]]]:
    for stmt in stmts:
        if isinstance(stmt, ast.If):
            yield stmt, stmt.body
            yield from _iter_if_branches(stmt.body)
            if stmt.orelse:
                yield from _iter_if_branches(stmt.orelse)
        elif isinstance(stmt, ast.Try):
            yield from _iter_if_branches(stmt.body)
            for h in stmt.handlers:
                yield from _iter_if_branches(h.body)
            yield from _iter_if_branches(stmt.orelse)
            yield from _iter_if_branches(stmt.finalbody)
        elif isinstance(stmt, (ast.With, ast.AsyncWith, ast.For, ast.AsyncFor, ast.While)):
            yield from _iter_if_branches(stmt.body)


def _extract_python_routes(server_files: Sequence[Path]) -> List[Dict[str, Any]]:
    routes: List[Dict[str, Any]] = []
    for path in server_files:
        if path.suffix != ".py" or not path.is_file():
            continue
        src = _read_text(path)
        lines = src.splitlines()
        try:
            tree = ast.parse(src, filename=str(path))
        except SyntaxError:
            continue
        regex_map = _collect_regex_map(tree)
        for hm, route_path, lineno, fn_node in _extract_decorator_routes(tree):
            routes.append({
                "method": hm, "path": route_path, "file": str(path),
                "line": lineno, "stmts": fn_node.body, "lines": lines,
            })
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) or not node.name.startswith("do_"):
                continue
            hm = node.name[3:].upper()
            if hm not in ("GET", "POST", "PUT", "DELETE", "PATCH"):
                continue
            for if_node, body_stmts in _iter_if_branches(node.body):
                route_path = _extract_route_from_test(if_node.test, regex_map)
                if route_path:
                    routes.append({
                        "method": hm, "path": route_path, "file": str(path),
                        "line": if_node.lineno, "stmts": list(body_stmts), "lines": lines,
                    })
    return routes


def _stmt_line_span(stmts: Sequence[ast.stmt], default_line: int) -> Tuple[int, int]:
    lo, hi = default_line, default_line
    for s in stmts:
        for sub in ast.walk(s):
            ln = getattr(sub, "lineno", None)
            if isinstance(ln, int):
                lo = min(lo, ln)
                hi = max(hi, ln)
    return lo, hi


def _has_comment_marker(lines: Sequence[str], lo: int, hi: int, marker: str) -> bool:
    blob = "\n".join(lines[max(0, lo - 3):min(len(lines), hi + 1)]).lower()
    return marker.lower() in blob


def _normalize_create_base(route_path: str) -> str:
    for sfx in _CREATE_SUFFIXES:
        if route_path.endswith(sfx) and len(route_path) > len(sfx):
            return route_path[: -len(sfx)]
    return route_path


def _is_recovery_route(route_path: str, base_path: str) -> bool:
    low = route_path.lower()
    base_low = base_path.lower()
    if any(tok in low for tok in _RECOVERY_PATH_TOKENS):
        if low.startswith(base_low + "/") or low == base_low:
            return True
    return low.startswith(base_low + "/") and ("{" in low or "/*" in low)


def _check_maat_22a(server_files: Sequence[Path], findings: List[Dict[str, str]]) -> None:
    fn_index = _index_python_functions(server_files)
    routes = _extract_python_routes(server_files)
    if not routes:
        return
    get_paths = {r["path"] for r in routes if r["method"] == "GET"}

    for rt in routes:
        if rt["method"] not in ("POST", "PUT"):
            continue
        rpath = rt["path"]
        if any(tok in rpath.lower() for tok in _RECOVERY_PATH_TOKENS):
            continue
        lo, hi = _stmt_line_span(rt["stmts"], rt["line"])
        if _has_comment_marker(rt["lines"], lo, hi, "# maat-once-only:"):
            continue

        artifacts: Set[str] = set()
        called_once_only = False
        for stmt in rt["stmts"]:
            artifacts.update(_collect_artifact_keys_in_node(stmt))
            for sub in ast.walk(stmt):
                if isinstance(sub, ast.Call):
                    cname = _call_name(sub.func)
                    if cname in fn_index:
                        _, callee_node, callee_lines = fn_index[cname]
                        artifacts.update(_collect_artifact_keys_in_node(callee_node))
                        c_lo, c_hi = _stmt_line_span(callee_node.body, callee_node.lineno)
                        if _has_comment_marker(callee_lines, c_lo, c_hi, "# maat-once-only:"):
                            called_once_only = True
        if not artifacts or called_once_only:
            continue

        base_path = _normalize_create_base(rpath)
        if base_path not in get_paths and (base_path + "/list") not in get_paths:
            continue
        if not any(_is_recovery_route(other["path"], base_path) for other in routes):
            arts = ", ".join(sorted(artifacts))
            findings.append(make_finding(
                "MAAT-22",
                "MAAT-22a",
                f"Route {rt['method']} {rpath} creates {arts} with list route {base_path} but no reveal/rotate/re-deliver/email route or # maat-once-only annotation.",
                f"Add a retrieval/rotate/email route under {base_path}/... or annotate with '# maat-once-only: <reason>'.",
                rt["file"],
                rt["line"],
            ))


def _is_fn_brace(src: str, brace_idx: int) -> bool:
    """Return True if '{' at brace_idx opens a function/arrow body rather than an object literal."""
    head = src[max(0, brace_idx - 160):brace_idx].rstrip()
    if head.endswith("=>"):
        return True
    return bool(re.search(r"(?:function(?:\s+[A-Za-z_$][\w$]*)?|=>)\s*\([^)]*\)\s*$", head))


def _find_enclosing_js_block(src: str, pos: int) -> Tuple[str, Optional[str]]:
    """Extract enclosing function/callback body and its outer statement call wrapper."""
    enclosing_braces: List[int] = []
    depth = 0
    i = pos
    while i >= 0:
        ch = src[i]
        if ch == "}":
            depth += 1
        elif ch == "{":
            if depth == 0:
                enclosing_braces.append(i)
            else:
                depth -= 1
        i -= 1

    fn_brace = 0
    for idx in enclosing_braces:
        if _is_fn_brace(src, idx):
            fn_brace = idx
            break
    if fn_brace == 0 and enclosing_braces:
        fn_brace = enclosing_braces[-1]

    depth = 0
    end = len(src)
    j = fn_brace
    while j < len(src):
        ch = src[j]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth <= 0:
                end = j + 1
                break
        j += 1

    # Walk backward from fn_brace to capture outer call e.g. armedIconBtn(..., function () { ... })
    ctx_start = fn_brace
    paren_depth = 0
    k = fn_brace - 1
    limit = max(0, fn_brace - 220)
    while k >= limit:
        c = src[k]
        if c == ")":
            paren_depth += 1
        elif c == "(":
            paren_depth = max(0, paren_depth - 1)
        elif paren_depth == 0 and c in (";", "{", "}"):
            ctx_start = k + 1
            break
        ctx_start = k
        k -= 1

    header = src[ctx_start:fn_brace]
    fn_m = re.search(r"\bfunction\s+([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*$", header)
    return src[ctx_start:end], (fn_m.group(1) if fn_m else None)


def _js_has_arming_gate(text: str) -> bool:
    return any(tok in text for tok in _ARMING_GATE_TOKENS)


def _check_maat_22b(js_sources: Sequence[Tuple[str, str]], findings: List[Dict[str, str]]) -> None:
    for js_name, raw_src in js_sources:
        if not raw_src:
            continue
        clean_src = _strip_js_comments(raw_src)
        raw_lines = raw_src.splitlines()
        for m in _DESTRUCTIVE_ACTION_RE.finditer(clean_src):
            action_name = m.group(1)
            line_no = clean_src.count("\n", 0, m.start()) + 1
            raw_line = raw_lines[line_no - 1] if line_no <= len(raw_lines) else ""
            if "maat-armed:" in raw_line:
                continue
            block, fn_name = _find_enclosing_js_block(clean_src, m.start())
            if _js_has_arming_gate(block):
                continue
            if fn_name:
                call_sites = list(re.finditer(r"\b" + re.escape(fn_name) + r"\s*\(", clean_src))
                if call_sites and all(
                    _js_has_arming_gate(_find_enclosing_js_block(clean_src, cm.start())[0])
                    for cm in call_sites
                ):
                    continue
            findings.append(make_finding(
                "MAAT-22",
                "MAAT-22b",
                f"Destructive action '{action_name}' in {js_name} lacks two-step confirmation or arming gate.",
                "Gate destructive action behind armedIconBtn/armedButton, confirm(), dialog, or is-armed state.",
                js_name,
                line_no,
            ))


def _scan_brace_functions(src: str) -> List[Tuple[int, str]]:
    blocks: List[Tuple[int, str]] = []
    fn_pat = re.compile(r"\b(?:fn|function|func)\s+[A-Za-z_][\w$]*[^{;]*\{")
    for m in fn_pat.finditer(src):
        start_line = src.count("\n", 0, m.start()) + 1
        depth = 0
        pos = m.end() - 1
        while pos < len(src):
            if src[pos] == "{":
                depth += 1
            elif src[pos] == "}":
                depth -= 1
                if depth == 0:
                    blocks.append((start_line, src[m.start():pos + 1]))
                    break
            pos += 1
    return blocks


def _strip_hash_comments(src: str) -> str:
    return "\n".join(line.split("#", 1)[0] if "#" in line else line for line in src.splitlines())


def _check_webhook_block_guard(
    file_path: str,
    start_line: int,
    block: str,
    findings: List[Dict[str, str]],
    is_python: bool = False,
) -> None:
    code_only = _strip_hash_comments(block) if is_python else _strip_js_comments(block)
    if "checkout.session.completed" not in code_only:
        return
    low = code_only.lower()
    if not any(tok in low for tok in _MINT_TOKENS):
        return
    has_unpaid_guard = any(
        needle in low
        for needle in ('"unpaid"', "'unpaid'", '== "paid"', "== 'paid'", '!= "paid"', "!= 'paid'", "is_paid")
    )
    if not ("payment_status" in low and has_unpaid_guard):
        offset = block[:block.find("checkout.session.completed")].count("\n")
        findings.append(make_finding(
            "MAAT-22",
            "MAAT-22c",
            f"checkout.session.completed handler in {file_path} mints entitlement/order without guarding payment_status against 'unpaid'.",
            "Check payment_status and skip minting when payment_status == 'unpaid' (wait for async_payment_succeeded).",
            file_path,
            start_line + offset,
        ))


def _check_maat_22c(server_files: Sequence[Path], findings: List[Dict[str, str]]) -> None:
    for path in server_files:
        if not path.is_file():
            continue
        src = _read_text(path)
        if "checkout.session.completed" not in src:
            continue
        if path.suffix == ".py":
            try:
                tree = ast.parse(src, filename=str(path))
            except SyntaxError:
                continue
            lines = src.splitlines()
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    end_ln = getattr(node, "end_lineno", node.lineno)
                    fn_src = "\n".join(lines[node.lineno - 1:end_ln])
                    _check_webhook_block_guard(str(path), node.lineno, fn_src, findings, is_python=True)
        else:
            blocks = _scan_brace_functions(src)
            if blocks:
                for start_ln, block in blocks:
                    _check_webhook_block_guard(str(path), start_ln, block, findings, is_python=False)
            else:
                _check_webhook_block_guard(str(path), 1, src, findings, is_python=False)


def check_maat_22(
    html: str,
    js_files: Sequence[Tuple[str, str]],
    server_files: Sequence[Path],
) -> List[Dict[str, str]]:
    """MAAT-22: Check resource lifecycle completeness, armed destructive ops, and async payment guard."""
    findings: List[Dict[str, str]] = []
    srv_paths = [Path(p) for p in server_files]
    js_sources = _merge_js_sources(html, js_files)
    _check_maat_22a(srv_paths, findings)
    _check_maat_22b(js_sources, findings)
    _check_maat_22c(srv_paths, findings)
    return _dedup_findings(findings)


def _fn_mutation_and_auth_profile(fn_node: ast.FunctionDef) -> Tuple[bool, bool, bool]:
    calls = sorted(
        ((sub.lineno, _call_name(sub.func), _full_call_chain(sub.func)) for sub in ast.walk(fn_node) if isinstance(sub, ast.Call)),
        key=lambda item: item[0],
    )
    first_mut: Optional[int] = None
    first_auth: Optional[int] = None
    has_guard = False
    for ln, cname, chain in calls:
        if _is_auth_call_name(cname) and first_auth is None:
            first_auth = ln
        if _is_mutating_call_name(cname) and first_mut is None:
            first_mut = ln
        if cname == "compare_digest" or "rate_limit" in chain.lower():
            has_guard = True
    for sub in ast.walk(fn_node):
        if isinstance(sub, ast.Name) and ("rate_limit" in sub.id.lower() or sub.id == "token_hash"):
            has_guard = True
    mutates = first_mut is not None
    auth_ok = first_auth is not None and (first_mut is None or first_auth <= first_mut)
    return mutates, auth_ok, has_guard


def _check_maat_23a(server_files: Sequence[Path], findings: List[Dict[str, str]]) -> None:
    fn_index = _index_python_functions(server_files)
    fn_profiles = {name: _fn_mutation_and_auth_profile(node) for name, (_, node, _) in fn_index.items()}
    for rt in _extract_python_routes(server_files):
        if rt["method"] not in ("POST", "PUT", "DELETE", "PATCH"):
            continue
        lo, hi = _stmt_line_span(rt["stmts"], rt["line"])
        if _has_comment_marker(rt["lines"], lo, hi, "# maat-public:"):
            continue
        calls: List[Tuple[int, str]] = []
        for stmt in rt["stmts"]:
            for sub in ast.walk(stmt):
                if isinstance(sub, ast.Call):
                    calls.append((sub.lineno, _call_name(sub.func)))
        calls.sort(key=lambda item: item[0])

        first_auth: Optional[int] = None
        first_mut: Optional[int] = None
        callee_auth_ok = False
        callee_rate_crypto = False
        for ln, cname in calls:
            if _is_auth_call_name(cname) and first_auth is None:
                first_auth = ln
            if _is_mutating_call_name(cname) and first_mut is None:
                first_mut = ln
            if cname in fn_profiles:
                c_mut, c_auth, c_guard = fn_profiles[cname]
                if c_mut and first_mut is None:
                    first_mut = ln
                if c_auth:
                    callee_auth_ok = True
                if c_guard:
                    callee_rate_crypto = True

        if first_mut is None:
            continue
        if (first_auth is not None and first_auth <= first_mut) or (callee_auth_ok and first_auth is None):
            continue
        if any(seg in rt["path"].lower() for seg in _PUBLIC_AUTH_SEGMENTS) and callee_rate_crypto:
            continue
        findings.append(make_finding(
            "MAAT-23",
            "MAAT-23a",
            f"Mutating route {rt['method']} {rt['path']} lacks an auth check before state mutation and has no # maat-public annotation.",
            "Invoke _auth/_auth_any/_authenticate/require/verify_* before mutating calls, or annotate '# maat-public: <reason>'.",
            rt["file"],
            rt["line"],
        ))


def _is_sanitized_expr(expr: ast.AST) -> bool:
    if isinstance(expr, ast.Call):
        cname = _call_name(expr.func)
        chain = _full_call_chain(expr.func).lower()
        return (
            cname in _SAFE_CALL_NAMES
            or chain.startswith(("hashlib.", "hmac."))
            or _is_safe_derived_name(cname)
            or cname.endswith(("_redact", "_mask"))
        )
    return False


def _expr_tainted_names(expr: ast.AST, tainted_vars: Set[str], tainted_dicts: Set[str]) -> Set[str]:
    if _is_sanitized_expr(expr):
        return set()
    hits: Set[str] = set()
    if isinstance(expr, ast.Name):
        if not _is_safe_derived_name(expr.id) and (expr.id in tainted_vars or expr.id in tainted_dicts):
            hits.add(expr.id)
        return hits
    if isinstance(expr, ast.Dict):
        for v in expr.values:
            if v is not None:
                hits.update(_expr_tainted_names(v, tainted_vars, tainted_dicts))
        return hits
    if isinstance(expr, ast.JoinedStr):
        for val in expr.values:
            if isinstance(val, ast.FormattedValue):
                hits.update(_expr_tainted_names(val.value, tainted_vars, tainted_dicts))
        return hits
    if isinstance(expr, ast.Call):
        if isinstance(expr.func, ast.Attribute) and expr.func.attr == "get" and expr.args:
            arg0 = expr.args[0]
            if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str) and arg0.value in _TAINTED_VARS:
                hits.add(arg0.value)
        for a in expr.args:
            hits.update(_expr_tainted_names(a, tainted_vars, tainted_dicts))
        for kw in expr.keywords:
            hits.update(_expr_tainted_names(kw.value, tainted_vars, tainted_dicts))
        return hits
    if isinstance(expr, ast.Subscript):
        if isinstance(expr.slice, ast.Constant) and isinstance(expr.slice.value, str):
            key_str = expr.slice.value
            if key_str in _TAINTED_VARS:
                hits.add(key_str)
                return hits
            if _is_safe_derived_name(key_str):
                return set()
        hits.update(_expr_tainted_names(expr.value, tainted_vars, tainted_dicts))
        return hits
    for child in ast.iter_child_nodes(expr):
        hits.update(_expr_tainted_names(child, tainted_vars, tainted_dicts))
    return hits


def _expr_has_url_query_taint(expr: ast.AST) -> Optional[str]:
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        m = _URL_QUERY_TAINT_RE.search(expr.value)
        return m.group(1) if m else None
    if isinstance(expr, ast.JoinedStr):
        joined = "".join(
            v.value if isinstance(v, ast.Constant) and isinstance(v.value, str) else "{}"
            for v in expr.values
        )
        m = _URL_QUERY_TAINT_RE.search(joined)
        return m.group(1) if m else None
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Mod)):
        return _expr_has_url_query_taint(expr.left) or _expr_has_url_query_taint(expr.right)
    return None


def _update_taint_for_assign(
    target: ast.AST,
    value: ast.AST,
    tainted_vars: Set[str],
    tainted_dicts: Set[str],
) -> None:
    rhs_taint = _expr_tainted_names(value, tainted_vars, tainted_dicts)
    if isinstance(target, ast.Name):
        tname = target.id
        if _is_safe_derived_name(tname) or _is_sanitized_expr(value):
            tainted_vars.discard(tname)
            tainted_dicts.discard(tname)
        elif isinstance(value, ast.Dict) and rhs_taint:
            tainted_dicts.add(tname)
        elif rhs_taint or (tname in _TAINTED_VARS and not (isinstance(value, ast.Constant) and value.value in (None, ""))):
            tainted_vars.add(tname)
    elif isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name):
        key_ok = (
            isinstance(target.slice, ast.Constant)
            and isinstance(target.slice.value, str)
            and _is_safe_derived_name(target.slice.value)
        )
        if rhs_taint and not key_ok:
            tainted_dicts.add(target.value.id)


def _check_taint_in_stmt_list(
    stmts: Sequence[ast.stmt],
    file_path: str,
    tainted_vars: Set[str],
    tainted_dicts: Set[str],
    findings: List[Dict[str, str]],
) -> None:
    for stmt in stmts:
        for sub in ast.walk(stmt):
            if isinstance(sub, (ast.Constant, ast.JoinedStr, ast.BinOp)):
                qparam = _expr_has_url_query_taint(sub)
                if qparam:
                    findings.append(make_finding(
                        "MAAT-23", "MAAT-23b",
                        f"Sensitive parameter '?{qparam}=' placed in URL query string.",
                        "Pass secrets/PII in POST request bodies or Authorization headers, never URL query strings.",
                        file_path, getattr(sub, "lineno", stmt.lineno),
                    ))
                    break

        for sub in ast.walk(stmt):
            if not isinstance(sub, ast.Call):
                continue
            cname = _call_name(sub.func)
            chain = _full_call_chain(sub.func).lower()
            is_audit = cname == "append_audit"
            is_log = cname in _LOGGING_METHODS and ("log" in chain or chain.startswith(("logging.", "logger.")))
            is_print = isinstance(sub.func, ast.Name) and sub.func.id == "print"
            if is_audit or is_log or is_print:
                leaked: Set[str] = set()
                for arg in sub.args:
                    leaked.update(_expr_tainted_names(arg, tainted_vars, tainted_dicts))
                for kw in sub.keywords:
                    leaked.update(_expr_tainted_names(kw.value, tainted_vars, tainted_dicts))
                if leaked:
                    sink = "append_audit" if is_audit else ("print" if is_print else chain)
                    vlist = ", ".join(sorted(leaked))
                    findings.append(make_finding(
                        "MAAT-23", "MAAT-23b",
                        f"Plaintext secret/PII ({vlist}) flows directly into {sink}().",
                        f"Replace raw {vlist} with an HMAC/SHA-256 digest (*_hmac / *_hash) or boolean presence flag.",
                        file_path, sub.lineno,
                    ))

        if isinstance(stmt, ast.Assign):
            for tgt in stmt.targets:
                _update_taint_for_assign(tgt, stmt.value, tainted_vars, tainted_dicts)
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            _update_taint_for_assign(stmt.target, stmt.value, tainted_vars, tainted_dicts)

        if isinstance(stmt, ast.If):
            _check_taint_in_stmt_list(stmt.body, file_path, set(tainted_vars), set(tainted_dicts), findings)
            if stmt.orelse:
                _check_taint_in_stmt_list(stmt.orelse, file_path, set(tainted_vars), set(tainted_dicts), findings)
        elif isinstance(stmt, ast.Try):
            for branch in [stmt.body, *(h.body for h in stmt.handlers), stmt.orelse, stmt.finalbody]:
                if branch:
                    _check_taint_in_stmt_list(branch, file_path, set(tainted_vars), set(tainted_dicts), findings)
        elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith)):
            _check_taint_in_stmt_list(stmt.body, file_path, set(tainted_vars), set(tainted_dicts), findings)


def _check_maat_23b(
    js_files: Sequence[Tuple[str, str]],
    server_files: Sequence[Path],
    findings: List[Dict[str, str]],
) -> None:
    for path in server_files:
        if path.suffix != ".py" or not path.is_file():
            continue
        try:
            tree = ast.parse(_read_text(path), filename=str(path))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                all_args = list(node.args.posonlyargs) + list(node.args.args) + list(node.args.kwonlyargs)
                init_taint = {
                    a.arg for a in all_args
                    if a.arg in _TAINTED_VARS and not _is_safe_derived_name(a.arg)
                }
                _check_taint_in_stmt_list(node.body, str(path), init_taint, set(), findings)

    for js_name, js_src in js_files:
        if not js_src:
            continue
        clean = _strip_js_comments(js_src)
        for m in _URL_QUERY_TAINT_RE.finditer(clean):
            findings.append(make_finding(
                "MAAT-23", "MAAT-23b",
                f"Sensitive parameter '?{m.group(1)}=' leaked in JS URL query string ({js_name}).",
                "Send credentials/emails in POST JSON bodies or headers, never URL query strings.",
                js_name, clean.count("\n", 0, m.start()) + 1,
            ))


def _dict_has_literal_ok_true(d: ast.Dict) -> bool:
    return any(
        isinstance(k, ast.Constant) and k.value == "ok" and isinstance(v, ast.Constant) and v.value is True
        for k, v in zip(d.keys, d.values)
    )


def _fn_returns_ok_true_unconditionally(fn_node: ast.FunctionDef, st_var: str) -> bool:
    ok_true_vars: Set[str] = set()
    for sub in ast.walk(fn_node):
        if isinstance(sub, ast.Assign) and isinstance(sub.value, ast.Dict) and _dict_has_literal_ok_true(sub.value):
            for tgt in sub.targets:
                if isinstance(tgt, ast.Name):
                    ok_true_vars.add(tgt.id)
    has_ok_true = False
    for sub in ast.walk(fn_node):
        if not isinstance(sub, ast.Return) or sub.value is None:
            continue
        elts = list(sub.value.elts) if isinstance(sub.value, (ast.Tuple, ast.List)) else [sub.value]
        for elt in elts:
            if isinstance(elt, ast.Dict) and _dict_has_literal_ok_true(elt):
                has_ok_true = True
                if st_var != "_" and any(
                    isinstance(inner, ast.Name) and inner.id == st_var
                    for inner in ast.walk(sub.value)
                ):
                    return False
            elif isinstance(elt, ast.Name) and elt.id in ok_true_vars:
                has_ok_true = True
    return has_ok_true


def _check_maat_23c(server_files: Sequence[Path], findings: List[Dict[str, str]]) -> None:
    for path in server_files:
        if path.suffix != ".py" or not path.is_file():
            continue
        try:
            tree = ast.parse(_read_text(path), filename=str(path))
        except SyntaxError:
            continue
        for fn_node in ast.walk(tree):
            if not isinstance(fn_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for sub in ast.walk(fn_node):
                if not isinstance(sub, ast.Assign) or len(sub.targets) != 1:
                    continue
                tgt = sub.targets[0]
                if not isinstance(tgt, (ast.Tuple, ast.List)) or len(tgt.elts) != 2 or not isinstance(tgt.elts[0], ast.Name):
                    continue
                if not isinstance(sub.value, ast.Call) or _call_name(sub.value.func) != "post_json":
                    continue
                st_name = tgt.elts[0].id
                loads_after = sum(
                    1 for node in ast.walk(fn_node)
                    if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
                    and node.id == st_name and getattr(node, "lineno", 0) > sub.lineno
                )
                if (st_name == "_" or loads_after == 0) and _fn_returns_ok_true_unconditionally(fn_node, st_name):
                    findings.append(make_finding(
                        "MAAT-23", "MAAT-23c",
                        f"Upstream post_json() status '{st_name}' is discarded/unchecked while {fn_node.name}() returns ok=True unconditionally.",
                        "Capture upstream status, check 200 <= st < 300 (or fail closed), and surface status in the response.",
                        str(path), sub.lineno,
                    ))


def check_maat_23(
    js_files: Sequence[Tuple[str, str]],
    server_files: Sequence[Path],
) -> List[Dict[str, str]]:
    """MAAT-23: Zero-trust mutating route auth, PII/secret taint sinks, and silent upstream swallow."""
    findings: List[Dict[str, str]] = []
    srv_paths = [Path(p) for p in server_files]
    _check_maat_23a(srv_paths, findings)
    _check_maat_23b(js_files, srv_paths, findings)
    _check_maat_23c(srv_paths, findings)
    return _dedup_findings(findings)
