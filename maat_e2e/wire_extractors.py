"""MAAT-21 polyglot AST/token route and server contract extractors (stdlib, 7-bit ASCII)."""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Set, Tuple

_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
_JS_SKIP_R = frozenset({"res", "req", "console", "Object", "Array", "Math", "JSON", "Promise", "document", "window", "location", "history", "localStorage", "sessionStorage", "URLSearchParams"})
_RS_SKIP = frozenset({"let", "if", "else", "match", "for", "while", "return", "read_json_body", "write_resp", "parse_qparam", "from_utf8_lossy", "as_bytes", "to_owned", "unwrap_or", "unwrap_or_else", "is_some", "is_none", "trim", "clone"})
_BODY_VARS = frozenset({"body", "payload", "data", "req_json", "raw_body"})
_RE_PREV = frozenset("=([{:;,!&|?+-*%<>~^")
_PY_SKIP_CALLS = frozenset({"_send_json", "_send_bytes", "_auth", "_auth_any", "_authenticate", "encode"})

_CL_BODY = (
    r"(\n)"
    r"|(?:[ \t\r]+|//[^\n]*)+"
    r"|(/\*[\s\S]*?\*/)"
    r'|(r#*")'
    r'|({STR_PAT})'
    r"|({ID_PAT})"
    r"|([0-9][A-Za-z0-9_.]*)"
    r"|(\.\.\.|===|!==|==|!=|<=|>=|=>|->|::|&&|\|\||\?\.|\?\?)"
    r"|(.)"
)
_CL_RE = re.compile(_CL_BODY.format(
    STR_PAT=r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|`(?:\\.|[^`\\])*`',
    ID_PAT=r"[A-Za-z_$][A-Za-z0-9_$]*",
))
_RS_RE = re.compile(_CL_BODY.format(
    STR_PAT=r'"(?:\\.|[^"\\])*"|\'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|.)|[^\'\\\n])\'',
    ID_PAT=r"'?[A-Za-z_$][A-Za-z0-9_$]*",
))

_PY_ROUTE_COMMENT_RE = re.compile(r"#\s*maat-route:\s*([A-Za-z]+)\s+(/\S*)")
_ACTIX_ATTR_RE = re.compile(
    r'#\[\s*(?:[A-Za-z_][A-Za-z0-9_]*::)?'
    r'(get|post|put|delete|patch|head|options)\(\s*"([^"]+)"[^)]*\)\s*\]'
    r'(?:\s*#\[[^\]]*\])*\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)'
)
_GO_HANDLE_RE = re.compile(
    r'(?:\b\w+\.)?Handle(?:Func)?\(\s*"([^"]+)"\s*,\s*([A-Za-z0-9_.]+|\bfunc\b)'
    r'(?:[^\n;]*?\.Methods\(\s*([^)]+)\))?'
)
_GO_METHOD_RE = re.compile(
    r'\b\w+\.(Get|Post|Put|Delete|Patch|Head|GET|POST|PUT|DELETE|PATCH|HEAD)'
    r'\(\s*"(/[^"]*)"\s*,\s*([A-Za-z0-9_.]+|\bfunc\b)'
)
_GO_METHODS_STR_RE = re.compile(r'"([A-Za-z]+)"')

_RS_UNWRAP_ROOT_RE = re.compile(r'\broot\s*\.get\(\s*"([^"]+)"\s*\)\s*\.unwrap_or')
_RS_LET_RE = re.compile(
    r'let\s+(?:Some\(\s*)?([A-Za-z_][A-Za-z0-9_]*)\)?\s*=\s*'
    r'([^\n;]+?(?:(?:\n\s+\.[^\n;]+)*?))(?:\s*;|\s+else\s*\{)'
)
_RS_GET_KEY_RE = re.compile(
    r'(?:root|p_src|obj|body|payload|data|json|req|input|val|params|v)\s*\.get\(\s*"([^"]+)"\s*\)'
)
_RS_STR_FIELD_RE = re.compile(r'json_str_field\(\s*[A-Za-z_][A-Za-z0-9_]*\s*,\s*"([^"]+)"\s*\)')
_RS_FALLBACK_RE = re.compile(
    r'\.unwrap_or\(\s*"[^"]+"\s*\)|\.unwrap_or\(\s*[A-Za-z_][A-Za-z0-9_]*\s*\)|\.unwrap_or_else\('
)
_RS_FB_VAR_RE = re.compile(r'\.unwrap_or\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)')
_RS_ELSE_400_RE = re.compile(
    r'else\s*\{[^}]*(?:return\s+(?:\(\s*"400|\(\s*StatusCode|StatusCode|HttpResponse::BadRequest|Err\()|StatusCode::(?:BAD_REQUEST|UNPROCESSABLE_ENTITY))'
)
_RS_IF_400_RE = re.compile(
    r'if\s+(?:!is_valid_[A-Za-z0-9_]+\([^)]*\b([A-Za-z_][A-Za-z0-9_]*)\b|([A-Za-z_][A-Za-z0-9_]*)\.is_empty\(\))'
    r'[^}]{0,160}(?:return\s+(?:\(\s*"400|\(\s*StatusCode|StatusCode|HttpResponse::BadRequest|Err\()|StatusCode::(?:BAD_REQUEST|UNPROCESSABLE_ENTITY))',
    re.DOTALL,
)
_RS_IS_VALID_CALL_RE = re.compile(r'!\s*(is_valid_[A-Za-z0-9_]+)\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)')
_RS_MATCHES_RE = re.compile(r'matches!\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)(?:\s*\.(?:as_str|trim)\(\))?\s*,([^)]+)\)')
_RS_MATCHES_FN_RE = re.compile(r'matches!\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s*,([\s\S]+?)\)')
_RS_MATCH_RE = re.compile(r'match\s+([A-Za-z_][A-Za-z0-9_]*)(?:\.as_str\(\))?\s*\{')
_RS_DELEGATE_RE = re.compile(r'self\.([A-Za-z_][A-Za-z0-9_]*)\s*\(')
_RS_RESP_200_RE = re.compile(
    r'\(\s*"200 OK"\s*,\s*(?:format!\(\s*"((?:\\.|[^"])*)"|"(?:\\.|[^"])*"\s*\))'
)
_RS_DYN_BRACE_RE = re.compile(r'\{[A-Za-z_][A-Za-z0-9_]*\}\s*\}')
_RS_JSON_KEY_RE = re.compile(r'"([A-Za-z_][A-Za-z0-9_]*)"\s*:')
_STR_LIT_RE = re.compile(r'"([^"]+)"')


def _scan_regex_literal(src: str, start: int, n: int) -> Optional[int]:
    j, in_class = start, False
    while j < n and src[j] != "\n":
        ch = src[j]
        if ch == "\\":
            j += 2
            continue
        if ch == "[":
            in_class = True
        elif ch == "]":
            in_class = False
        elif ch == "/" and not in_class:
            j += 1
            while j < n and src[j].isalpha():
                j += 1
            return j
        j += 1
    return None


def _tokenize_clike(src: str, rust: bool = False) -> List[Tuple[str, str, int]]:
    toks: List[Tuple[str, str, int]] = []
    append = toks.append
    line, pos, n = 1, 0, len(src)
    finditer = (_RS_RE if rust else _CL_RE).finditer
    while pos < n:
        restarted = False
        for m in finditer(src, pos):
            li = m.lastindex
            if li is None:
                continue
            if li == 5:
                append(("ident", m.group(), line))
            elif li == 8 or li == 7:
                pv = m.group()
                if (
                    li == 8
                    and pv == "/"
                    and m.end() < n
                    and src[m.end()] not in ("/", "*")
                    and (
                        not toks
                        or (toks[-1][0] == "punct" and toks[-1][1] in _RE_PREV)
                        or (toks[-1][0] == "ident" and toks[-1][1] in ("return", "typeof", "case"))
                    )
                ):
                    end_re = _scan_regex_literal(src, m.end(), n)
                    if end_re is not None:
                        append(("regex", src[m.start():end_re], line))
                        pos = end_re
                        restarted = True
                        break
                append(("punct", pv, line))
            elif li == 1:
                line += 1
            elif li == 4:
                s = m.group()
                append(("tmpl" if s[0] == "`" else "str", s, line))
                if "\n" in s:
                    line += s.count("\n")
            elif li == 6:
                append(("num", m.group(), line))
            elif li == 2:
                line += m.group().count("\n")
            elif li == 3:
                ep = '"' + ("#" * (len(m.group()) - 2))
                ei = src.find(ep, m.end())
                if ei >= 0:
                    body = src[m.end():ei]
                    append(("str", '"' + body + '"', line))
                    if "\n" in body:
                        line += body.count("\n")
                    pos = ei + len(ep)
                    restarted = True
                    break
                append(("ident", "r", line))
        if not restarted:
            break
    return toks


def _unquote(raw: str) -> str:
    if len(raw) >= 2 and raw[0] in ('"', "'", "`") and raw[-1] == raw[0]:
        s = raw[1:-1]
        if raw[0] == "`":
            return s
        return s.replace("\\\\", "\\").replace('\\"', '"').replace("\\'", "'").replace("\\n", "\n")
    return raw


def _split_args(toks: Sequence[Tuple[str, str, int]], oi: int) -> Tuple[List[List[Tuple[str, str, int]]], int]:
    args: List[List[Tuple[str, str, int]]] = []
    cur: List[Tuple[str, str, int]] = []
    depth, i, n = 1, oi + 1, len(toks)
    while i < n and depth > 0:
        tk, tv, tl = toks[i]
        if tk == "punct" and tv in ("(", "[", "{"):
            depth += 1
        elif tk == "punct" and tv in (")", "]", "}"):
            depth -= 1
            if depth == 0:
                if cur or args:
                    args.append(cur)
                return args, i
        elif depth == 1 and tk == "punct" and tv == ",":
            args.append(cur)
            cur = []
            i += 1
            continue
        cur.append((tk, tv, tl))
        i += 1
    if cur:
        args.append(cur)
    return args, i


def _find_match(toks: Sequence[Tuple[str, str, int]], oi: int, oc: str, cc: str) -> int:
    depth = 0
    for j in range(oi, len(toks)):
        if toks[j][0] == "punct":
            depth += (toks[j][1] == oc) - (toks[j][1] == cc)
            if depth == 0:
                return j
    return len(toks) - 1


def _py_str(node: Optional[ast.AST]) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _py_strs(node: Optional[ast.AST]) -> List[str]:
    if node is None:
        return []
    s = _py_str(node)
    if s is not None:
        return [s]
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return [v for v in (_py_str(e) for e in node.elts) if v is not None]
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in ("frozenset", "set", "tuple", "list")
        and node.args
    ):
        return _py_strs(node.args[0])
    return []


def _mk_route(method: str, path: str, fw: str, handler: str, fp: Path, line: Any) -> Dict[str, Any]:
    return {"method": method, "path": path, "framework": fw, "handler": handler, "file": str(fp), "line": str(line)}


_SKIP_AST = (ast.Constant, ast.Name, ast.expr_context, ast.operator, ast.unaryop, ast.cmpop, ast.boolop)


def _walk_py(root: ast.AST) -> List[ast.AST]:
    out: List[ast.AST] = []
    stack: List[ast.AST] = [root]
    while stack:
        cur = stack.pop()
        out.append(cur)
        for ch in reversed(list(ast.iter_child_nodes(cur))):
            if not isinstance(ch, _SKIP_AST):
                stack.append(ch)
    return out


def _new_contract(fp: str, ln: str, handler: str) -> Dict[str, Any]:
    return {
        "file": fp, "line": ln, "handler": handler,
        "req_groups": [], "read_keys": set(), "unwrapped": set(),
        "enums": {}, "resp_keys": None, "arms": {},
    }


def _has_path_expr(node: ast.AST) -> bool:
    if isinstance(node, ast.Name):
        return "path" in node.id
    if isinstance(node, ast.Attribute):
        return "path" in node.attr
    return "path" in ast.dump(node)


def _py_cond_routes(cond: ast.AST) -> List[str]:
    if isinstance(cond, ast.Compare) and len(cond.comparators) == 1 and _has_path_expr(cond.left):
        op = cond.ops[0]
        if isinstance(op, ast.Eq):
            s = _py_str(cond.comparators[0])
            return [s] if (s and s.startswith("/")) else []
        if isinstance(op, ast.In):
            return [s for s in _py_strs(cond.comparators[0]) if s.startswith("/")]
    if isinstance(cond, ast.BoolOp):
        if isinstance(cond.op, ast.And):
            pref, suff = None, None
            for v in cond.values:
                if isinstance(v, ast.Call) and isinstance(v.func, ast.Attribute) and v.args:
                    s = _py_str(v.args[0])
                    if v.func.attr == "startswith" and s and s.startswith("/"):
                        pref = s
                    elif v.func.attr == "endswith" and s:
                        suff = s
            if pref and suff:
                return [pref.rstrip("/") + "/{}" + suff]
        out: List[str] = []
        for v in cond.values:
            out.extend(_py_cond_routes(v))
        return out
    if isinstance(cond, ast.Call) and isinstance(cond.func, ast.Attribute) and cond.func.attr == "startswith" and cond.args:
        s = _py_str(cond.args[0])
        if s and s.startswith("/"):
            return [s.rstrip("/") + "/{}"]
    return []


def _first_call_attr(stmts: Sequence[ast.stmt]) -> str:
    stack: List[ast.AST] = list(reversed(stmts))
    while stack:
        cur = stack.pop()
        if isinstance(cur, ast.If):
            continue
        if isinstance(cur, ast.Call) and isinstance(cur.func, ast.Attribute):
            if cur.func.attr not in _PY_SKIP_CALLS:
                return cur.func.attr
        for ch in reversed(list(ast.iter_child_nodes(cur))):
            stack.append(ch)
    return ""


def _iter_py_defs(node: ast.AST) -> List[ast.FunctionDef | ast.AsyncFunctionDef]:
    out: List[ast.FunctionDef | ast.AsyncFunctionDef] = []
    stack: List[ast.AST] = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef)):
            out.append(cur)
        if isinstance(cur, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            for st in reversed(cur.body):
                stack.append(st)
    return out


def _extract_py_routes(path: Path, src: str, tree: ast.AST) -> Tuple[List[Dict[str, Any]], List[str]]:
    routes: List[Dict[str, Any]] = []
    prefixes: List[str] = []
    r_prefs: Dict[str, str] = {}
    for m in _PY_ROUTE_COMMENT_RE.finditer(src):
        routes.append(_mk_route(m.group(1).upper(), m.group(2), "python_comment", "", path, src[:m.start()].count("\n") + 1))
    for st in getattr(tree, "body", []):
        if isinstance(st, ast.Assign) and isinstance(st.value, ast.Call):
            fn = st.value.func
            fnm = fn.id if isinstance(fn, ast.Name) else (fn.attr if isinstance(fn, ast.Attribute) else "")
            if fnm in ("APIRouter", "Blueprint"):
                pref = next((_py_str(kw.value) or "" for kw in st.value.keywords if kw.arg in ("prefix", "url_prefix")), "")
                if pref:
                    for t in st.targets:
                        if isinstance(t, ast.Name):
                            r_prefs[t.id] = pref
                            prefixes.append(pref)
    for node in _iter_py_defs(tree):
        for dec in node.decorator_list:
            if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute):
                continue
            attr = dec.func.attr.lower()
            obj = dec.func.value.id if isinstance(dec.func.value, ast.Name) else ""
            pref = r_prefs.get(obj, "")
            rp = _py_str(dec.args[0]) if dec.args else next((_py_str(k.value) for k in dec.keywords if k.arg == "path"), None)
            if not rp:
                continue
            full = (pref.rstrip("/") + "/" + rp.lstrip("/")) if pref and not rp.startswith(pref) else rp
            if attr in ("get", "post", "put", "delete", "patch", "head", "options"):
                fw = "fastapi" if (isinstance(node, ast.AsyncFunctionDef) or "router" in obj) else "flask"
                routes.append(_mk_route(attr.upper(), full, fw, node.name, path, node.lineno))
            elif attr in ("route", "api_route"):
                ms = next(([x.upper() for x in _py_strs(k.value)] for k in dec.keywords if k.arg == "methods"), []) or ["GET"]
                fw = "fastapi" if attr == "api_route" else "flask"
                for meth in ms:
                    routes.append(_mk_route(meth, full, fw, node.name, path, node.lineno))
        if node.name.startswith("do_") and node.name[3:].upper() in _METHODS:
            meth = node.name[3:].upper()
            for sub in _walk_py(node):
                if isinstance(sub, ast.If):
                    matched = _py_cond_routes(sub.test)
                    if not matched:
                        continue
                    hn = _first_call_attr(sub.body)
                    for rp in matched:
                        routes.append(_mk_route(meth, rp, "python_stdlib", hn, path, sub.lineno))
    return routes, prefixes


def _extract_js_routes_file(path: Path, toks: Sequence[Tuple[str, str, int]]) -> Tuple[List[Dict[str, Any]], List[str]]:
    routes: List[Dict[str, Any]] = []
    prefixes: List[str] = []
    i, n = 0, len(toks)
    while i < n:
        tk, tv, tl = toks[i]
        if (
            tk == "ident"
            and tv in ("get", "post", "put", "delete", "patch", "head", "options", "all")
            and i >= 2 and toks[i - 1][1] == "." and i + 1 < n and toks[i + 1][1] == "("
        ):
            recv = toks[i - 2][1] if toks[i - 2][0] == "ident" else ""
            if recv not in _JS_SKIP_R:
                args, ep = _split_args(toks, i + 1)
                if len(args) >= 2 and len(args[0]) == 1 and args[0][0][0] in ("str", "tmpl"):
                    rp = _unquote(args[0][0][1])
                    a1 = args[1][0] if args[1] else ("", "", 0)
                    if rp.startswith("/") and (a1[0] == "ident" or (a1[0] == "punct" and a1[1] == "(")):
                        h = a1[1] if (a1[0] == "ident" and a1[1] not in ("function", "async")) else ""
                        routes.append(_mk_route("ANY" if tv == "all" else tv.upper(), rp, "hono" if "hono" in recv.lower() else "express", h, path, tl))
                        i = ep + 1
                        continue
        elif tk == "ident" and tv == "route" and i >= 2 and toks[i - 1][1] == "." and i + 1 < n and toks[i + 1][1] == "(":
            args, ep = _split_args(toks, i + 1)
            if args and len(args[0]) == 1 and args[0][0][0] in ("str", "tmpl"):
                rp = _unquote(args[0][0][1])
                if rp.startswith("/"):
                    j = ep + 1
                    while j + 2 < n and toks[j][1] == "." and toks[j + 1][0] == "ident" and toks[j + 2][1] == "(":
                        mn = toks[j + 1][1].lower()
                        if mn in ("get", "post", "put", "delete", "patch"):
                            ma, mend = _split_args(toks, j + 2)
                            h = ma[0][0][1] if (ma and ma[0] and ma[0][0][0] == "ident" and ma[0][0][1] not in ("function", "async")) else ""
                            routes.append(_mk_route(mn.upper(), rp, "express", h, path, toks[j + 1][2]))
                            j = mend + 1
                            continue
                        break
        elif tk == "ident" and tv == "use" and i >= 2 and toks[i - 1][1] == "." and i + 1 < n and toks[i + 1][1] == "(":
            args, _ = _split_args(toks, i + 1)
            if len(args) >= 2 and len(args[0]) == 1 and args[0][0][0] == "str" and _unquote(args[0][0][1]).startswith("/"):
                prefixes.append(_unquote(args[0][0][1]))
        i += 1
    return routes, prefixes


def _has_rust_route_hint(src: str) -> bool:
    if ".route(" in src or ".strip_prefix(" in src or ".nest(" in src:
        return True
    if "#[" in src and any(m in src for m in ("get(", "post(", "put(", "delete(", "patch(", "head(", "options(")):
        return True
    return '"/' in src and "=>" in src


def _extract_rust_routes(path: Path, src: str, toks: Sequence[Tuple[str, str, int]]) -> Tuple[List[Dict[str, Any]], List[str]]:
    routes: List[Dict[str, Any]] = []
    prefixes: List[str] = []
    n = len(toks)
    for i in range(n - 3):
        if toks[i][1] == "." and toks[i + 1][1] in ("strip_prefix", "nest") and toks[i + 2][1] == "(":
            args, _ = _split_args(toks, i + 2)
            if args and args[0] and args[0][0][0] == "str" and _unquote(args[0][0][1]).startswith("/"):
                prefixes.append(_unquote(args[0][0][1]))
        elif toks[i][1] == "." and toks[i + 1][1] == "route" and toks[i + 2][1] == "(":
            args, _ = _split_args(toks, i + 2)
            if len(args) >= 2 and len(args[0]) == 1 and args[0][0][0] == "str" and _unquote(args[0][0][1]).startswith("/"):
                rp, a1 = _unquote(args[0][0][1]), args[1]
                for j, (ak, av, al) in enumerate(a1):
                    if ak == "ident" and av in ("get", "post", "put", "delete", "patch", "head", "any") and j + 1 < len(a1) and a1[j + 1][1] == "(":
                        ha, _ = _split_args(a1, j + 1)
                        hn = next((hv for hk, hv, _ in reversed(ha[0]) if hk == "ident"), "") if ha and ha[0] else ""
                        routes.append(_mk_route("ANY" if av == "any" else av.upper(), rp, "axum", hn, path, al))
        elif toks[i][1] == "(" and i + 4 < n and toks[i + 1][0] == "str":
            args, cp = _split_args(toks, i)
            if len(args) == 2 and cp + 1 < n and toks[cp + 1][1] == "=>":
                a0, a1 = args[0], args[1]
                rp, meths = "", []
                if len(a0) == 1 and a0[0][0] == "str" and _unquote(a0[0][1]).startswith("/") and a1 and all(t[0] == "str" or t[1] == "|" for t in a1):
                    rp = _unquote(a0[0][1])
                    meths = [_unquote(t[1]).upper() for t in a1 if t[0] == "str"]
                elif len(a1) == 1 and a1[0][0] == "str" and _unquote(a1[0][1]).startswith("/") and a0 and all(t[0] == "str" or t[1] == "|" for t in a0):
                    cand = [_unquote(t[1]).upper() for t in a0 if t[0] == "str"]
                    if cand and all(m in _METHODS for m in cand):
                        rp, meths = _unquote(a1[0][1]), cand
                if rp and meths:
                    if cp + 2 < n and toks[cp + 2][1] == "{":
                        ae = _find_match(toks, cp + 2, "{", "}")
                    else:
                        ae, dp = cp + 2, 0
                        while ae < n:
                            tv = toks[ae][1]
                            if tv in ("(", "[", "{"):
                                dp += 1
                            elif tv in (")", "]", "}"):
                                if dp == 0:
                                    break
                                dp -= 1
                            elif tv == "," and dp == 0:
                                break
                            ae += 1
                    hn = next(
                        (toks[k][1] for k in range(cp + 2, min(ae, n - 1)) if toks[k][0] == "ident" and toks[k + 1][1] == "(" and toks[k][1] not in _RS_SKIP and not toks[k][1][0].isupper()),
                        "",
                    )
                    for m in meths:
                        routes.append(_mk_route(m, rp, "rust_match", hn, path, toks[i][2]))
    for m in _ACTIX_ATTR_RE.finditer(src):
        routes.append(_mk_route(m.group(1).upper(), m.group(2), "actix", m.group(3), path, src[:m.start()].count("\n") + 1))
    return routes, prefixes


def _extract_go_routes(path: Path, src: str) -> Tuple[List[Dict[str, Any]], List[str]]:
    routes: List[Dict[str, Any]] = []
    for m in _GO_HANDLE_RE.finditer(src):
        ln, pat = str(src[:m.start()].count("\n") + 1), m.group(1).strip()
        h = "" if m.group(2) == "func" else m.group(2).split(".")[-1]
        if " " in pat:
            mp, rp = pat.split(None, 1)
            ms = [mp.upper()]
        elif m.group(3):
            rp = pat
            ms = [x.upper() for x in _GO_METHODS_STR_RE.findall(m.group(3))] or ["ANY"]
        else:
            rp, ms = pat, ["ANY"]
        if rp.startswith("/"):
            for meth in ms:
                routes.append(_mk_route(meth, rp, "go_http", h, path, ln))
    for m in _GO_METHOD_RE.finditer(src):
        h = "" if m.group(3) == "func" else m.group(3).split(".")[-1]
        routes.append(_mk_route(m.group(1).upper(), m.group(2), "go_http", h, path, src[:m.start()].count("\n") + 1))
    return routes, []


def _py_dict_keys(node: ast.AST) -> Tuple[Optional[Set[str]], bool]:
    if not isinstance(node, ast.Dict):
        return None, True
    ks: Set[str] = set()
    for k in node.keys:
        s = _py_str(k)
        if s is None:
            return None, True
        ks.add(s)
    return ks, False


def _py_get_key(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get" and node.args:
        return _py_str(node.args[0])
    return None


def _py_analyze_handler(
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef,
    fp: str,
    consts: Dict[str, Set[str]],
    validators: Dict[str, Set[str]],
    fn_map: Dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
    depth: int = 0,
) -> Dict[str, Any]:
    if depth == 0 and len(fn_node.body) == 1 and isinstance(fn_node.body[0], ast.Return):
        rv = fn_node.body[0].value
        if isinstance(rv, ast.Call) and isinstance(rv.func, ast.Attribute) and rv.func.attr in fn_map and fn_map[rv.func.attr] is not fn_node:
            return _py_analyze_handler(fn_map[rv.func.attr], fp, consts, validators, fn_map, depth + 1)

    c = _new_contract(fp, str(fn_node.lineno), fn_node.name)
    v2k: Dict[str, str] = {}
    local_dicts: Dict[str, Set[str]] = {}
    dyn_vars: Set[str] = set()
    returns: List[ast.Return] = []

    def _resolve_set(expr: ast.AST) -> Set[str]:
        s = set(_py_strs(expr))
        if s:
            return s
        if isinstance(expr, ast.Name):
            return set(consts.get(expr.id, ()))
        return set(consts.get(expr.attr, ())) if isinstance(expr, ast.Attribute) else set()

    for node in _walk_py(fn_node):
        if isinstance(node, ast.Return) and node.value is not None:
            returns.append(node)
        elif isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name) and node.value.id in _BODY_VARS:
            ks = _py_str(node.slice)
            if ks:
                c["read_keys"].add(ks)
                c["req_groups"].append(frozenset({ks}))
        elif isinstance(node, ast.Assign) and len(node.targets) == 1:
            t = node.targets[0]
            if isinstance(t, ast.Name):
                ks = _py_get_key(node.value)
                if ks:
                    v2k[t.id] = ks
                    c["read_keys"].add(ks)
                ks_d, dyn_d = _py_dict_keys(node.value)
                if dyn_d or ks_d is None:
                    dyn_vars.add(t.id)
                else:
                    local_dicts[t.id] = set(ks_d)
            elif isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name) and t.value.id in local_dicts:
                ks = _py_str(t.slice)
                if ks:
                    local_dicts[t.value.id].add(ks)
                else:
                    dyn_vars.add(t.value.id)
        elif isinstance(node, ast.If):
            tst, rk = node.test, None
            if isinstance(tst, ast.UnaryOp) and isinstance(tst.op, ast.Not):
                rk = v2k.get(tst.operand.id) if isinstance(tst.operand, ast.Name) else _py_get_key(tst.operand)
            if rk and any(isinstance(s, (ast.Raise, ast.Return)) for s in node.body):
                c["req_groups"].append(frozenset({rk}))
        elif isinstance(node, ast.Compare) and any(isinstance(op, (ast.In, ast.NotIn)) for op in node.ops) and node.comparators:
            lk = v2k.get(node.left.id) if isinstance(node.left, ast.Name) else _py_get_key(node.left)
            if lk:
                al = _resolve_set(node.comparators[0])
                if al:
                    c["enums"].setdefault(lk, set()).update(al)
        elif isinstance(node, ast.Call):
            fn = node.func
            fnm = fn.attr if isinstance(fn, ast.Attribute) else (fn.id if isinstance(fn, ast.Name) else "")
            if fnm == "get" and isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name) and fn.value.id in _BODY_VARS and node.args:
                ks = _py_str(node.args[0])
                if ks:
                    c["read_keys"].add(ks)
            elif fnm == "update" and isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name):
                vn = fn.value.id
                uks, udyn = _py_dict_keys(node.args[0]) if node.args else (None, True)
                if udyn or uks is None:
                    dyn_vars.add(vn)
                elif vn in local_dicts:
                    local_dicts[vn].update(uks)
            elif fnm == "_enum" and len(node.args) >= 2:
                kn = _py_str(node.args[2]) if len(node.args) >= 3 else (v2k.get(node.args[0].id) if isinstance(node.args[0], ast.Name) else _py_get_key(node.args[0]))
                al = _resolve_set(node.args[1])
                if kn and al:
                    c["enums"].setdefault(kn, set()).update(al)
            elif fnm in validators and node.args and isinstance(node.args[0], ast.Name) and node.args[0].id in v2k:
                c["enums"].setdefault(v2k[node.args[0].id], set()).update(validators[fnm])

    if returns:
        all_ok, ukeys = True, set()
        for r in returns:
            if isinstance(r.value, ast.Dict):
                ks, dyn = _py_dict_keys(r.value)
                if dyn or ks is None:
                    all_ok = False
                    break
                ukeys.update(ks)
            elif isinstance(r.value, ast.Name) and r.value.id in local_dicts and r.value.id not in dyn_vars:
                ukeys.update(local_dicts[r.value.id])
            else:
                all_ok = False
                break
        if all_ok:
            c["resp_keys"] = ukeys
    return c


def _rust_analyze_block(block: str, fp: str, ln: str, handler: str, validators: Dict[str, Set[str]]) -> Dict[str, Any]:
    c = _new_contract(fp, ln, handler)
    v2k: Dict[str, FrozenSet[str]] = {}
    for wm in _RS_UNWRAP_ROOT_RE.finditer(block):
        c["unwrapped"].add(wm.group(1))
    for lm in _RS_LET_RE.finditer(block):
        vn, rhs = lm.group(1), lm.group(2)
        keys = _RS_GET_KEY_RE.findall(rhs) or _RS_STR_FIELD_RE.findall(rhs)
        if not keys:
            continue
        kg = frozenset(keys)
        c["read_keys"].update(keys)
        v2k[vn] = kg
        after = block[lm.end():lm.end() + 260]
        else_ctx = block[max(0, lm.end() - 10):lm.end() + 260]
        has_fb = bool(_RS_FALLBACK_RE.search(rhs))
        if_m = _RS_IF_400_RE.search(after)
        if_hit = bool(if_m and (if_m.group(1) == vn or if_m.group(2) == vn))
        vfail = bool(("let Some(" in lm.group(0) and _RS_ELSE_400_RE.search(else_ctx)) or if_hit)
        if vfail and not has_fb:
            c["req_groups"].append(kg)
        fb = _RS_FB_VAR_RE.search(rhs)
        vm = _RS_IS_VALID_CALL_RE.search(after)
        if fb and fb.group(1) in v2k and vm and vm.group(2) == vn:
            c["req_groups"].append(kg | v2k[fb.group(1)])
        if vm and vm.group(2) == vn and vm.group(1) in validators:
            for k in keys:
                c["enums"].setdefault(k, set()).update(validators[vm.group(1)])
    for mm in _RS_MATCHES_RE.finditer(block):
        if mm.group(1) in v2k:
            lits = set(_STR_LIT_RE.findall(mm.group(2)))
            for k in v2k[mm.group(1)]:
                c["enums"].setdefault(k, set()).update(lits)
    for msw in _RS_MATCH_RE.finditer(block):
        vn = msw.group(1)
        if vn not in v2k:
            continue
        toks = _tokenize_clike(block[msw.end() - 1:], rust=True)
        em, depth, al, he = _find_match(toks, 0, "{", "}"), 0, set(), False
        for k, (tk, tv, _) in enumerate(toks[1:em], 1):
            if tv in ("{", "(", "["):
                depth += 1
            elif tv in ("}", ")", "]"):
                depth -= 1
            elif depth == 0 and tk == "str" and k + 1 < em and toks[k + 1][1] in ("|", "=>"):
                al.add(_unquote(tv))
            elif depth == 0 and tv == "_" and k + 1 < em and toks[k + 1][1] == "=>":
                arm_txt = " ".join(t[1] for t in toks[k + 2:min(em, k + 24)])
                if any(x in arm_txt for x in ('"400', '"404', "Bad Request", "BAD_REQUEST", "UNPROCESSABLE_ENTITY", "BadRequest", "Err")):
                    he = True
        if al and he:
            for k in v2k[vn]:
                c["enums"].setdefault(k, set()).update(al)
    rm = _RS_RESP_200_RE.search(block)
    if rm and rm.group(1) and not _RS_DYN_BRACE_RE.search(rm.group(1)):
        rks = set(_RS_JSON_KEY_RE.findall(rm.group(1).replace('\\"', '"')))
        if rks:
            c["resp_keys"] = rks
    return c


def _analyze_rust_files(
    rust_items: Sequence[Tuple[Path, str, List[Tuple[str, str, int]]]],
    needed_handlers: Optional[Set[str]] = None,
) -> Dict[str, Dict[str, Any]]:
    if not rust_items or (needed_handlers is not None and not needed_handlers):
        return {}
    validators: Dict[str, Set[str]] = {}
    fn_bodies: Dict[str, Tuple[str, str, str, List[Tuple[str, str, int]], List[str]]] = {}
    for rf, src, toks in rust_items:
        lines = src.splitlines(keepends=True)
        offs = [0]
        for ls in lines:
            offs.append(offs[-1] + len(ls))
        n = len(toks)
        for i in range(n - 3):
            if toks[i][0] == "ident" and toks[i][1] == "fn" and toks[i + 1][0] == "ident" and toks[i + 2][1] == "(":
                fn_name = toks[i + 1][1]
                _, cp = _split_args(toks, i + 2)
                bi = cp + 1
                while bi < n and toks[bi][1] not in ("{", ";"):
                    bi += 1
                if bi >= n or toks[bi][1] != "{":
                    continue
                eb = _find_match(toks, bi, "{", "}")
                body_src = src[offs[min(toks[bi][2] - 1, len(offs) - 1)]:offs[min(toks[eb][2], len(offs) - 1)]]
                fn_bodies[fn_name] = (str(rf), str(toks[i][2]), body_src, toks[bi:eb + 1], lines)
                if fn_name.startswith("is_valid_"):
                    mm = _RS_MATCHES_FN_RE.search(body_src)
                    if mm:
                        lits = set(_STR_LIT_RE.findall(mm.group(1)))
                        if lits:
                            validators[fn_name] = lits

    contracts: Dict[str, Dict[str, Any]] = {}
    for fname, (fp, ln, body, btoks, flines) in fn_bodies.items():
        if needed_handlers is not None and fname not in needed_handlers:
            continue
        if len(body.strip()) < 220:
            dm = _RS_DELEGATE_RE.search(body)
            if dm and dm.group(1) in fn_bodies:
                fp, ln, body, btoks, flines = fn_bodies[dm.group(1)]
        c = _rust_analyze_block(body, fp, ln, fname, validators)
        for i in range(len(btoks) - 4):
            if btoks[i][1] == "match" and btoks[i + 1][1] in ("entity", "action"):
                bo = i + 2
                while bo < len(btoks) and btoks[bo][1] != "{":
                    bo += 1
                if bo >= len(btoks):
                    continue
                be, k, alits = _find_match(btoks, bo, "{", "}"), bo + 1, []
                while k < be:
                    if btoks[k][0] == "str":
                        alits.append(_unquote(btoks[k][1]))
                    elif btoks[k][1] == "=>" and alits and k + 1 < be and btoks[k + 1][1] == "{":
                        ae = _find_match(btoks, k + 1, "{", "}")
                        arm_src = "".join(flines[max(0, btoks[k + 1][2] - 1):btoks[ae][2]])
                        ac = _rust_analyze_block(arm_src, fp, ln, fname, validators)
                        for lit in alits:
                            c["arms"][lit] = ac
                        alits, k = [], ae + 1
                        continue
                    elif btoks[k][1] != "|":
                        alits = []
                    k += 1
        contracts[fname] = c
    return contracts


__all__ = [
    "_analyze_rust_files", "_extract_go_routes", "_extract_js_routes_file",
    "_extract_py_routes", "_extract_rust_routes", "_find_match",
    "_has_rust_route_hint", "_iter_py_defs", "_new_contract",
    "_py_analyze_handler", "_py_str", "_py_strs", "_split_args",
    "_tokenize_clike", "_unquote", "_walk_py",
]
