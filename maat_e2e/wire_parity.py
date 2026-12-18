"""MAAT-21: Polyglot wire-shape, phantom-field, enum-domain, and route parity analyzer."""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from maat_e2e import make_finding
from maat_e2e.wire_extractors import (
    _analyze_rust_files,
    _extract_go_routes,
    _extract_js_routes_file,
    _extract_py_routes,
    _extract_rust_routes,
    _find_match,
    _has_rust_route_hint,
    _iter_py_defs,
    _new_contract,
    _py_analyze_handler,
    _py_str,
    _py_strs,
    _split_args,
    _tokenize_clike,
    _unquote,
    _walk_py,
)

_JS_CALLS = frozenset({
    "fetch", "apiGet", "apiPost", "apiPut", "apiDelete", "apiJson",
    "apiRequest", "get", "post", "put", "del", "lcPost", "post_json",
})
_JS_PROTO = frozenset({
    "length", "map", "forEach", "filter", "reduce", "find", "some", "every",
    "slice", "join", "push", "pop", "keys", "values", "entries", "toString",
    "valueOf", "hasOwnProperty", "then", "catch", "finally", "trim", "split",
    "replace", "toLowerCase", "toUpperCase", "indexOf", "includes",
    "startsWith", "endsWith",
})
_ENV_SAFE = frozenset({"ok", "error", "detail", "message", "status"})
_DFLT_METHOD = {
    "apiGet": "GET", "get": "GET", "apiPost": "POST", "post": "POST",
    "lcPost": "POST", "post_json": "POST", "apiPut": "PUT", "put": "PUT",
    "apiDelete": "DELETE", "del": "DELETE",
}
_VENDOR_JS_BASENAMES = frozenset({
    "maat.js", "maat.min.js", "maat-kit.js", "maat-kit.min.js",
    "maat-layout-lint.js", "maat-layout-lint.min.js",
    "maat-store.js", "maat-store.min.js",
    "maat-akasha.js", "maat-akasha.min.js",
})
_HTTP_PREFIX_RE = re.compile(r"^https?://[^/]+(.*)$")
_TMPL_PARAM_RE = re.compile(r"\$\{[^}]+\}")
_QSTR_LIT_RE = re.compile(r'["\']([^"\']+)["\']')
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_JS_DESTRUCT_RE = re.compile(r'(?:const|let|var)\s*\{([^}]+)\}\s*=\s*(?:req\s*\.\s*body|body)\b')
_JS_REQ_BODY_PROP_RE = re.compile(r'\breq\s*\.\s*body\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)\b')
_JS_INCLUDES_RE = re.compile(
    r'\[\s*([^\]]+)\s*\]\s*\.\s*includes\s*\(\s*(?:req\s*\.\s*body\s*\.\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\)'
)
_JS_RES_JSON_RE = re.compile(r'\bres\s*\.\s*json\s*\(\s*\{([^}]*)\}\s*\)')
_JS_JSON_KEY_RE = re.compile(r'(?:["\']([A-Za-z_][A-Za-z0-9_]*)["\']|([A-Za-z_][A-Za-z0-9_]*))\s*:')
_GO_VAR_STRUCT_RE = re.compile(r'\bvar\s+\w+\s+(?:struct\s*\{([\s\S]*?)\}|([A-Za-z_][A-Za-z0-9_]*))')
_GO_JSON_FIELD_RE = re.compile(r'^\s*([A-Z][A-Za-z0-9_]*)\s+\S+.*`[^`]*json:"([^",]+)')


def _norm_path(raw: str) -> str:
    s = raw.strip()
    if s.startswith(("http://", "https://")):
        m = _HTTP_PREFIX_RE.match(s)
        s = m.group(1) if m else "/"
    s = s.split("?", 1)[0].split("#", 1)[0].strip()
    s = "/" + s.lstrip("/") if s else "/"
    while "//" in s:
        s = s.replace("//", "/")
    if len(s) > 1 and s.endswith("/"):
        s = s[:-1]
    parts = [
        "{}"
        if (
            (g.startswith("{") and g.endswith("}"))
            or (g.startswith("<") and g.endswith(">"))
            or g.startswith(":")
            or "${" in g
        )
        else g
        for g in s.split("/")
        if g
    ]
    return "/" + "/".join(parts) if parts else "/"


def _path_segs(norm: str) -> List[str]:
    return [p for p in norm.split("/") if p]


def _segs_match(cs: Sequence[str], rs: Sequence[str], pref_segs: Sequence[Sequence[str]]) -> bool:
    if len(cs) == len(rs) and all(a == b or a == "{}" or b == "{}" for a, b in zip(cs, rs)):
        return True
    for ps in pref_segs:
        lp = len(ps)
        if lp > 0 and len(cs) >= lp and list(cs[:lp]) == list(ps):
            tail = cs[lp:]
            if len(tail) == len(rs) and all(a == b or a == "{}" or b == "{}" for a, b in zip(tail, rs)):
                return True
    return False


def extract_polyglot_routes(path: Path) -> List[Dict[str, Any]]:
    """Extract normalized route metadata from Python, JS/TS, Rust, or Go server files."""
    p = Path(path)
    if not p.is_file():
        return []
    src = p.read_text("utf-8", errors="replace")
    suf = p.suffix.lower()
    if suf == ".py":
        try:
            return _extract_py_routes(p, src, ast.parse(src, filename=str(p)))[0]
        except SyntaxError:
            return []
    if suf in (".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"):
        return _extract_js_routes_file(p, _tokenize_clike(src))[0]
    if suf == ".rs":
        return _extract_rust_routes(p, src, _tokenize_clike(src, rust=True))[0]
    if suf == ".go":
        return _extract_go_routes(p, src)[0]
    return []


def _analyze_js_srv(toks: Sequence[Tuple[str, str, int]], s: int, e: int, fp: str) -> Dict[str, Any]:
    c = _new_contract(fp, str(toks[s][2] if s < len(toks) else 1), "")
    src = " ".join(t[1] for t in toks[s:e])
    for dm in _JS_DESTRUCT_RE.finditer(src):
        for p in dm.group(1).split(","):
            k = p.split(":", 1)[0].split("=", 1)[0].strip()
            if _IDENT_RE.match(k):
                c["read_keys"].add(k)
                if re.search(rf'if\s*\(\s*!\s*{re.escape(k)}\b', src):
                    c["req_groups"].append(frozenset({k}))
    for rm in _JS_REQ_BODY_PROP_RE.finditer(src):
        k = rm.group(1)
        c["read_keys"].add(k)
        if re.search(rf'if\s*\(\s*!\s*req\s*\.\s*body\s*\.\s*{re.escape(k)}\b', src):
            c["req_groups"].append(frozenset({k}))
    for em in _JS_INCLUDES_RE.finditer(src):
        lits = set(_QSTR_LIT_RE.findall(em.group(1)))
        if lits:
            c["enums"].setdefault(em.group(2), set()).update(lits)
    jm = _JS_RES_JSON_RE.search(src)
    if jm and "..." not in jm.group(1):
        rks = _JS_JSON_KEY_RE.findall(jm.group(1))
        c["resp_keys"] = {a or b for a, b in rks if (a or b)}
    return c


def _analyze_go_handler(src: str, fp: str, handler: str) -> Dict[str, Any]:
    c = _new_contract(fp, "1", handler)
    fm = re.search(rf'\bfunc\s+(?:\([^)]+\)\s*)?{re.escape(handler)}\s*\([^)]*\)\s*\{{', src)
    if not fm:
        return c
    c["line"] = str(src[:fm.start()].count("\n") + 1)
    depth, i = 1, fm.end()
    while i < len(src) and depth > 0:
        depth += (src[i] == "{") - (src[i] == "}")
        i += 1
    body = src[fm.end():i - 1]
    sm = _GO_VAR_STRUCT_RE.search(body)
    sb = (sm.group(1) or "") if sm else ""
    if sm and not sb and sm.group(2):
        ts = re.search(rf'\btype\s+{re.escape(sm.group(2))}\s+struct\s*\{{([\s\S]*?)\}}', src)
        sb = ts.group(1) if ts else ""
    f2j: Dict[str, str] = {}
    for fl in sb.splitlines():
        jm = _GO_JSON_FIELD_RE.search(fl)
        if jm:
            f2j[jm.group(1)] = jm.group(2)
            c["read_keys"].add(jm.group(2))
    for gf, jk in f2j.items():
        if re.search(rf'\b\w+\.{re.escape(gf)}\s*==\s*""', body):
            c["req_groups"].append(frozenset({jk}))
    return c


def _merge_shape(dst: Dict[str, Any], src: Dict[str, Any]) -> None:
    dst["top_keys"].update(src["top_keys"])
    for nk, nv in src["nested"].items():
        dst["nested"].setdefault(nk, set()).update(nv)
    dst["opaque_wrappers"].update(src["opaque_wrappers"])
    for lk, lv in src["literals"].items():
        dst["literals"].setdefault(lk, set()).update(lv)
    dst["dynamic"] = dst["dynamic"] or src["dynamic"]


def _py_shape(node: Optional[ast.AST], lds: Dict[str, Dict[str, Any]], ovars: Set[str]) -> Dict[str, Any]:
    info: Dict[str, Any] = {"top_keys": set(), "nested": {}, "opaque_wrappers": set(), "literals": {}, "dynamic": False}
    if isinstance(node, ast.Name) and node.id in lds:
        _merge_shape(info, lds[node.id])
        return info
    if not isinstance(node, ast.Dict):
        info["dynamic"] = True
        return info
    for kn, vn in zip(node.keys, node.values):
        if kn is None:
            _merge_shape(info, _py_shape(vn, lds, ovars))
            continue
        ks = _py_str(kn)
        if ks is None:
            info["dynamic"] = True
            continue
        info["top_keys"].add(ks)
        vs = _py_str(vn)
        if vs is not None:
            info["literals"].setdefault(ks, set()).add(vs)
        elif isinstance(vn, ast.Dict):
            sks = {s for s in (_py_str(sk) for sk in vn.keys) if s}
            info["nested"][ks] = sks
            if not sks:
                info["opaque_wrappers"].add(ks)
        elif (isinstance(vn, ast.Call) and isinstance(vn.func, ast.Attribute) and vn.func.attr == "to_dict") or (isinstance(vn, ast.Name) and vn.id in ovars):
            info["opaque_wrappers"].add(ks)
        elif isinstance(vn, ast.Name) and vn.id in lds:
            info["nested"][ks] = set(lds[vn.id]["top_keys"])
            if not info["nested"][ks]:
                info["opaque_wrappers"].add(ks)
    return info


def _extract_py_callers_from_tree(p: Path, src: str, tree: ast.AST) -> List[Dict[str, Any]]:
    if "post" not in src and "put" not in src and "patch" not in src:
        return []
    src_lines = src.splitlines()
    calls: List[Dict[str, Any]] = []
    for fn_node in _iter_py_defs(tree):
        end_ln = getattr(fn_node, "end_lineno", None) or fn_node.lineno
        chunk = "\n".join(src_lines[max(0, fn_node.lineno - 1):end_ln])
        if "post" not in chunk and "put" not in chunk and "patch" not in chunk:
            continue
        lds: Dict[str, Dict[str, Any]] = {}
        ovars: Set[str] = set()
        for stmt in _walk_py(fn_node):
            if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                tgt = stmt.target if isinstance(stmt, ast.AnnAssign) else (stmt.targets[0] if len(stmt.targets) == 1 else None)
                val = stmt.value
                if isinstance(tgt, ast.Name) and val is not None:
                    if isinstance(val, ast.Dict):
                        lds[tgt.id] = _py_shape(val, lds, ovars)
                    elif isinstance(val, ast.Call) and isinstance(val.func, ast.Attribute) and val.func.attr == "to_dict":
                        ovars.add(tgt.id)
                elif isinstance(tgt, ast.Subscript) and isinstance(tgt.value, ast.Name) and tgt.value.id in lds:
                    ks = _py_str(tgt.slice)
                    if ks:
                        ld = lds[tgt.value.id]
                        ld["top_keys"].add(ks)
                        vs = _py_str(val)
                        if vs is not None:
                            ld["literals"].setdefault(ks, set()).add(vs)
                        elif isinstance(val, ast.Dict):
                            ld["nested"][ks] = {s for s in (_py_str(sk) for sk in val.keys) if s}
            elif isinstance(stmt, ast.Call):
                fn = stmt.func
                fnm = fn.attr if isinstance(fn, ast.Attribute) else (fn.id if isinstance(fn, ast.Name) else "")
                rs, pn, meth = None, None, "POST"
                if fnm == "post_json":
                    if len(stmt.args) >= 3:
                        rs, pn = _py_str(stmt.args[1]), stmt.args[2]
                    elif len(stmt.args) >= 2:
                        rs, pn = _py_str(stmt.args[0]), stmt.args[1]
                elif fnm in ("post", "put", "patch"):
                    meth = fnm.upper()
                    rs = _py_str(stmt.args[0]) if stmt.args else None
                    pn = next((kw.value for kw in stmt.keywords if kw.arg == "json"), None)
                if rs and rs.startswith("/") and pn is not None:
                    np = _norm_path(rs)
                    calls.append({
                        "lang": "python", "method": meth, "path": rs,
                        "norm_path": np, "segs": _path_segs(np),
                        "file": str(p), "line": str(stmt.lineno),
                        "shape": _py_shape(pn, lds, ovars), "reads": [],
                    })
    return calls


def _js_obj_shape(toks: Sequence[Tuple[str, str, int]], ob: int, lobjs: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    info: Dict[str, Any] = {"top_keys": set(), "nested": {}, "opaque_wrappers": set(), "literals": {}, "dynamic": False}
    if ob < 0 or ob >= len(toks) or toks[ob][1] != "{":
        info["dynamic"] = True
        return info
    eb, i = _find_match(toks, ob, "{", "}"), ob + 1
    while i < eb:
        tk, tv, _ = toks[i]
        if tk == "punct" and tv == "...":
            if i + 1 < eb and toks[i + 1][0] == "ident" and toks[i + 1][1] in lobjs:
                _merge_shape(info, lobjs[toks[i + 1][1]])
            else:
                info["dynamic"] = True
            i += 2
            continue
        if tk in ("ident", "str"):
            key = _unquote(tv) if tk == "str" else tv
            if i + 1 < eb and toks[i + 1][1] == ":":
                info["top_keys"].add(key)
                vs, ve, depth = i + 2, i + 2, 0
                while ve < eb:
                    vt = toks[ve][1]
                    if toks[ve][0] == "punct":
                        if vt in ("(", "[", "{"):
                            depth += 1
                        elif vt in (")", "]", "}"):
                            depth -= 1
                        elif vt == "," and depth == 0:
                            break
                    ve += 1
                vtks = toks[vs:ve]
                if len(vtks) == 1 and vtks[0][0] == "str":
                    info["literals"].setdefault(key, set()).add(_unquote(vtks[0][1]))
                elif vtks and vtks[0][1] == "{":
                    sub = _js_obj_shape(toks, vs, lobjs)
                    info["nested"][key] = set(sub["top_keys"])
                    if not sub["top_keys"]:
                        info["opaque_wrappers"].add(key)
                elif len(vtks) == 1 and vtks[0][0] == "ident" and vtks[0][1] in lobjs:
                    info["nested"][key] = set(lobjs[vtks[0][1]]["top_keys"])
                i = ve + 1
                continue
            if i + 1 >= eb or toks[i + 1][1] in (",", "}"):
                info["top_keys"].add(key)
        i += 1
    return info


def _js_eval_url(expr: Sequence[Tuple[str, str, int]], consts: Dict[str, str], omaps: Dict[str, Dict[str, str]]) -> Optional[str]:
    parts: List[str] = []
    has_lit, i = False, 0
    while i < len(expr):
        tk, tv, _ = expr[i]
        if tk == "str":
            parts.append(_unquote(tv))
            has_lit = True
        elif tk == "tmpl":
            raw = _unquote(tv)
            if not raw.startswith(("/", "http")):
                return None
            parts.append(_TMPL_PARAM_RE.sub("{}", raw))
            has_lit = True
        elif tk == "ident":
            if i + 2 < len(expr) and expr[i + 1][1] == "." and expr[i + 2][0] == "ident" and expr[i + 2][1] in omaps.get(tv, {}):
                parts.append(omaps[tv][expr[i + 2][1]])
                has_lit = True
                i += 3
                continue
            if tv in consts:
                parts.append(consts[tv])
                has_lit = True
            elif parts and parts[-1].endswith("/"):
                parts.append("{}")
        i += 1
    joined = "".join(parts).strip()
    if has_lit and joined.startswith("/") and not joined.startswith(("http://", "https://")):
        return joined
    return None


def _js_reads_in_then(toks: Sequence[Tuple[str, str, int]], s: int, e: int) -> List[Tuple[str, int]]:
    reads: List[Tuple[str, int]] = []
    aliases: Set[str] = set()
    rname = "res"
    for j in range(s, min(e, s + 12)):
        if toks[j][1] == "then" and j + 1 < e and toks[j + 1][1] == "(":
            for k in range(j + 2, min(e, j + 8)):
                if toks[k][0] == "ident" and toks[k][1] not in ("function", "async"):
                    rname = toks[k][1]
                    break
            break
    for j in range(s, e - 5):
        if toks[j][0] == "ident" and toks[j][1] in ("var", "let", "const") and toks[j + 1][0] == "ident" and toks[j + 2][1] == "=":
            if (toks[j + 3][1] == rname and toks[j + 4][1] in (".", "?.") and toks[j + 5][1] == "data") or (j + 7 < e and toks[j + 3][1] == "(" and toks[j + 4][1] == rname):
                aliases.add(toks[j + 1][1])
    ed, in_err, j = 0, False, s
    while j < e:
        tk, tv, _ = toks[j]
        if tk == "ident" and tv == "if" and j + 1 < e and toks[j + 1][1] == "(":
            _, ce = _split_args(toks, j + 1)
            ct = " ".join(t[1] for t in toks[j + 1:ce])
            if f"! {rname} . ok" in ct or f"{rname} . status" in ct or "! res . ok" in ct:
                in_err = True
        if in_err and tk == "punct" and tv == "{":
            ed += 1
        elif in_err and tk == "punct" and tv == "}":
            ed -= 1
            in_err = ed > 0
        if not in_err and not (j > s and toks[j - 1][1] == "typeof"):
            fld, fln, nxt = "", 0, ""
            if j + 4 < e and toks[j][1] == rname and toks[j + 1][1] in (".", "?.") and toks[j + 2][1] == "data" and toks[j + 3][1] in (".", "?.") and toks[j + 4][0] == "ident":
                fld, fln, nxt = toks[j + 4][1], toks[j + 4][2], (toks[j + 5][1] if j + 5 < e else "")
            elif j + 2 < e and toks[j][1] in aliases and toks[j + 1][1] in (".", "?.") and toks[j + 2][0] == "ident":
                fld, fln, nxt = toks[j + 2][1], toks[j + 2][2], (toks[j + 3][1] if j + 3 < e else "")
            if fld and fld not in _JS_PROTO and fld not in _ENV_SAFE and nxt not in ("!==", "===", "!=", "=="):
                reads.append((fld, fln))
        j += 1
    return reads


def _extract_js_callers(frontend_js: Sequence[Tuple[str, str]]) -> List[Dict[str, Any]]:
    calls: List[Dict[str, Any]] = []
    for fname, src in frontend_js:
        if Path(fname).name.lower() in _VENDOR_JS_BASENAMES:
            continue
        toks = _tokenize_clike(src)
        n = len(toks)
        consts: Dict[str, str] = {}
        omaps: Dict[str, Dict[str, str]] = {}
        lobjs: Dict[str, Dict[str, Any]] = {}
        params: Set[str] = set()

        def _ft(ts: List[Tuple[str, str, int]]) -> Optional[Dict[str, Any]]:
            if ts and ts[0][1] == "{":
                return _js_obj_shape(ts, 0, lobjs)
            if len(ts) == 1 and ts[0][0] == "ident" and ts[0][1] in lobjs:
                return lobjs[ts[0][1]]
            return None

        i = 0
        while i < n:
            tk, tv, tl = toks[i]
            if tk == "ident" and tv in ("const", "let", "var") and i + 3 < n and toks[i + 1][0] == "ident" and toks[i + 2][1] == "=":
                vn = toks[i + 1][1]
                if toks[i + 3][0] == "str":
                    consts[vn] = _unquote(toks[i + 3][1])
                elif toks[i + 3][1] == "{":
                    lobjs[vn] = _js_obj_shape(toks, i + 3, lobjs)
                elif i + 7 < n and toks[i + 3][1] == "Object" and toks[i + 5][1] == "freeze" and toks[i + 7][1] == "{":
                    em, mp, k = _find_match(toks, i + 7, "{", "}"), {}, i + 8
                    while k + 2 <= em:
                        if toks[k][0] in ("ident", "str") and toks[k + 1][1] == ":" and toks[k + 2][0] == "str":
                            mp[_unquote(toks[k][1]) if toks[k][0] == "str" else toks[k][1]] = _unquote(toks[k + 2][1])
                            k += 3
                        else:
                            k += 1
                    omaps[vn] = mp
            elif tk == "ident" and tv == "function" and i + 2 < n:
                po = i + 2 if toks[i + 1][0] == "ident" else i + 1
                if po < n and toks[po][1] == "(":
                    params.update(pa[0][1] for pa in _split_args(toks, po)[0] if len(pa) == 1 and pa[0][0] == "ident")
            elif tk == "ident" and tv in _JS_CALLS and i + 1 < n and toks[i + 1][1] == "(":
                if not (i > 0 and toks[i - 1][1] == "function"):
                    args, ep = _split_args(toks, i + 1)
                    if args:
                        ui = 1 if (tv == "apiRequest" and len(args) >= 2) or (tv == "post_json" and len(args) >= 3) else 0
                        ut = args[ui]
                        if len(ut) == 1 and ut[0][0] == "ident" and ut[0][1] in params:
                            i = ep + 1
                            continue
                        rurl = _js_eval_url(ut, consts, omaps)
                        if rurl:
                            meth = _DFLT_METHOD.get(tv, "GET")
                            shape: Optional[Dict[str, Any]] = None
                            if tv == "apiRequest" and len(args) >= 2:
                                if len(args[0]) == 1 and args[0][0][0] == "str":
                                    meth = _unquote(args[0][0][1]).upper()
                                shape = _ft(args[2]) if len(args) >= 3 else None
                            elif tv in ("apiPost", "apiPut", "apiDelete", "post", "put", "lcPost", "post_json"):
                                pi = 2 if (tv == "post_json" and len(args) >= 3) else 1
                                shape = _ft(args[pi]) if len(args) > pi else None
                            elif tv == "fetch" and len(args) >= 2 and args[1] and args[1][0][1] == "{":
                                opts = args[1]
                                for j, (ok, ov, _) in enumerate(opts):
                                    if ok == "ident" and ov == "method" and j + 2 < len(opts) and opts[j + 1][1] == ":" and opts[j + 2][0] == "str":
                                        meth = _unquote(opts[j + 2][1]).upper()
                                    elif ok == "ident" and ov == "body" and j + 5 < len(opts) and opts[j + 1][1] == ":" and opts[j + 2][1] == "JSON" and opts[j + 4][1] == "stringify" and opts[j + 5][1] == "(":
                                        ja, _ = _split_args(opts, j + 5)
                                        if ja:
                                            shape = _ft(ja[0])
                            reads: List[Tuple[str, int]] = []
                            if ep + 3 < n and toks[ep + 1][1] == "." and toks[ep + 2][1] == "then" and toks[ep + 3][1] == "(":
                                ta, te = _split_args(toks, ep + 3)
                                if ta:
                                    reads = _js_reads_in_then(toks, ep + 1, te)
                            np = _norm_path(rurl)
                            calls.append({
                                "lang": "js", "method": meth, "path": rurl,
                                "norm_path": np, "segs": _path_segs(np),
                                "file": fname, "line": str(tl),
                                "shape": shape, "reads": reads,
                            })
            i += 1
    return calls


def _match_route(
    caller: Dict[str, Any],
    routes: Sequence[Dict[str, Any]],
    pref_segs: Sequence[Sequence[str]],
) -> Optional[Dict[str, Any]]:
    cm, cs = caller["method"], caller["segs"]
    return next((rt for rt in routes if rt["method"] in ("ANY", cm) and _segs_match(cs, rt["_segs"], pref_segs)), None)


def check_maat_21(
    frontend_js: Sequence[Tuple[str, str]],
    server_files: Sequence[Path],
    upstream_files: Sequence[Path] = (),
) -> List[Dict[str, str]]:
    """Run MAAT-21a/b/c/d polyglot wire-shape, phantom-read, enum, and route checks."""
    srvs = [Path(p) for p in server_files]
    ups = [Path(p) for p in upstream_files]
    all_files = srvs + [p for p in ups if p not in srvs]
    srv_set = set(srvs)
    srv_routes: List[Dict[str, Any]] = []
    all_routes: List[Dict[str, Any]] = []
    prefixes: List[str] = []
    py_data: Dict[Path, Tuple[ast.AST, Dict[str, Set[str]], Dict[str, Set[str]]]] = {}
    py_fns: Dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    rust_raw: List[Tuple[Path, str, Optional[List[Tuple[str, str, int]]]]] = []
    js_contracts: Dict[Tuple[str, str], Dict[str, Any]] = {}
    go_cache: Dict[Path, str] = {}
    py_callers: List[Dict[str, Any]] = []

    for p in all_files:
        if not p.is_file():
            continue
        src = p.read_text("utf-8", errors="replace")
        suf = p.suffix.lower()
        rts: List[Dict[str, Any]] = []
        prefs: List[str] = []
        if suf == ".py":
            try:
                tree = ast.parse(src, filename=str(p))
            except SyntaxError:
                continue
            rts, prefs = _extract_py_routes(p, src, tree)
            py_callers.extend(_extract_py_callers_from_tree(p, src, tree))
            consts: Dict[str, Set[str]] = {}
            vals: Dict[str, Set[str]] = {}
            for node in getattr(tree, "body", []):
                if isinstance(node, ast.Assign):
                    vs = _py_strs(node.value)
                    if vs:
                        for t in node.targets:
                            if isinstance(t, ast.Name):
                                consts[t.id] = set(vs)
                elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value:
                    vs = _py_strs(node.value)
                    if vs:
                        consts[node.target.id] = set(vs)
            for node in _iter_py_defs(tree):
                py_fns[node.name] = node
                if isinstance(node, ast.FunctionDef) and node.name.startswith(("is_valid_", "validate_", "_valid_")):
                    al: Set[str] = set()
                    for sub in ast.walk(node):
                        if isinstance(sub, ast.Compare) and any(isinstance(op, (ast.In, ast.NotIn)) for op in sub.ops) and sub.comparators:
                            comp = sub.comparators[0]
                            al.update(consts.get(comp.id, ()) if isinstance(comp, ast.Name) else _py_strs(comp))
                    if al:
                        vals[node.name] = al
            py_data[p] = (tree, consts, vals)
        elif suf in (".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"):
            toks = _tokenize_clike(src)
            rts, prefs = _extract_js_routes_file(p, toks)
            for i in range(len(toks) - 3):
                if toks[i][1] in ("get", "post", "put", "delete", "patch") and i >= 1 and toks[i - 1][1] == "." and toks[i + 1][1] == "(":
                    for j in range(i + 1, min(len(toks), i + 40)):
                        if toks[j][1] == "{":
                            js_contracts[(str(p), str(toks[i][2]))] = _analyze_js_srv(toks, j + 1, _find_match(toks, j, "{", "}"), str(p))
                            break
        elif suf == ".rs":
            toks = _tokenize_clike(src, rust=True) if _has_rust_route_hint(src) else None
            if toks is not None:
                rts, prefs = _extract_rust_routes(p, src, toks)
            rust_raw.append((p, src, toks))
        elif suf == ".go":
            rts, prefs = _extract_go_routes(p, src)
            go_cache[p] = src
        for rt in rts:
            rt["_segs"] = _path_segs(_norm_path(rt["path"]))
        prefixes.extend(prefs)
        all_routes.extend(rts)
        if p in srv_set:
            srv_routes.extend(rts)

    needed_handlers = {rt["handler"] for rt in all_routes if rt.get("handler")}
    has_rust_routes = any(rt["framework"] in ("rust_match", "axum", "actix") for rt in all_routes)
    rust_contracts: Dict[str, Dict[str, Any]] = {}
    if has_rust_routes and needed_handlers:
        rust_items = [
            (p, s, t if t is not None else _tokenize_clike(s, rust=True))
            for p, s, t in rust_raw
        ]
        rust_contracts = _analyze_rust_files(rust_items, needed_handlers=needed_handlers)
    py_contracts: Dict[str, Dict[str, Any]] = {}
    for p, (tr, c, v) in py_data.items():
        for node in _iter_py_defs(tr):
            if node.name in needed_handlers:
                py_contracts[node.name] = _py_analyze_handler(node, str(p), c, v, py_fns)

    for rt in all_routes:
        h, fw = rt.get("handler", ""), rt.get("framework", "")
        if fw.startswith("python") or fw in ("fastapi", "flask"):
            rt["contract"] = py_contracts.get(h) or _new_contract(rt["file"], rt["line"], h)
        elif fw in ("rust_match", "axum", "actix"):
            rt["contract"] = rust_contracts.get(h) or _new_contract(rt["file"], rt["line"], h)
        elif fw in ("express", "hono"):
            rt["contract"] = js_contracts.get((rt["file"], rt["line"])) or _new_contract(rt["file"], rt["line"], h)
        elif fw == "go_http" and h and Path(rt["file"]) in go_cache:
            rt["contract"] = _analyze_go_handler(go_cache[Path(rt["file"])], rt["file"], h)
        else:
            rt["contract"] = _new_contract(rt["file"], rt["line"], h)

    pref_segs = [_path_segs(_norm_path(pf)) for pf in dict.fromkeys(prefixes) if _norm_path(pf) != "/"]
    findings: List[Dict[str, str]] = []
    seen: Set[Tuple[str, str, str, str]] = set()

    def _emit(sub: str, det: str, fix: str, fp: str, ln: str) -> None:
        key = (sub, fp, ln, det)
        if key not in seen:
            seen.add(key)
            findings.append(make_finding("MAAT-21", sub, det, suggested_fix=fix, file=fp, line=ln))

    for caller in py_callers + _extract_js_callers(frontend_js):
        if caller["lang"] == "js" and srv_routes and _match_route(caller, srv_routes, pref_segs) is None:
            _emit(
                "MAAT-21d",
                f"{caller['file']}:{caller['line']}: frontend {caller['method']} {caller['path']} has no matching server route",
                "Declare a matching route handler on the server or fix the frontend path/method.",
                caller["file"],
                caller["line"],
            )
            continue
        matched = _match_route(caller, all_routes, pref_segs)
        if matched is None:
            continue
        c = matched["contract"]
        shape = caller.get("shape")
        if shape and c.get("arms"):
            for k in ("entity", "action", "op"):
                hit = next((c["arms"][v] for v in shape.get("literals", {}).get(k, ()) if v in c["arms"]), None)
                if hit is not None:
                    c = hit
                    break
        if shape is not None:
            tk, nested, opaques = shape["top_keys"], shape["nested"], shape["opaque_wrappers"]
            trapped = sorted(f"{w}.{nk}" for w, nks in nested.items() if w not in c["unwrapped"] for nk in nks if nk in c["read_keys"] and nk not in tk)
            if trapped:
                _emit(
                    "MAAT-21a",
                    f"{caller['file']}:{caller['line']}: payload for {caller['path']} nests keys {trapped} that receiver {matched['file']}:{matched['line']} reads at top level",
                    "Lift required keys to the top level of the JSON payload alongside any nested record.",
                    caller["file"],
                    caller["line"],
                )
            elif not shape["dynamic"]:
                missing = list(dict.fromkeys(sorted(g)[0] for g in c["req_groups"] if g.isdisjoint(tk)))
                if missing:
                    extra = f" (nested wrappers {sorted(opaques)})" if opaques else ""
                    _emit(
                        "MAAT-21a",
                        f"{caller['file']}:{caller['line']}: payload for {caller['path']} missing top-level required keys {missing}{extra} expected by {matched['file']}:{matched['line']}",
                        f"Add top-level keys {missing} to the request JSON body.",
                        caller["file"],
                        caller["line"],
                    )
            for k, vals in shape["literals"].items():
                allowed = c["enums"].get(k)
                if allowed:
                    bad = sorted(v for v in vals if v not in allowed)
                    if bad:
                        _emit(
                            "MAAT-21c",
                            f"{caller['file']}:{caller['line']}: enum_domain_drift on {caller['path']} key '{k}' sends {bad} outside receiver allow-set {sorted(allowed)} ({matched['file']}:{matched['line']})",
                            f"Use one of the receiver-accepted values {sorted(allowed)} for '{k}'.",
                            caller["file"],
                            caller["line"],
                        )
        rk = c.get("resp_keys")
        if rk is not None and caller["reads"]:
            for fld, rln in caller["reads"]:
                if fld not in rk:
                    _emit(
                        "MAAT-21b",
                        f"{caller['file']}:{rln}: phantom response read '.{fld}' after {caller['path']} not emitted by {matched['file']}:{matched['line']} (emits {sorted(rk)})",
                        f"Emit '{fld}' in the server JSON response or fix the frontend field name.",
                        caller["file"],
                        str(rln),
                    )
    return findings


__all__ = ["extract_polyglot_routes", "check_maat_21"]
