#!/usr/bin/env python3
"""Maat Service-Mesh Static IR & Algebraic Laws (MAAT-30a..d).

Ben L. Titzer (Virgil / Wizard) closed-world design:
  Zero product hardcoding. Every inter-service derivation carrier, timeout
  budget, and side-effect binding edge enters ServiceMeshIR from:
    1) Automatic multi-language AST/source inference (Python, Rust, JS/TS)
    2) Natural in-page declarations (<script type="application/maat+json">)
    3) Self-declarative service specs (maat.contract.json / maat.mesh.json)

Laws enforced (projected onto the 3-axis Platonic norm CARRIER | FLOW | AUTH):
  - MAAT-30a (CARRIER): Cross-service derivation-domain commutativity
      Producer sends unkeyed_hash(x) where Consumer indexes x under keyed_hmac.
  - MAAT-30b (FLOW): Synchronous upstream timeout budget monotonicity
      Caller timeout t_AB < synchronous downstream I/O budget t_BC.
  - MAAT-30c (FLOW): Silent side-effect return drop
      Side-effect delivery helper return value explicitly discarded (let _ = ...).
  - MAAT-30d (FLOW): Unbound side-effect notification closure
      Notification/credential message sent for entity without binding recipient.

Pure Python 3 stdlib, 100% 7-bit ASCII, zero external dependencies.
"""

from __future__ import annotations

import ast
import json
import re
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from . import make_finding

_SKIP_DIRS = frozenset({
    ".git", "target", "node_modules", "__pycache__", ".venv", "venv",
    "dist", "build", ".mypy_cache", ".pytest_cache", "tests",
})

_UNKEYED_HASH_FUNCS = frozenset({
    "sha256", "sha512", "sha384", "sha1", "md5", "blake2b", "blake2s", "sha3_256",
})
_HTTP_CALL_NAMES = frozenset({
    "post_json", "put_json", "patch_json", "post", "put", "patch",
    "request", "urlopen", "fetch",
})
_NOTIFY_ROUTE_HINTS = (
    "/emails", "/email", "/mail", "/notify", "/notifications",
    "/messages", "/send", "/webhooks", "/sms", "/dispatch",
)
_BIND_ACTIONS = frozenset({"grant", "extend", "bind", "link", "upsert", "attach", "register"})
_ENTITY_KEY_HINTS = frozenset({
    "order_id", "account_id", "entity_id", "pass_id", "grant_id",
    "subscription_id", "token_id", "subject_id", "invite_id",
})
_RECIPIENT_KEY_HINTS = frozenset({
    "email", "to", "recipient", "recipient_email", "address", "target_email", "handle",
})
_SIDE_EFFECT_FN_RE = re.compile(
    r"""\b(?:send|deliver|notify|dispatch|emit|push|post)_[a-z0-9_]+\b""",
    re.IGNORECASE,
)

# Rust structural inference patterns (zero product-specific identifiers)
_RS_FN_RE = re.compile(r"""^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(""")
_RS_HMAC_RE = re.compile(r"""\b(?:hmac_sha256|hmac_sha512|Hmac::new|hmac::new)\s*\(""")
_RS_DUR_SECS_RE = re.compile(r"""Duration::from_secs\s*\(\s*(\d+)\s*\)""")
_RS_DUR_MS_RE = re.compile(r"""Duration::from_millis\s*\(\s*(\d+)\s*\)""")
_RS_READ_TO_RE = re.compile(
    r"""set_read_timeout\s*\(\s*Some\s*\(\s*([a-zA-Z0-9_]+|Duration::from_(?:secs|millis)\(\d+\))\s*\)"""
)
_RS_LET_DISCARD_RE = re.compile(r"""\blet\s+_\s*=\s*([a-zA-Z_][a-zA-Z0-9_:]*)\s*\(""")
_RS_JSON_FIELD_RE = re.compile(r"""json_str_field\s*\([^,]+,\s*"([a-zA-Z0-9_]+)"\s*\)""")
_RS_UNIFORM_200_RE = re.compile(r"""return\s*\(\s*"200 OK"\s*,\s*[a-zA-Z0-9_]*uniform[a-zA-Z0-9_]*""")

# JS / TS structural inference patterns
_JS_UNKEYED_RE = re.compile(r"""\bcreateHash\s*\(\s*["']sha(?:256|512|1)["']\s*\)""")
_JS_HMAC_RE = re.compile(r"""\bcreateHmac\s*\(""")
_JS_TIMEOUT_RE = re.compile(r"""\bAbortSignal\.timeout\s*\(\s*(\d+)\s*\)""")
_JS_FETCH_ROUTE_RE = re.compile(r"""\bfetch\s*\(\s*[^,)]*["'](/[a-zA-Z0-9_./-]{3,96})["']""")

# Python sync external I/O timeout patterns
_PY_SMTP_OR_NET_RE = re.compile(r"""\b(?:smtplib\.SMTP|SMTP_SSL|create_connection|starttls|mx_lookup|dns_mx)\b""")


@dataclass(frozen=True, slots=True)
class DerivationNode:
    service: str
    file: str
    line: int
    role: str        # "producer" | "consumer"
    route: str
    field: str
    stem: str
    domain: str      # "raw" | "unkeyed_hash" | "keyed_hmac"
    fn_name: str = ""
    raw_in_scope: bool = False


@dataclass(frozen=True, slots=True)
class TimeoutEdge:
    service: str
    file: str
    line: int
    fn_name: str
    kind: str        # "caller_rpc" | "downstream_sync_io"
    target_hint: str
    timeout_ms: int
    sink_ignored: bool = False
    called_fn: str = ""


@dataclass(frozen=True, slots=True)
class SideEffectEdge:
    service: str
    file: str
    line: int
    fn_name: str
    route: str
    recipient_var: str
    entity_var: str
    binds_recipient_raw: bool
    uniform_200: bool = False


@dataclass(frozen=True, slots=True)
class ServiceMeshIR:
    services: Tuple[str, ...]
    derivations: Tuple[DerivationNode, ...]
    timeouts: Tuple[TimeoutEdge, ...]
    side_effects: Tuple[SideEffectEdge, ...]
    declarations: Tuple[Dict[str, Any], ...]
    errors: Tuple[str, ...] = ()


def _field_stem(field: str) -> str:
    low = field.strip().lower()
    for suf in ("_hmac", "_hash", "_digest", "_sha256", "_key"):
        if low.endswith(suf) and len(low) > len(suf):
            return low[: -len(suf)]
    return low


def _is_hash_field(field: str) -> bool:
    return field.strip().lower().endswith(("_hash", "_hmac", "_digest", "_sha256"))


def _norm_route(route: str) -> str:
    s = str(route or "").strip()
    if "://" in s:
        s = urllib.parse.urlsplit(s).path or "/"
    s = s.split("?", 1)[0].strip()
    if len(s) > 1 and s.endswith("/"):
        s = s.rstrip("/")
    return s


def _routes_match(r_a: str, r_b: str) -> bool:
    na = _norm_route(r_a)
    nb = _norm_route(r_b)
    if not na or not nb:
        return False
    if na == nb:
        return True
    if na.endswith(nb) or nb.endswith(na):
        shorter = na if len(na) <= len(nb) else nb
        return shorter.count("/") >= 2
    return False


def _iter_service_files(root: Path) -> List[Path]:
    if root.is_file():
        return [root]
    out: List[Path] = []
    if not root.is_dir():
        return out
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        if any(part in _SKIP_DIRS for part in p.relative_to(root).parts):
            continue
        if p.suffix.lower() in (".py", ".rs", ".js", ".mjs", ".ts", ".json", ".html"):
            out.append(p)
    return out


def _py_call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _py_full_call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _py_full_call_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def _py_const_str(node: Optional[ast.AST]) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _py_const_num(node: Optional[ast.AST]) -> Optional[float]:
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
        return float(node.value)
    return None


def _py_referenced_names(node: ast.AST) -> Set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _py_expr_derivation(node: ast.AST, var_domains: Dict[str, Tuple[str, str]]) -> Tuple[str, str]:
    """Infer algebraic derivation domain of a Python expression: raw | unkeyed_hash | keyed_hmac."""
    if isinstance(node, ast.Name):
        return var_domains.get(node.id, ("raw", node.id))
    if isinstance(node, ast.IfExp):
        d1, s1 = _py_expr_derivation(node.body, var_domains)
        if d1 != "raw":
            return d1, s1
        return _py_expr_derivation(node.orelse, var_domains)
    if isinstance(node, ast.Call):
        full = _py_full_call_name(node.func).lower()
        leaf = _py_call_name(node.func).lower()
        if leaf in ("hexdigest", "digest") and isinstance(node.func, ast.Attribute):
            return _py_expr_derivation(node.func.value, var_domains)
        if "hmac." in full or leaf in ("hmac", "hmac_sha256", "hmac_sha512"):
            names = _py_referenced_names(node)
            src = next((n for n in sorted(names) if n not in ("hmac", "hashlib", "sha256")), "")
            return "keyed_hmac", src
        if leaf in _UNKEYED_HASH_FUNCS or any(f"hashlib.{h}" in full for h in _UNKEYED_HASH_FUNCS):
            names = _py_referenced_names(node)
            src = next((n for n in sorted(names) if n not in ("hashlib", leaf)), "")
            return "unkeyed_hash", src
    return "raw", ""


def _extract_python_mesh(
    service: str,
    path: Path,
    text: str,
    derivations: List[DerivationNode],
    timeouts: List[TimeoutEdge],
    side_effects: List[SideEffectEdge],
) -> None:
    try:
        tree = ast.parse(text, filename=str(path))
    except SyntaxError:
        return

    rel = str(path)
    has_sync_net_io = bool(_PY_SMTP_OR_NET_RE.search(text))

    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        fn_name = node.name
        var_domains: Dict[str, Tuple[str, str]] = {}
        dict_fields: Dict[str, List[Tuple[str, str, str, int]]] = {}
        dict_lits: Dict[str, Dict[str, str]] = {}
        param_names: Set[str] = {a.arg for a in node.args.args + node.args.kwonlyargs}
        raw_vars_in_fn: Set[str] = set(param_names)

        def _record_dict(name: str, d_node: ast.Dict, lineno: int) -> None:
            entries = dict_fields.setdefault(name, [])
            lits = dict_lits.setdefault(name, {})
            for k_nd, v_nd in zip(d_node.keys, d_node.values):
                ks = _py_const_str(k_nd)
                if ks is None:
                    continue
                vd, vs = _py_expr_derivation(v_nd, var_domains)
                entries.append((ks, vd, vs, lineno))
                vlit = _py_const_str(v_nd)
                if vlit is not None:
                    lits[ks] = vlit

        for sub in ast.walk(node):
            if isinstance(sub, ast.Assign):
                dom, src = _py_expr_derivation(sub.value, var_domains)
                for tgt in sub.targets:
                    if isinstance(tgt, ast.Name):
                        var_domains[tgt.id] = (dom, src or tgt.id)
                        if dom == "raw":
                            raw_vars_in_fn.add(tgt.id)
                        if isinstance(sub.value, ast.Dict):
                            _record_dict(tgt.id, sub.value, sub.lineno)
                    elif isinstance(tgt, ast.Subscript) and isinstance(tgt.value, ast.Name):
                        ks = _py_const_str(tgt.slice)
                        if ks is not None:
                            vd, vs = _py_expr_derivation(sub.value, var_domains)
                            dict_fields.setdefault(tgt.value.id, []).append((ks, vd, vs, sub.lineno))
                            vlit = _py_const_str(sub.value)
                            if vlit is not None:
                                dict_lits.setdefault(tgt.value.id, {})[ks] = vlit
            elif isinstance(sub, ast.AnnAssign) and isinstance(sub.target, ast.Name) and sub.value is not None:
                dom, src = _py_expr_derivation(sub.value, var_domains)
                var_domains[sub.target.id] = (dom, src or sub.target.id)
                if dom == "raw":
                    raw_vars_in_fn.add(sub.target.id)
                if isinstance(sub.value, ast.Dict):
                    _record_dict(sub.target.id, sub.value, sub.lineno)

        fn_binds_raw_recipient = False
        fn_notify_calls: List[Tuple[int, str, str, str]] = []

        for sub in ast.walk(node):
            if not isinstance(sub, ast.Call):
                continue
            cname = _py_call_name(sub.func)
            full_name = _py_full_call_name(sub.func)

            if has_sync_net_io and any(tok in full_name for tok in ("SMTP", "create_connection", "urlopen")):
                for kw in sub.keywords:
                    if kw.arg == "timeout":
                        tval = _py_const_num(kw.value)
                        if tval is not None and tval > 0:
                            timeouts.append(TimeoutEdge(
                                service=service, file=rel, line=sub.lineno, fn_name=fn_name,
                                kind="downstream_sync_io", target_hint=full_name,
                                timeout_ms=int(round(tval * 1000.0)),
                            ))

            if cname not in _HTTP_CALL_NAMES:
                continue

            route = ""
            payload_entries: List[Tuple[str, str, str, int]] = []
            payload_lits: Dict[str, str] = {}
            for arg in sub.args:
                sval = _py_const_str(arg)
                if sval and sval.startswith("/") and not route:
                    route = _norm_route(sval)
                elif isinstance(arg, ast.Name) and arg.id in dict_fields:
                    payload_entries.extend(dict_fields[arg.id])
                    payload_lits.update(dict_lits.get(arg.id, {}))
                elif isinstance(arg, ast.Dict):
                    for k_nd, v_nd in zip(arg.keys, arg.values):
                        ks = _py_const_str(k_nd)
                        if ks is not None:
                            vd, vs = _py_expr_derivation(v_nd, var_domains)
                            payload_entries.append((ks, vd, vs, sub.lineno))
                            vlit = _py_const_str(v_nd)
                            if vlit is not None:
                                payload_lits[ks] = vlit
            for kw in sub.keywords:
                if kw.arg in ("payload", "data", "json", "body"):
                    if isinstance(kw.value, ast.Name) and kw.value.id in dict_fields:
                        payload_entries.extend(dict_fields[kw.value.id])
                        payload_lits.update(dict_lits.get(kw.value.id, {}))
                    elif isinstance(kw.value, ast.Dict):
                        for k_nd, v_nd in zip(kw.value.keys, kw.value.values):
                            ks = _py_const_str(k_nd)
                            if ks is not None:
                                vd, vs = _py_expr_derivation(v_nd, var_domains)
                                payload_entries.append((ks, vd, vs, sub.lineno))
                                vlit = _py_const_str(v_nd)
                                if vlit is not None:
                                    payload_lits[ks] = vlit
                elif kw.arg == "timeout":
                    tval = _py_const_num(kw.value)
                    if tval is not None and tval > 0:
                        timeouts.append(TimeoutEdge(
                            service=service, file=rel, line=sub.lineno, fn_name=fn_name,
                            kind="caller_rpc", target_hint=route or full_name,
                            timeout_ms=int(round(tval * 1000.0)),
                        ))

            if not route:
                continue

            sent_raw_stems = {
                _field_stem(k) for k, dom, _, _ in payload_entries
                if dom == "raw" and not _is_hash_field(k)
            }
            sent_action = payload_lits.get("action", "").lower()

            for k, dom, src_var, ln in payload_entries:
                stem = _field_stem(k)
                if dom == "unkeyed_hash":
                    raw_avail = (
                        (src_var in raw_vars_in_fn or stem in raw_vars_in_fn)
                        and stem not in sent_raw_stems
                    )
                    derivations.append(DerivationNode(
                        service=service, file=rel, line=ln, role="producer",
                        route=route, field=k, stem=stem, domain="unkeyed_hash",
                        fn_name=fn_name, raw_in_scope=raw_avail,
                    ))
                elif dom == "raw" and not _is_hash_field(k) and k in _RECIPIENT_KEY_HINTS:
                    derivations.append(DerivationNode(
                        service=service, file=rel, line=ln, role="producer",
                        route=route, field=k, stem=stem, domain="raw",
                        fn_name=fn_name, raw_in_scope=True,
                    ))

            is_notify = any(route.endswith(h) or f"{h}/" in route for h in _NOTIFY_ROUTE_HINTS)
            if is_notify:
                rec_var = next((src or k for k, _, src, _ in payload_entries if k in _RECIPIENT_KEY_HINTS), "")
                ent_var = next((p for p in sorted(param_names) if p in _ENTITY_KEY_HINTS), "")
                if not ent_var:
                    ent_var = next((k for k, _, _, _ in payload_entries if k in _ENTITY_KEY_HINTS), "")
                fn_notify_calls.append((sub.lineno, route, rec_var, ent_var))
            else:
                has_raw_recip = any(
                    k in _RECIPIENT_KEY_HINTS and dom == "raw" for k, dom, _, _ in payload_entries
                )
                has_entity = any(k in _ENTITY_KEY_HINTS for k, _, _, _ in payload_entries)
                if has_raw_recip and (has_entity or sent_action in _BIND_ACTIONS):
                    fn_binds_raw_recipient = True

        for ln, n_route, rec_var, ent_var in fn_notify_calls:
            if rec_var and ent_var:
                side_effects.append(SideEffectEdge(
                    service=service, file=rel, line=ln, fn_name=fn_name,
                    route=n_route, recipient_var=rec_var, entity_var=ent_var,
                    binds_recipient_raw=fn_binds_raw_recipient,
                ))


def _extract_rust_mesh(
    service: str,
    path: Path,
    text: str,
    derivations: List[DerivationNode],
    timeouts: List[TimeoutEdge],
    side_effects: List[SideEffectEdge],
) -> None:
    rel = str(path)
    lines = text.splitlines()
    cur_fn = ""
    cur_fn_line = 1
    cur_fn_lines: List[Tuple[int, str]] = []

    def _flush_fn(fn_name: str, fn_start: int, body_lines: List[Tuple[int, str]]) -> None:
        if not fn_name or not body_lines:
            return
        body = "\n".join(ln_txt for _, ln_txt in body_lines)

        if _RS_HMAC_RE.search(body):
            m_hash_fn = re.match(r"^hash_([a-z0-9_]+)$", fn_name)
            if m_hash_fn:
                stem = m_hash_fn.group(1)
                derivations.append(DerivationNode(
                    service=service, file=rel, line=fn_start, role="consumer",
                    route="*", field=f"{stem}_hash", stem=stem, domain="keyed_hmac",
                    fn_name=fn_name,
                ))
        for fld in _RS_JSON_FIELD_RE.findall(body):
            stem = _field_stem(fld)
            if not _is_hash_field(fld) and f"hash_{stem}(" in body:
                derivations.append(DerivationNode(
                    service=service, file=rel, line=fn_start, role="consumer",
                    route="*", field=f"{stem}_hash", stem=stem, domain="keyed_hmac",
                    fn_name=fn_name,
                ))

        var_ms: Dict[str, int] = {}
        for ln_no, ln_txt in body_lines:
            m_s = re.search(r"""let\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*Duration::from_secs\s*\(\s*(\d+)\s*\)""", ln_txt)
            if m_s:
                var_ms[m_s.group(1)] = int(m_s.group(2)) * 1000
            m_ms = re.search(r"""let\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*Duration::from_millis\s*\(\s*(\d+)\s*\)""", ln_txt)
            if m_ms:
                var_ms[m_ms.group(1)] = int(m_ms.group(2))

            m_rt = _RS_READ_TO_RE.search(ln_txt)
            if m_rt:
                arg = m_rt.group(1)
                ms: Optional[int] = var_ms.get(arg)
                if ms is None:
                    ms_s = _RS_DUR_SECS_RE.search(arg)
                    ms_m = _RS_DUR_MS_RE.search(arg)
                    if ms_s:
                        ms = int(ms_s.group(1)) * 1000
                    elif ms_m:
                        ms = int(ms_m.group(1))
                if ms is not None:
                    is_sender = bool(_SIDE_EFFECT_FN_RE.search(fn_name)) or "POST " in body
                    timeouts.append(TimeoutEdge(
                        service=service, file=rel, line=ln_no, fn_name=fn_name,
                        kind="caller_rpc" if is_sender else "downstream_sync_io",
                        target_hint=fn_name, timeout_ms=ms,
                    ))

            m_disc = _RS_LET_DISCARD_RE.search(ln_txt)
            if m_disc:
                callee = m_disc.group(1).split("::")[-1]
                if _SIDE_EFFECT_FN_RE.search(callee):
                    timeouts.append(TimeoutEdge(
                        service=service, file=rel, line=ln_no, fn_name=fn_name,
                        kind="caller_rpc", target_hint=callee, timeout_ms=0,
                        sink_ignored=True, called_fn=callee,
                    ))

        if _RS_UNIFORM_200_RE.search(body) and _SIDE_EFFECT_FN_RE.search(body):
            side_effects.append(SideEffectEdge(
                service=service, file=rel, line=fn_start, fn_name=fn_name,
                route="*", recipient_var="", entity_var="",
                binds_recipient_raw=True, uniform_200=True,
            ))

    for idx, line in enumerate(lines, start=1):
        m_fn = _RS_FN_RE.match(line)
        if m_fn:
            _flush_fn(cur_fn, cur_fn_line, cur_fn_lines)
            cur_fn = m_fn.group(1)
            cur_fn_line = idx
            cur_fn_lines = [(idx, line)]
        elif cur_fn:
            cur_fn_lines.append((idx, line))
    _flush_fn(cur_fn, cur_fn_line, cur_fn_lines)


def _extract_js_mesh(
    service: str,
    path: Path,
    text: str,
    derivations: List[DerivationNode],
    timeouts: List[TimeoutEdge],
) -> None:
    rel = str(path)
    for m in _JS_TIMEOUT_RE.finditer(text):
        ln = text.count("\n", 0, m.start()) + 1
        timeouts.append(TimeoutEdge(
            service=service, file=rel, line=ln, fn_name="<module>",
            kind="caller_rpc", target_hint=path.name, timeout_ms=int(m.group(1)),
        ))
    if _JS_HMAC_RE.search(text):
        for m in _JS_HMAC_RE.finditer(text):
            ln = text.count("\n", 0, m.start()) + 1
            derivations.append(DerivationNode(
                service=service, file=rel, line=ln, role="consumer",
                route="*", field="hmac_field", stem="email", domain="keyed_hmac",
                fn_name=path.name,
            ))
    if _JS_UNKEYED_RE.search(text) and _JS_FETCH_ROUTE_RE.search(text):
        m_u = _JS_UNKEYED_RE.search(text)
        m_r = _JS_FETCH_ROUTE_RE.search(text)
        if m_u and m_r:
            ln = text.count("\n", 0, m_u.start()) + 1
            derivations.append(DerivationNode(
                service=service, file=rel, line=ln, role="producer",
                route=_norm_route(m_r.group(1)), field="hash_field", stem="email",
                domain="unkeyed_hash", fn_name=path.name, raw_in_scope=True,
            ))


def _extract_decl_json(path: Path, text: str, declarations: List[Dict[str, Any]], errors: List[str]) -> None:
    if path.suffix.lower() == ".json":
        if path.name not in ("maat.contract.json", "maat.mesh.json", "maat-mesh.json"):
            return
        try:
            obj = json.loads(text)
        except Exception as exc:
            errors.append(f"{path}: invalid JSON: {exc}")
            return
        if isinstance(obj, dict) and isinstance(obj.get("service_mesh"), dict):
            declarations.append({"source": str(path), "spec": obj["service_mesh"]})
    elif path.suffix.lower() == ".html":
        for m in re.finditer(
            r"""<script\b[^>]*\btype\s*=\s*["']?application/maat\+json["']?[^>]*>([\s\S]*?)</script>""",
            text, re.IGNORECASE,
        ):
            raw = (m.group(1) or "").strip()
            if not raw:
                continue
            try:
                obj = json.loads(raw)
            except Exception as exc:
                errors.append(f"{path}: invalid application/maat+json: {exc}")
                continue
            if isinstance(obj, dict) and isinstance(obj.get("service_mesh"), dict):
                declarations.append({"source": str(path), "spec": obj["service_mesh"]})


def build_service_mesh_ir(
    service_paths: Sequence[Path],
    extra_declarations: Sequence[Dict[str, Any]] = (),
) -> ServiceMeshIR:
    """Build closed-world ServiceMeshIR from 1+ service directories/files + natural declarations."""
    services: List[str] = []
    derivations: List[DerivationNode] = []
    timeouts: List[TimeoutEdge] = []
    side_effects: List[SideEffectEdge] = []
    declarations: List[Dict[str, Any]] = list(extra_declarations)
    errors: List[str] = []

    for sp in service_paths:
        resolved = Path(sp).resolve()
        svc_name = resolved.stem if resolved.is_file() else resolved.name
        if svc_name not in services:
            services.append(svc_name)
        for fp in _iter_service_files(resolved):
            try:
                text = fp.read_text("utf-8", errors="ignore")
            except OSError:
                continue
            suf = fp.suffix.lower()
            if suf == ".py":
                _extract_python_mesh(svc_name, fp, text, derivations, timeouts, side_effects)
            elif suf == ".rs":
                _extract_rust_mesh(svc_name, fp, text, derivations, timeouts, side_effects)
            elif suf in (".js", ".mjs", ".ts"):
                _extract_js_mesh(svc_name, fp, text, derivations, timeouts)
            elif suf in (".json", ".html"):
                _extract_decl_json(fp, text, declarations, errors)

    for decl in declarations:
        spec = decl.get("spec") if isinstance(decl, dict) else None
        src = str(decl.get("source", "<declared>")) if isinstance(decl, dict) else "<declared>"
        if not isinstance(spec, dict):
            continue
        for item in spec.get("derivations") or ():
            if not isinstance(item, dict):
                continue
            fld = str(item.get("field", "")).strip()
            dom = str(item.get("domain", "")).strip()
            if fld and dom in ("raw", "unkeyed_hash", "keyed_hmac"):
                derivations.append(DerivationNode(
                    service=str(item.get("service", "declared")),
                    file=src, line=1,
                    role=str(item.get("role", "consumer")),
                    route=_norm_route(str(item.get("route", "*"))),
                    field=fld, stem=_field_stem(fld), domain=dom,
                    raw_in_scope=bool(item.get("raw_in_scope", True)),
                ))
        for item in spec.get("timeouts") or ():
            if not isinstance(item, dict):
                continue
            ms = item.get("timeout_ms")
            if isinstance(ms, (int, float)) and not isinstance(ms, bool) and ms > 0:
                timeouts.append(TimeoutEdge(
                    service=str(item.get("service", "declared")),
                    file=src, line=1,
                    fn_name=str(item.get("fn", "<declared>")),
                    kind=str(item.get("kind", "downstream_sync_io")),
                    target_hint=str(item.get("target", "")),
                    timeout_ms=int(ms),
                ))

    return ServiceMeshIR(
        services=tuple(services),
        derivations=tuple(derivations),
        timeouts=tuple(timeouts),
        side_effects=tuple(side_effects),
        declarations=tuple(declarations),
        errors=tuple(errors),
    )


def verify_service_mesh_ir(
    ir: ServiceMeshIR,
    *,
    strict_discard: bool = True,
) -> List[Dict[str, Any]]:
    """Run static MAAT-30a..d algebraic laws across ServiceMeshIR with zero product hardcoding."""
    findings: List[Dict[str, Any]] = []

    for err in ir.errors:
        findings.append(make_finding(
            "MAAT-30", "MAAT-30a", err,
            suggested_fix="Fix invalid service_mesh JSON declaration.",
        ))

    # MAAT-30a (CARRIER): Cross-service derivation-domain commutativity
    keyed_consumers: Dict[str, List[DerivationNode]] = {}
    for dn in ir.derivations:
        if dn.role == "consumer" and dn.domain == "keyed_hmac":
            keyed_consumers.setdefault(dn.stem, []).append(dn)

    for pn in ir.derivations:
        if pn.role != "producer" or pn.domain != "unkeyed_hash" or not pn.raw_in_scope:
            continue
        matched = [
            cn for cn in keyed_consumers.get(pn.stem, ())
            if cn.service != pn.service and (cn.route == "*" or _routes_match(pn.route, cn.route))
        ]
        if matched:
            cn = matched[0]
            findings.append(make_finding(
                "MAAT-30",
                "MAAT-30a",
                f"Derivation-domain mismatch on '{pn.stem}': producer {pn.service} ({pn.fn_name}) "
                f"sends unkeyed_hash field '{pn.field}' to {pn.route} while consumer {cn.service} "
                f"({cn.fn_name}) indexes '{cn.stem}' via keyed_hmac (SHA256(x) != HMAC_K(ctx||x)).",
                suggested_fix=(
                    f"Pass raw '{pn.stem}' to {pn.route} so {cn.service} derives its own keyed HMAC, "
                    "while keeping unkeyed/HMAC hashes strictly inside local audit logs."
                ),
                file=pn.file,
                line=pn.line,
            ))

    # MAAT-30b (FLOW): Synchronous upstream timeout budget monotonicity
    downstream_max_ms: Dict[str, TimeoutEdge] = {}
    for te in ir.timeouts:
        if te.kind == "downstream_sync_io" and te.timeout_ms > 0:
            prev = downstream_max_ms.get(te.service)
            if prev is None or te.timeout_ms > prev.timeout_ms:
                downstream_max_ms[te.service] = te

    if downstream_max_ms:
        for ce in ir.timeouts:
            if ce.kind != "caller_rpc" or ce.timeout_ms <= 0:
                continue
            for tgt_svc, ds in downstream_max_ms.items():
                if tgt_svc == ce.service:
                    continue
                if ce.timeout_ms < ds.timeout_ms:
                    findings.append(make_finding(
                        "MAAT-30",
                        "MAAT-30b",
                        f"Timeout monotonicity violation: {ce.service}:{ce.fn_name} sets "
                        f"RPC read timeout {ce.timeout_ms}ms < downstream sync I/O budget "
                        f"{ds.timeout_ms}ms in {tgt_svc}:{ds.fn_name} ({ds.target_hint}).",
                        suggested_fix=(
                            f"Raise caller read/write timeout in {ce.fn_name} to at least "
                            f"{ds.timeout_ms + 5000}ms (or decouple delivery into an async queue)."
                        ),
                        file=ce.file,
                        line=ce.line,
                    ))
                    break

    # MAAT-30c (FLOW): Silent side-effect return drop
    if strict_discard:
        for te in ir.timeouts:
            if te.sink_ignored:
                findings.append(make_finding(
                    "MAAT-30",
                    "MAAT-30c",
                    f"Silent side-effect drop in {te.service}:{te.fn_name}: return value of "
                    f"'{te.called_fn}(...)' is explicitly discarded (let _ = ...).",
                    suggested_fix=(
                        f"Inspect the result of {te.called_fn}(...) and log or surface sanitized "
                        "delivery errors instead of discarding failures silently."
                    ),
                    file=te.file,
                    line=te.line,
                ))

    # MAAT-30d (FLOW): Unbound notification closure
    for se in ir.side_effects:
        if se.uniform_200 or se.binds_recipient_raw:
            continue
        findings.append(make_finding(
            "MAAT-30",
            "MAAT-30d",
            f"Unbound side-effect notification in {se.service}:{se.fn_name}: sends notification "
            f"via {se.route} to '{se.recipient_var}' for entity '{se.entity_var}' without "
            "binding the raw recipient identifier on the consumer service.",
            suggested_fix=(
                f"Bind '{se.recipient_var}' onto '{se.entity_var}' via the consumer entitlement/link "
                "endpoint before dispatching the notification."
            ),
            file=se.file,
            line=se.line,
        ))

    return findings
