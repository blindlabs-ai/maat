#!/usr/bin/env python3
"""Maat Declarative E2E Contract Runner & 5-Way Counterfactual Knockout Engine."""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from . import make_finding
from .contract_ir import run_dom_step, run_truncated_token_ko, validate_dom_step, validate_truncated_ko

_ALLOWED_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_KO_KEYS = frozenset({"auth_missing", "concurrent_replay", "post_terminate", "canary_taint", "upstream_chaos", "truncated_token"})
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_STEP_ID_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_DOT_PATH_RE = re.compile(r"^[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*$")
_TPL_EXPR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*$")
_TPL_TOKEN_RE = re.compile(r"\{\{([^{}]*)\}\}")
_FORGED_TOKEN = "maat-forged-invalid-token-000"


@dataclass(frozen=True)
class _HttpResult:
    status: int
    raw_bytes: bytes
    parsed_json: Any
    error: str = ""


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _no_crlf(s: str, label: str) -> None:
    if "\r" in s or "\n" in s:
        raise ValueError(f"{label} contains forbidden CR/LF characters")


def _req_bool(obj: Dict[str, Any], key: str, label: str, default: bool) -> bool:
    if key not in obj:
        return default
    if not isinstance(obj[key], bool):
        raise ValueError(f"{label}.{key} must be a boolean")
    return obj[key]


def _val_path(path: Any, label: str) -> str:
    if not isinstance(path, str) or not path:
        raise ValueError(f"{label} must be a non-empty string")
    _no_crlf(path, label)
    if not path.startswith("/") or "://" in path:
        raise ValueError(f"{label} must be a relative path starting with '/'")
    return path


def _val_headers(headers: Any, label: str) -> Dict[str, str]:
    if headers is None:
        return {}
    if not isinstance(headers, dict):
        raise ValueError(f"{label} must be an object")
    out: Dict[str, str] = {}
    for k, v in headers.items():
        if not isinstance(k, str) or not k or not isinstance(v, str):
            raise ValueError(f"{label} headers must map non-empty strings to strings")
        _no_crlf(k, f"{label} header")
        _no_crlf(v, f"{label} header value")
        out[k] = v
    return out


def _norm_statuses(raw: Any, default: Sequence[int], label: str) -> List[int]:
    if raw is None:
        return list(default)
    items = [raw] if _is_int(raw) else (raw if isinstance(raw, list) and raw else None)
    if items is None:
        raise ValueError(f"{label} must be an int or non-empty list of status codes")
    out: List[int] = []
    for c in items:
        if not _is_int(c) or c < 100 or c > 599:
            raise ValueError(f"{label} contains invalid HTTP status code")
        out.append(int(c))
    return out


def _scan_tpl_vars(value: Any, label: str, out: Set[str]) -> None:
    if isinstance(value, str):
        pos = 0
        while True:
            idx = value.find("{{", pos)
            if idx < 0:
                if "}}" in value[pos:]:
                    raise ValueError(f"{label} has unmatched closing braces")
                return
            if "}}" in value[pos:idx]:
                raise ValueError(f"{label} has unmatched closing braces")
            end = value.find("}}", idx + 2)
            if end < 0:
                raise ValueError(f"{label} has unclosed template braces")
            expr = value[idx + 2:end]
            if "{{" in expr or not _TPL_EXPR_RE.match(expr) or "__" in expr:
                raise ValueError(f"{label} contains unsafe template expression")
            out.add(expr.split(".", 1)[0])
            pos = end + 2
    elif isinstance(value, list):
        for i, item in enumerate(value):
            _scan_tpl_vars(item, f"{label}[{i}]", out)
    elif isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise ValueError(f"{label} keys must be strings")
            _scan_tpl_vars(k, f"{label}.<key>", out)
            _scan_tpl_vars(v, f"{label}.{k}", out)


def _val_step(raw: Any, label: str, *, req_id: bool, def_status: Sequence[int]) -> Dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError(f"{label} must be an object")
    if raw.get("kind") in ("dom_input_check", "dom_action_check"):
        return validate_dom_step(raw, label)
    sid = raw.get("id", "")
    if (req_id or sid) and (not isinstance(sid, str) or not _STEP_ID_RE.match(sid)):
        raise ValueError(f"{label}.id must match [A-Za-z0-9_.-]+")
    rm = raw.get("method")
    if not isinstance(rm, str) or rm.upper() not in _ALLOWED_METHODS:
        raise ValueError(f"{label}.method must be an allowed HTTP method")
    method = rm.upper()
    out: Dict[str, Any] = {
        "method": method,
        "path": _val_path(raw.get("path"), f"{label}.path"),
        "mutating": _req_bool(raw, "mutating", label, method in _MUTATING_METHODS),
        "idempotent_check": _req_bool(raw, "idempotent_check", label, False),
        "headers": _val_headers(raw.get("headers"), f"{label}.headers"),
        "expect_status": _norm_statuses(raw.get("expect_status"), def_status, f"{label}.expect_status"),
    }
    if sid:
        out["id"] = sid
    if raw.get("target") in ("producer", "consumer"):
        out["target"] = str(raw["target"])
    if "body" in raw:
        out["body"] = raw["body"]
    if "expect_json" in raw:
        if not isinstance(raw["expect_json"], dict):
            raise ValueError(f"{label}.expect_json must be an object")
        out["expect_json"] = dict(raw["expect_json"])
    if "expect_json_prefix" in raw:
        ep = raw["expect_json_prefix"]
        if not isinstance(ep, dict) or not all(isinstance(k, str) and k and isinstance(v, str) for k, v in ep.items()):
            raise ValueError(f"{label}.expect_json_prefix must map strings to strings")
        out["expect_json_prefix"] = dict(ep)
    if "capture" in raw:
        cap = raw["capture"]
        if not isinstance(cap, dict):
            raise ValueError(f"{label}.capture must be an object")
        for ck, cv in cap.items():
            if not isinstance(ck, str) or not _IDENT_RE.match(ck):
                raise ValueError(f"{label}.capture key must be a valid identifier")
            if not isinstance(cv, str) or not _DOT_PATH_RE.match(cv):
                raise ValueError(f"{label}.capture path must be a dot-path")
        out["capture"] = dict(cap)
    return out


def _val_knockouts(raw_ko: Any, step_ids: Set[str], auth_hdr: str, avail: Set[str]) -> Dict[str, Any]:
    if raw_ko is None:
        return {}
    if not isinstance(raw_ko, dict):
        raise ValueError("knockouts must be an object")
    unknown = sorted(set(raw_ko.keys()) - _KO_KEYS)
    if unknown:
        raise ValueError(f"Unknown knockout section(s): {', '.join(unknown)}")
    out: Dict[str, Any] = {}
    if "auth_missing" in raw_ko:
        am = raw_ko["auth_missing"]
        if isinstance(am, bool):
            out["auth_missing"] = am
        elif isinstance(am, dict):
            out["auth_missing"] = {"expect_status": _norm_statuses(am.get("expect_status"), [401, 403], "knockouts.auth_missing.expect_status")}
        else:
            raise ValueError("knockouts.auth_missing must be bool or object")
        if out["auth_missing"] and not auth_hdr:
            raise ValueError("knockouts.auth_missing requires non-empty auth_header")
    if "concurrent_replay" in raw_ko:
        cr = raw_ko["concurrent_replay"]
        if not isinstance(cr, list):
            raise ValueError("knockouts.concurrent_replay must be a list")
        out["concurrent_replay"] = []
        for idx, it in enumerate(cr):
            lbl = f"knockouts.concurrent_replay[{idx}]"
            if not isinstance(it, dict):
                raise ValueError(f"{lbl} must be an object")
            sid = it.get("step_id")
            if not isinstance(sid, str) or sid not in step_ids:
                raise ValueError(f"{lbl}.step_id must reference a defined step")
            th = it.get("threads", 2)
            if not _is_int(th) or th < 2 or th > 32:
                raise ValueError(f"{lbl}.threads must be int in [2, 32]")
            ent: Dict[str, Any] = {"step_id": sid, "threads": int(th)}
            if "expect_identical_field" in it:
                fld = it["expect_identical_field"]
                if not isinstance(fld, str) or not _DOT_PATH_RE.match(fld):
                    raise ValueError(f"{lbl}.expect_identical_field must be dot-path")
                ent["expect_identical_field"] = fld
            if "max_successes" in it:
                ms = it["max_successes"]
                if not _is_int(ms) or ms < 0:
                    raise ValueError(f"{lbl}.max_successes must be >= 0")
                ent["max_successes"] = int(ms)
            for bk in ("single_use", "require_all_succeed"):
                if bk in it:
                    ent[bk] = _req_bool(it, bk, lbl, False)
            if "body" in it:
                ent["body"] = it["body"]
            out["concurrent_replay"].append(ent)
    if "post_terminate" in raw_ko:
        pt = raw_ko["post_terminate"]
        if not isinstance(pt, list):
            raise ValueError("knockouts.post_terminate must be a list")
        out["post_terminate"] = []
        for idx, it in enumerate(pt):
            lbl = f"knockouts.post_terminate[{idx}]"
            if not isinstance(it, dict):
                raise ValueError(f"{lbl} must be an object")
            ts = _val_step(it.get("terminate_step"), f"{lbl}.terminate_step", req_id=False, def_status=[200, 202, 204])
            pr = it.get("probe_steps")
            if not isinstance(pr, list) or not pr:
                raise ValueError(f"{lbl}.probe_steps must be a non-empty list")
            out["post_terminate"].append({
                "terminate_step": ts,
                "probe_steps": [_val_step(p, f"{lbl}.probe_steps[{i}]", req_id=False, def_status=[403, 404, 409]) for i, p in enumerate(pr)],
            })
    if "canary_taint" in raw_ko:
        ct = raw_ko["canary_taint"]
        if not isinstance(ct, dict):
            raise ValueError("knockouts.canary_taint must be an object")
        cans, eps = ct.get("canaries"), ct.get("scan_endpoints")
        if not isinstance(cans, list) or not cans or not all(isinstance(c, str) and c for c in cans):
            raise ValueError("knockouts.canary_taint.canaries must be non-empty string list")
        if not isinstance(eps, list) or not eps:
            raise ValueError("knockouts.canary_taint.scan_endpoints must be non-empty list")
        out["canary_taint"] = {
            "canaries": list(cans),
            "scan_endpoints": [_val_path(ep, f"knockouts.canary_taint.scan_endpoints[{i}]") for i, ep in enumerate(eps)],
        }
    if "upstream_chaos" in raw_ko:
        uc_raw = raw_ko["upstream_chaos"]
        uc_list = uc_raw if isinstance(uc_raw, list) else [uc_raw]
        if not uc_list:
            raise ValueError("knockouts.upstream_chaos must not be empty")
        out["upstream_chaos"] = []
        for idx, it in enumerate(uc_list):
            lbl = f"knockouts.upstream_chaos[{idx}]"
            if not isinstance(it, dict):
                raise ValueError(f"{lbl} must be an object")
            fs = it.get("fault_status", 500)
            if not _is_int(fs) or fs < 400 or fs > 599:
                raise ValueError(f"{lbl}.fault_status must be 4xx/5xx")
            ps = _val_step(it.get("probe_step"), f"{lbl}.probe_step", req_id=False, def_status=[500, 502, 503, 504, 400, 422, 200])
            ent = {"fault_status": int(fs), "forbid_ok_true": _req_bool(it, "forbid_ok_true", lbl, True), "probe_step": ps}
            if "expect_status" in it:
                ent["expect_status"] = _norm_statuses(it["expect_status"], [500, 502, 503], f"{lbl}.expect_status")
            out["upstream_chaos"].append(ent)
    if "truncated_token" in raw_ko:
        out["truncated_token"] = validate_truncated_ko(raw_ko["truncated_token"], _val_step, _norm_statuses)

    used: Set[str] = set()
    _scan_tpl_vars(out, "knockouts", used)
    missing = sorted(used - avail)
    if missing:
        raise ValueError(f"knockouts reference undefined variable(s): {', '.join(missing)}")
    return out


def load_e2e_spec(path: Path) -> Dict[str, Any]:
    """Load and strictly validate a declarative maat.e2e.json specification."""
    sp = Path(path)
    if not sp.is_file():
        raise ValueError(f"E2E spec file does not exist: {sp.name}")
    try:
        raw = json.loads(sp.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Failed to parse E2E spec JSON ({sp.name}): {exc}") from exc

    if not isinstance(raw, dict):
        raise ValueError("E2E spec root must be a JSON object")
    if not _is_int(raw.get("version")) or raw["version"] != 1:
        raise ValueError("E2E spec 'version' must be integer 1")
    name = raw.get("name")
    if not isinstance(name, str) or not _STEP_ID_RE.match(name):
        raise ValueError("E2E spec 'name' must match [A-Za-z0-9_.-]+")

    ah = "" if raw.get("auth_header") is None else raw.get("auth_header")
    if not isinstance(ah, str):
        raise ValueError("E2E spec 'auth_header' must be a string")
    _no_crlf(ah, "auth_header")
    if "auth_header" in raw and not ah.strip():
        raise ValueError("E2E spec 'auth_header' cannot be blank when specified")
    ah = ah.strip()

    raw_vars = raw.get("variables", {})
    if not isinstance(raw_vars, dict):
        raise ValueError("E2E spec 'variables' must be an object")
    variables: Dict[str, Any] = {}
    for vk, vv in raw_vars.items():
        if not isinstance(vk, str) or not _IDENT_RE.match(vk):
            raise ValueError(f"Invalid variable name '{vk}'")
        if isinstance(vv, str):
            _no_crlf(vv, f"variables.{vk}")
            if "{{" in vv or "}}" in vv:
                raise ValueError(f"variables.{vk} must not contain template braces")
        elif vv is not None and not isinstance(vv, (int, float, bool, dict, list)):
            raise ValueError(f"variables.{vk} has unsupported type")
        variables[vk] = vv

    raw_steps = raw.get("steps")
    if not isinstance(raw_steps, list) or not raw_steps:
        raise ValueError("E2E spec 'steps' must be a non-empty list")

    avail: Set[str] = set(variables.keys())
    seen_ids: Set[str] = set()
    steps: List[Dict[str, Any]] = []
    for idx, rs in enumerate(raw_steps):
        st = _val_step(rs, f"steps[{idx}]", req_id=True, def_status=[200])
        sid = st["id"]
        if sid in seen_ids:
            raise ValueError(f"Duplicate step id '{sid}'")
        seen_ids.add(sid)
        refs: Set[str] = set()
        _scan_tpl_vars(st, f"steps[{idx}]", refs)
        missing = sorted(refs - avail)
        if missing:
            raise ValueError(f"steps[{idx}] ('{sid}') references undefined variable(s): {', '.join(missing)}")
        avail.update(st.get("capture", {}).keys())
        steps.append(st)

    knockouts = _val_knockouts(raw.get("knockouts"), seen_ids, ah, avail)

    raw_cleanup = raw.get("cleanup", [])
    if not isinstance(raw_cleanup, list):
        raise ValueError("E2E spec 'cleanup' must be a list")
    cleanup: List[Dict[str, Any]] = []
    for idx, rc in enumerate(raw_cleanup):
        cs = _val_step(rc, f"cleanup[{idx}]", req_id=False, def_status=[200, 202, 204, 404])
        crefs: Set[str] = set()
        _scan_tpl_vars(cs, f"cleanup[{idx}]", crefs)
        missing = sorted(crefs - avail)
        if missing:
            raise ValueError(f"cleanup[{idx}] references undefined variable(s): {', '.join(missing)}")
        cleanup.append(cs)

    return {
        "version": 1, "name": name, "auth_header": ah, "variables": variables,
        "steps": steps, "knockouts": knockouts, "cleanup": cleanup, "_spec_file": sp.name,
    }


def _dot_get(obj: Any, dot_path: str) -> Tuple[bool, Any]:
    cur = obj
    for part in dot_path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and 0 <= int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return False, None
    return True, cur


def _render_val(val: Any, scope: Dict[str, Any]) -> Any:
    if isinstance(val, str):
        if val.startswith("{{") and val.endswith("}}") and val.count("{{") == 1 and val.count("}}") == 1:
            expr = val[2:-2]
            ok, res = _dot_get(scope, expr)
            if not ok:
                raise LookupError(f"missing template variable '{expr}'")
            return res

        def _sub(m: re.Match[str]) -> str:
            ok, res = _dot_get(scope, m.group(1))
            if not ok:
                raise LookupError(f"missing template variable '{m.group(1)}'")
            return str(res)

        return _TPL_TOKEN_RE.sub(_sub, val)
    if isinstance(val, list):
        return [_render_val(x, scope) for x in val]
    if isinstance(val, dict):
        return {str(_render_val(k, scope)): _render_val(v, scope) for k, v in val.items()}
    return val


def _render_path(tpl: str, scope: Dict[str, Any]) -> str:
    rendered = str(_render_val(tpl, scope))
    _no_crlf(rendered, "rendered path")
    if not rendered.startswith("/") or "://" in rendered or "/../" in rendered or rendered.endswith("/.."):
        raise ValueError("rendered path failed safety validation")
    return rendered


def _redact(text: str, secrets: Sequence[str]) -> str:
    out = text
    for sec in secrets:
        if sec and len(sec) >= 3:
            out = out.replace(sec, "[REDACTED]")
            q = urllib.parse.quote(sec, safe="")
            if q and q != sec:
                out = out.replace(q, "[REDACTED]")
    return out


def _http_call(
    base_url: str, method: str, path: str, *, body: Any = None, headers: Optional[Dict[str, str]] = None,
    auth_header: str = "", auth_token: Optional[str] = None, timeout: float = 8.0, secrets: Sequence[str] = (),
) -> _HttpResult:
    hdrs: Dict[str, str] = {"Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    if auth_header:
        if auth_token is None:
            for k in [k for k in hdrs if k.lower() == auth_header.lower()]:
                del hdrs[k]
        else:
            hdrs[auth_header] = auth_token
    data: Optional[bytes] = None
    if body is not None:
        if isinstance(body, str):
            data = body.encode("utf-8")
        else:
            data = json.dumps(body, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(f"{base_url}{path}", data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw, status = resp.read(), int(resp.status)
    except urllib.error.HTTPError as err:
        status = int(err.code)
        try:
            raw = err.read()
        except OSError:
            raw = b""
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        return _HttpResult(0, b"", None, _redact(str(exc), secrets))
    parsed: Any = None
    if raw:
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            parsed = None
    return _HttpResult(status, raw, parsed)


def _call_step(
    base_url: str, step: Dict[str, Any], scope: Dict[str, Any], auth_hdr: str,
    tok: Optional[str], timeout: float, secrets: Sequence[str],
) -> Tuple[Optional[_HttpResult], str]:
    try:
        path = _render_path(step["path"], scope)
        body = _render_val(step["body"], scope) if "body" in step else None
        headers = {k: str(_render_val(v, scope)) for k, v in step["headers"].items()}
    except (LookupError, ValueError) as exc:
        return None, _redact(str(exc), secrets)
    return _http_call(base_url, step["method"], path, body=body, headers=headers, auth_header=auth_hdr, auth_token=tok, timeout=timeout, secrets=secrets), ""


def _json_eq(a: Any, b: Any) -> bool:
    if isinstance(b, bool) or isinstance(a, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if isinstance(b, dict) and isinstance(a, dict):
        return len(a) == len(b) and all(k in a and _json_eq(a[k], v) for k, v in b.items())
    if isinstance(b, list) and isinstance(a, list):
        return len(a) == len(b) and all(_json_eq(x, y) for x, y in zip(a, b))
    return a == b


def _eval_step(step: Dict[str, Any], res: _HttpResult, scope: Dict[str, Any], secrets: Sequence[str]) -> Tuple[bool, str]:
    if res.error:
        return False, f"http error: {res.error}"
    if res.status not in step["expect_status"]:
        return False, f"expected status {step['expect_status']}, got {res.status}"
    if "expect_json" in step:
        if not isinstance(res.parsed_json, dict):
            return False, "expected JSON object for expect_json"
        for k, raw_exp in step["expect_json"].items():
            ok, act = _dot_get(res.parsed_json, k)
            if not ok or not _json_eq(act, _render_val(raw_exp, scope)):
                return False, _redact(f"expect_json mismatch at '{k}'", secrets)
    if "expect_json_prefix" in step:
        if not isinstance(res.parsed_json, dict):
            return False, "expected JSON object for expect_json_prefix"
        for k, raw_p in step["expect_json_prefix"].items():
            ok, act = _dot_get(res.parsed_json, k)
            pref = str(_render_val(raw_p, scope))
            if not ok or not isinstance(act, str) or not act.startswith(pref):
                return False, _redact(f"expect_json_prefix mismatch at '{k}'", secrets)
    return True, "ok"


def _ko_verdict(name: str, checks: List[Dict[str, Any]], fails: List[str]) -> Dict[str, Any]:
    ok = not fails
    return {"name": name, "status": "passed" if ok else "failed", "passed": ok, "checks": checks, "detail": "ok" if ok else "; ".join(fails)}


def _run_auth_missing(spec: Dict[str, Any], cfg: Any, base_url: str, scope: Dict[str, Any], timeout: float, secrets: Sequence[str]) -> Dict[str, Any]:
    allowed = cfg["expect_status"] if isinstance(cfg, dict) else [401, 403]
    ah = spec["auth_header"]
    checks, fails = [], []
    for st in spec["steps"]:
        if not st["mutating"] or st.get("target") == "consumer":
            continue
        for mode, tok in (("no_auth", None), ("forged_auth", _FORGED_TOKEN)):
            res, rerr = _call_step(base_url, st, scope, ah, tok, timeout, secrets)
            if res is None:
                checks.append({"target": st["path"], "mode": mode, "passed": False, "status": 0})
                fails.append(f"{st['id']}: {rerr}")
                break
            ok = (not res.error) and (res.status in allowed)
            checks.append({"target": st["path"], "mode": mode, "passed": ok, "status": res.status})
            if not ok:
                fails.append(f"{st['id']} ({mode}) returned HTTP {res.status}, expected {allowed}")
    return _ko_verdict("auth_missing", checks, fails)


def _run_concurrent_replay(spec: Dict[str, Any], items: Sequence[Dict[str, Any]], base_url: str, auth_token: str, scope: Dict[str, Any], timeout: float, secrets: Sequence[str]) -> Dict[str, Any]:
    by_id = {s["id"]: s for s in spec["steps"]}
    ah = spec["auth_header"]
    tok = auth_token if ah else None
    checks, fails = [], []
    for item in items:
        st, th = by_id[item["step_id"]], item["threads"]
        try:
            path = _render_path(st["path"], scope)
            raw_body = item["body"] if "body" in item else st.get("body")
            body = _render_val(raw_body, scope) if raw_body is not None else None
            hdrs = {k: str(_render_val(v, scope)) for k, v in st["headers"].items()}
        except (LookupError, ValueError) as exc:
            checks.append({"target": st["path"], "threads": th, "passed": False, "statuses": []})
            fails.append(_redact(f"{st['id']}: {exc}", secrets))
            continue

        barrier = threading.Barrier(th, timeout=timeout)
        results: List[Optional[_HttpResult]] = [None] * th

        def _worker(idx: int) -> None:
            try:
                barrier.wait()
            except (threading.BrokenBarrierError, TimeoutError) as exc:
                results[idx] = _HttpResult(0, b"", None, f"barrier: {exc}")
                return
            results[idx] = _http_call(base_url, st["method"], path, body=body, headers=hdrs, auth_header=ah, auth_token=tok, timeout=timeout, secrets=secrets)

        ws = [threading.Thread(target=_worker, args=(i,), daemon=True) for i in range(th)]
        for w in ws:
            w.start()
        for w in ws:
            w.join(timeout=timeout + 2.0)

        fres = [r or _HttpResult(0, b"", None, "thread timeout") for r in results]
        statuses = [r.status for r in fres]
        errs = [r.error for r in fres if r.error]
        s5xx = [r.status for r in fres if r.status >= 500]
        succ = [r for r in fres if (not r.error) and (r.status in st["expect_status"])]

        ok, why = True, "ok"
        if errs:
            ok, why = False, f"{st['id']}: transport error ({errs[0]})"
        elif s5xx:
            ok, why = False, f"{st['id']}: server returned 5xx ({s5xx})"
        elif not succ:
            ok, why = False, f"{st['id']}: 0/{th} concurrent requests succeeded (statuses={statuses})"
        else:
            if "expect_identical_field" in item:
                fld = item["expect_identical_field"]
                vals: List[str] = []
                for sr in succ:
                    found, val = _dot_get(sr.parsed_json, fld)
                    if not found:
                        ok, why = False, f"{st['id']}: concurrent response missing '{fld}'"
                        break
                    vals.append(json.dumps(val, sort_keys=True, ensure_ascii=True))
                if ok and len(set(vals)) != 1:
                    ok, why = False, f"{st['id']}: race divergence across '{fld}' ({len(set(vals))} distinct)"
                if ok and item.get("require_all_succeed") and len(succ) != th:
                    ok, why = False, f"{st['id']}: expected {th} successes, got {len(succ)}"
            if ok:
                lim = item["max_successes"] if "max_successes" in item else (1 if item.get("single_use") or "expect_identical_field" not in item else th)
                if len(succ) > lim:
                    ok, why = False, f"{st['id']}: {len(succ)} concurrent successes exceeded limit {lim}"

        checks.append({"target": st["path"], "threads": th, "passed": ok, "statuses": sorted(statuses)})
        if not ok:
            fails.append(why)
    return _ko_verdict("concurrent_replay", checks, fails)


def _run_post_terminate(spec: Dict[str, Any], items: Sequence[Dict[str, Any]], base_url: str, auth_token: str, scope: Dict[str, Any], timeout: float, secrets: Sequence[str]) -> Dict[str, Any]:
    ah = spec["auth_header"]
    tok = auth_token if ah else None
    checks, fails = [], []
    for item in items:
        ts = item["terminate_step"]
        tres, terr = _call_step(base_url, ts, scope, ah, tok, timeout, secrets)
        if tres is None:
            checks.append({"target": ts["path"], "phase": "terminate", "passed": False, "status": 0})
            fails.append(f"terminate_step render error: {terr}")
            continue
        tok_ok, tdet = _eval_step(ts, tres, scope, secrets)
        checks.append({"target": ts["path"], "phase": "terminate", "passed": tok_ok, "status": tres.status})
        if not tok_ok:
            fails.append(f"terminate_step ({ts['path']}): {tdet}")
            continue
        for probe in item["probe_steps"]:
            pres, perr = _call_step(base_url, probe, scope, ah, tok, timeout, secrets)
            if pres is None:
                checks.append({"target": probe["path"], "phase": "probe", "passed": False, "status": 0})
                fails.append(f"probe_step render error: {perr}")
                continue
            pok = (not pres.error) and (pres.status in probe["expect_status"])
            checks.append({"target": probe["path"], "phase": "probe", "passed": pok, "status": pres.status})
            if not pok:
                fails.append(f"post_terminate probe {probe['path']} returned HTTP {pres.status}, expected {probe['expect_status']}")
    return _ko_verdict("post_terminate", checks, fails)


def _run_canary_taint(spec: Dict[str, Any], cfg: Dict[str, Any], base_url: str, auth_token: str, scope: Dict[str, Any], timeout: float, secrets: List[str]) -> Dict[str, Any]:
    ah = spec["auth_header"]
    tok = auth_token if ah else None
    checks, fails, resolved = [], [], []
    for rc in cfg["canaries"]:
        try:
            cv = str(_render_val(rc, scope))
        except LookupError as exc:
            fails.append(_redact(f"canary error: {exc}", secrets))
            continue
        if not cv:
            fails.append("resolved canary value is empty")
            continue
        resolved.append(cv)
        if cv not in secrets:
            secrets.append(cv)
    for ep in cfg["scan_endpoints"]:
        try:
            rep = _render_path(ep, scope)
        except (LookupError, ValueError) as exc:
            checks.append({"target": ep, "passed": False, "status": 0})
            fails.append(_redact(f"scan_endpoint error: {exc}", secrets))
            continue
        res = _http_call(base_url, "GET", rep, auth_header=ah, auth_token=tok, timeout=timeout, secrets=secrets)
        if res.error or not (200 <= res.status < 300):
            checks.append({"target": ep, "passed": False, "status": res.status})
            fails.append(f"canary scan endpoint {ep} failed with HTTP {res.status}")
            continue
        rlow = res.raw_bytes.lower()
        leaked = []
        for can in resolved:
            cb = can.encode("utf-8")
            qb = urllib.parse.quote(can, safe="").encode("utf-8")
            if cb in res.raw_bytes or (qb != cb and qb in res.raw_bytes) or (len(can) >= 6 and cb.lower() in rlow):
                leaked.append(hashlib.sha256(cb).hexdigest()[:12])
        ok = not leaked
        checks.append({"target": ep, "passed": ok, "status": res.status})
        if not ok:
            fails.append(f"endpoint {ep} leaked canary digest(s) {', '.join(leaked)}")
    return _ko_verdict("canary_taint", checks, fails)


def _run_upstream_chaos(spec: Dict[str, Any], items: Sequence[Dict[str, Any]], base_url: str, auth_token: str, scope: Dict[str, Any], chaos_hook: Optional[Callable[[int], None]], timeout: float, secrets: Sequence[str]) -> Dict[str, Any]:
    if chaos_hook is None:
        return {"name": "upstream_chaos", "status": "skipped", "passed": True, "checks": [], "detail": "skipped: chaos_hook not provided"}
    ah = spec["auth_header"]
    tok = auth_token if ah else None
    checks, fails = [], []
    for item in items:
        fs, probe = item["fault_status"], item["probe_step"]
        try:
            chaos_hook(fs)
            res, rerr = _call_step(base_url, probe, scope, ah, tok, timeout, secrets)
        finally:
            chaos_hook(0)
        if res is None:
            checks.append({"target": probe["path"], "fault_status": fs, "passed": False, "status": 0})
            fails.append(f"upstream_chaos probe render error: {rerr}")
            continue
        ok, why = not bool(res.error), "ok"
        if res.error:
            why = f"probe transport error: {res.error}"
        elif item["forbid_ok_true"] and isinstance(res.parsed_json, dict) and res.parsed_json.get("ok") is True:
            ok, why = False, f"outer API returned ok=true during upstream HTTP {fs} fault"
        elif "expect_status" in item and res.status not in item["expect_status"]:
            ok, why = False, f"expected status {item['expect_status']} under chaos, got {res.status}"
        checks.append({"target": probe["path"], "fault_status": fs, "passed": ok, "status": res.status})
        if not ok:
            fails.append(why)
    return _ko_verdict("upstream_chaos", checks, fails)


def run_e2e_contract(
    spec: Dict[str, Any],
    base_url: str,
    *,
    auth_token: str = "",
    run_knockouts: bool = True,
    chaos_hook: Optional[Callable[[int], None]] = None,
    timeout: float = 8.0,
    consumer_url: str = "",
) -> Dict[str, Any]:
    """Execute declarative E2E steps, DOM shadow probes, and 6-way knockouts over live HTTP(S)."""
    if not isinstance(spec, dict) or not spec.get("steps"):
        raise ValueError("spec must be a validated E2E contract dict")
    if timeout <= 0:
        raise ValueError("timeout must be positive")
    if not isinstance(base_url, str) or not base_url.strip():
        raise ValueError("base_url must be a non-empty http(s) URL")
    pu = urllib.parse.urlparse(base_url.strip())
    if pu.scheme not in ("http", "https") or not pu.netloc:
        raise ValueError("base_url must use http:// or https:// with a valid host")
    clean_base = base_url.strip().rstrip("/")
    clean_cons = consumer_url.strip().rstrip("/") if consumer_url else ""
    spec_dir = Path(str(spec.get("_spec_file") or ".")).resolve().parent

    t0 = time.monotonic()
    spec_name = str(spec["name"])
    spec_file = str(spec.get("_spec_file") or f"{spec_name}.e2e.json")
    ah = str(spec.get("auth_header") or "")
    tok = auth_token if ah else None

    scope: Dict[str, Any] = dict(spec.get("variables") or {})
    secrets: List[str] = [auth_token] if auth_token else []
    for vv in scope.values():
        if isinstance(vv, str) and len(vv) >= 4:
            secrets.append(vv)

    step_verdicts: List[Dict[str, Any]] = []
    knockout_verdicts: List[Dict[str, Any]] = []
    cleanup_verdicts: List[Dict[str, Any]] = []
    findings: List[Dict[str, str]] = []

    try:
        for st in spec["steps"]:
            if st.get("kind") in ("dom_input_check", "dom_action_check"):
                passed, detail = run_dom_step(st, scope, spec_dir, _render_val)
                step_verdicts.append({"id": st["id"], "method": st["method"], "path": st["path"], "passed": passed, "status": 200 if passed else 422, "detail": detail})
                if not passed:
                    findings.append(make_finding("MAAT-E2E", f"step:{st['id']}", f"{st['method']} {st['path']}: {detail}", "Ensure consumer DOM inputs, action handlers, and visible feedback satisfy the contract.", spec_file, "1"))
                continue
            step_base = clean_cons if st.get("target") == "consumer" and clean_cons else clean_base
            step_tok = None if st.get("target") == "consumer" and clean_cons else tok
            res, rerr = _call_step(step_base, st, scope, ah if step_tok else "", step_tok, timeout, secrets)
            if res is None:
                detail = f"step '{st['id']}' render failed: {rerr}"
                step_verdicts.append({"id": st["id"], "method": st["method"], "path": st["path"], "passed": False, "status": 0, "detail": detail})
                findings.append(make_finding("MAAT-E2E", f"step:{st['id']}", detail, "Check step variable dependencies.", spec_file, "1"))
                continue
            passed, detail = _eval_step(st, res, scope, secrets)
            if passed and "capture" in st:
                if not isinstance(res.parsed_json, dict):
                    passed, detail = False, "response is not a JSON object for capture"
                else:
                    for ck, cp in st["capture"].items():
                        found, val = _dot_get(res.parsed_json, cp)
                        if not found:
                            passed, detail = False, f"capture path '{cp}' missing in JSON response"
                            break
                        scope[ck] = val
                        if isinstance(val, str) and len(val) >= 4 and val not in secrets:
                            secrets.append(val)
            step_verdicts.append({"id": st["id"], "method": st["method"], "path": st["path"], "passed": passed, "status": res.status, "detail": "ok" if passed else detail})
            if not passed:
                findings.append(make_finding("MAAT-E2E", f"step:{st['id']}", f"{st['method']} {st['path']}: {detail}", f"Ensure {st['id']} satisfies status and response contract.", spec_file, "1"))

        ko_cfg = spec.get("knockouts") or {}
        if run_knockouts and ko_cfg:
            ko_fixes = {
                "auth_missing": "Enforce auth validation before any mutating handler branch.",
                "concurrent_replay": "Serialize or make concurrent mutations idempotent under simultaneous requests.",
                "post_terminate": "Enforce fail-closed 403/404/409 checks after revoke/delete/refund.",
                "canary_taint": "Hash or redact PII/secrets before persisting audit logs or API responses.",
                "upstream_chaos": "Propagate upstream 4xx/5xx failures rather than returning ok=true.",
                "truncated_token": "Reject truncated tokens fail-closed with 400/401/403/422 and never return ok=true.",
            }
            ko_runs: List[Dict[str, Any]] = []
            if ko_cfg.get("auth_missing"):
                ko_runs.append(_run_auth_missing(spec, ko_cfg["auth_missing"], clean_base, scope, timeout, secrets))
            if "concurrent_replay" in ko_cfg:
                ko_runs.append(_run_concurrent_replay(spec, ko_cfg["concurrent_replay"], clean_base, auth_token, scope, timeout, secrets))
            if "post_terminate" in ko_cfg:
                ko_runs.append(_run_post_terminate(spec, ko_cfg["post_terminate"], clean_base, auth_token, scope, timeout, secrets))
            if "canary_taint" in ko_cfg:
                ko_runs.append(_run_canary_taint(spec, ko_cfg["canary_taint"], clean_base, auth_token, scope, timeout, secrets))
            if "upstream_chaos" in ko_cfg:
                ko_runs.append(_run_upstream_chaos(spec, ko_cfg["upstream_chaos"], clean_base, auth_token, scope, chaos_hook, timeout, secrets))
            if "truncated_token" in ko_cfg:
                ko_runs.append(run_truncated_token_ko(ko_cfg["truncated_token"], scope, clean_base, clean_cons, _call_step, ah, tok, timeout, secrets))
            for kv in ko_runs:
                knockout_verdicts.append(kv)
                if not kv["passed"]:
                    findings.append(make_finding("MAAT-E2E", f"knockout:{kv['name']}", kv["detail"], ko_fixes[kv["name"]], spec_file, "1"))
    finally:
        for idx, cstep in enumerate(spec.get("cleanup") or []):
            cres, cerr = _call_step(clean_base, cstep, scope, ah, tok, timeout, secrets)
            if cres is None:
                cleanup_verdicts.append({"index": idx, "method": cstep["method"], "path": cstep["path"], "status": "skipped", "passed": True, "http_status": 0, "detail": f"skipped cleanup: {cerr}"})
                continue
            cok, cdet = _eval_step(cstep, cres, scope, secrets)
            cleanup_verdicts.append({"index": idx, "method": cstep["method"], "path": cstep["path"], "status": "passed" if cok else "failed", "passed": cok, "http_status": cres.status, "detail": "ok" if cok else cdet})

    receipt_payload = {"spec_name": spec_name, "step_verdicts": step_verdicts, "knockout_verdicts": knockout_verdicts}
    canonical = json.dumps(receipt_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return {
        "ok": all(v["passed"] for v in step_verdicts) and all(v["passed"] for v in knockout_verdicts),
        "spec_name": spec_name,
        "version": int(spec["version"]),
        "step_verdicts": step_verdicts,
        "knockout_verdicts": knockout_verdicts,
        "cleanup_verdicts": cleanup_verdicts,
        "findings": findings,
        "findings_count": len(findings),
        "receipt_payload": receipt_payload,
        "receipt_sha256": hashlib.sha256(canonical).hexdigest(),
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
    }


__all__ = ["load_e2e_spec", "run_e2e_contract"]
