#!/usr/bin/env python3
"""Maat Service-Mesh Auto-Generalizing SplitMix64 Fuzzer & Sink Oracle (MAAT-30e).

Zero product hardcoding. Drives any self-declared service mesh spec (or live
endpoint) with deterministic SplitMix64 identities, latency-jitter injection,
and counterfactual unbound vs bound vs unkeyed-hash-mutation knockouts.

Pure Python 3 stdlib, 100% 7-bit ASCII, zero external dependencies.
"""

from __future__ import annotations

import hashlib
import http.client
import http.server
import json
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from . import make_finding
from .service_mesh_ir import build_service_mesh_ir, verify_service_mesh_ir


class SplitMix64:
    """Deterministic 64-bit PRNG for reproducible counterfactual mesh fuzzing."""

    __slots__ = ("_state",)

    def __init__(self, seed: int = 0x4D41415433300001) -> None:
        self._state = int(seed) & 0xFFFFFFFFFFFFFFFF

    def next_u64(self) -> int:
        self._state = (self._state + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
        z = self._state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
        return (z ^ (z >> 31)) & 0xFFFFFFFFFFFFFFFF

    def hex_str(self, n_chars: int = 12) -> str:
        out: List[str] = []
        while len("".join(out)) < n_chars:
            out.append(f"{self.next_u64():016x}")
        return "".join(out)[:n_chars]

    def email(self, domain: str = "fuzz.invalid") -> str:
        return f"u_{self.hex_str(10)}@{domain}"

    def ident(self, prefix: str = "id_") -> str:
        return f"{prefix}{self.hex_str(12)}"


class LoopbackSinkOracle:
    """Zero-dependency loopback HTTP sink with programmable latency jitter for MAAT-30e."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._records: List[Dict[str, Any]] = []
        self._delay_ms: int = 0
        self._status_code: int = 200
        oracle = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw = self.rfile.read(length) if length > 0 else b""
                with oracle._lock:
                    delay = oracle._delay_ms
                    code = oracle._status_code
                if delay > 0:
                    time.sleep(delay / 1000.0)
                try:
                    parsed = json.loads(raw.decode("utf-8")) if raw else {}
                except Exception:
                    parsed = {"raw": raw.decode("utf-8", "replace")}
                with oracle._lock:
                    oracle._records.append({
                        "path": self.path,
                        "body": parsed,
                        "ts_ms": int(time.time() * 1000),
                        "delay_ms": delay,
                    })
                resp = json.dumps({"ok": 200 <= code < 300, "id": f"sink_{len(oracle._records)}"}).encode("utf-8")
                try:
                    self.send_response(code)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(resp)))
                    self.end_headers()
                    self.wfile.write(resp)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    return

        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port: int = int(self._srv.server_address[1])
        self.url: str = f"http://127.0.0.1:{self.port}/sink"
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()

    def set_delay_ms(self, delay_ms: int) -> None:
        with self._lock:
            self._delay_ms = max(0, int(delay_ms))

    def count(self) -> int:
        with self._lock:
            return len(self._records)

    def records(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._records)

    def close(self) -> None:
        self._srv.shutdown()
        self._srv.server_close()


def _http_post_json(
    url: str,
    payload: Dict[str, Any],
    *,
    headers: Optional[Dict[str, str]] = None,
    timeout_s: float = 15.0,
) -> Tuple[int, Dict[str, Any]]:
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    conn = conn_cls(host, port, timeout=timeout_s)
    try:
        raw = json.dumps(payload).encode("utf-8")
        hdrs = {"Content-Type": "application/json", "Content-Length": str(len(raw))}
        if headers:
            hdrs.update(headers)
        conn.request("POST", path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", "replace")
        try:
            data = json.loads(body) if body else {}
        except Exception:
            data = {"raw": body}
        return resp.status, data if isinstance(data, dict) else {"value": data}
    except Exception as exc:
        return 0, {"error": str(exc)}
    finally:
        conn.close()


def _render_template(obj: Any, ctx: Dict[str, str]) -> Any:
    if isinstance(obj, str):
        out = obj
        for k, v in ctx.items():
            out = out.replace("{" + k + "}", v)
        return out
    if isinstance(obj, dict):
        return {k: _render_template(v, ctx) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_render_template(x, ctx) for x in obj]
    return obj


def run_service_mesh_fuzz(
    spec: Dict[str, Any],
    *,
    sink_oracle: Optional[LoopbackSinkOracle] = None,
    sink_counter_fn: Optional[Callable[[], Tuple[int, List[Dict[str, Any]]]]] = None,
    seed: int = 0x4D41415433300001,
    rounds: int = 4,
    jitter_ms_schedule: Sequence[int] = (0, 120),
) -> Dict[str, Any]:
    """Auto-generalizing SplitMix64 counterfactual & latency-jitter fuzzer (MAAT-30e).

    Zero hardcoded domains or routes. Drives any self-declared spec containing:
      - bind_url, bind_payload (template with {identity}, {entity_id}), optional bind_headers
      - trigger_url, trigger_payload (template with {identity}), optional trigger_headers
      - optional uniform_200 (bool, default True)
      - optional mutate_hash_field (e.g. "email_hash") for hash-domain knockout
      - optional raw_identity_field (default "email"), identity_kind ("email" | "ident"), timeout_s
    """
    rng = SplitMix64(seed)
    findings: List[Dict[str, Any]] = []
    checks: List[Dict[str, Any]] = []

    bind_url = str(spec.get("bind_url", "")).strip()
    trigger_url = str(spec.get("trigger_url", "")).strip()
    bind_tpl = spec.get("bind_payload") or {}
    trig_tpl = spec.get("trigger_payload") or {}
    bind_hdrs = dict(spec.get("bind_headers") or {})
    trig_hdrs = dict(spec.get("trigger_headers") or {})
    uniform_200 = bool(spec.get("uniform_200", True))
    id_kind = str(spec.get("identity_kind", "email"))
    mut_field = str(spec.get("mutate_hash_field", "")).strip()
    raw_field = str(spec.get("raw_identity_field", "email")).strip()
    timeout_s = float(spec.get("timeout_s", 15.0))

    if not bind_url or not trigger_url:
        findings.append(make_finding(
            "MAAT-30", "MAAT-30e", "MAAT-30e fuzz spec missing bind_url or trigger_url",
        ))
        return {"ok": False, "seed": seed, "rounds": 0, "checks": checks, "findings": findings}

    def _probe_sink() -> Tuple[int, List[Dict[str, Any]]]:
        if sink_counter_fn is not None:
            return sink_counter_fn()
        if sink_oracle is not None:
            recs = sink_oracle.records()
            return len(recs), recs
        return 0, []

    def _gen_id() -> str:
        return rng.email() if id_kind == "email" else rng.ident("id_")

    n_rounds = max(1, int(rounds))
    schedule = list(jitter_ms_schedule) if jitter_ms_schedule else [0]

    for r_idx in range(n_rounds):
        delay_ms = int(schedule[r_idx % len(schedule)])
        if sink_oracle is not None:
            sink_oracle.set_delay_ms(delay_ms)

        # 1. Counterfactual Unbound Knockout: never bound -> delta_sink MUST == 0
        x_unbound = _gen_id()
        c0, _ = _probe_sink()
        st_u, _ = _http_post_json(
            trigger_url,
            _render_template(trig_tpl, {"identity": x_unbound}),
            headers=trig_hdrs,
            timeout_s=timeout_s,
        )
        c1, _ = _probe_sink()
        delta_unbound = c1 - c0
        ok_u = (delta_unbound == 0) and (st_u == 200 if uniform_200 else st_u in (200, 401, 404))
        checks.append({
            "round": r_idx, "case": "unbound_knockout", "delay_ms": delay_ms,
            "status": st_u, "delta_sink": delta_unbound, "ok": ok_u,
        })
        if not ok_u:
            findings.append(make_finding(
                "MAAT-30",
                "MAAT-30e",
                f"MAAT-30e round {r_idx} unbound knockout failed: status={st_u}, delta_sink={delta_unbound} (expected 0).",
                suggested_fix="Ensure unbound identities never trigger side-effect sink delivery.",
            ))

        # 2. Positive Cross-Service Delivery under Jitter: bind(x) -> trigger(x) -> delta_sink == 1
        x_bound = _gen_id()
        ent_id = rng.ident("ent_")
        st_b, _ = _http_post_json(
            bind_url,
            _render_template(bind_tpl, {"identity": x_bound, "entity_id": ent_id}),
            headers=bind_hdrs,
            timeout_s=timeout_s,
        )
        c2, _ = _probe_sink()
        st_t, _ = _http_post_json(
            trigger_url,
            _render_template(trig_tpl, {"identity": x_bound, "entity_id": ent_id}),
            headers=trig_hdrs,
            timeout_s=timeout_s,
        )
        c3, recs_after = _probe_sink()
        delta_bound = c3 - c2
        payload_hit = any(x_bound in json.dumps(rec) for rec in recs_after[c2:c3])
        ok_b = (
            (200 <= st_b < 300)
            and (200 <= st_t < 300)
            and (delta_bound == 1)
            and (delta_bound != delta_unbound)
            and payload_hit
        )
        checks.append({
            "round": r_idx, "case": "bound_delivery_with_jitter", "delay_ms": delay_ms,
            "bind_status": st_b, "trigger_status": st_t, "delta_sink": delta_bound,
            "payload_matched": payload_hit, "ok": ok_b,
        })
        if not ok_b:
            findings.append(make_finding(
                "MAAT-30",
                "MAAT-30e",
                f"MAAT-30e round {r_idx} bound delivery failed (delay_ms={delay_ms}): "
                f"bind_status={st_b}, trigger_status={st_t}, delta_sink={delta_bound}, payload_matched={payload_hit}.",
                suggested_fix="Verify producer->consumer identity derivation parity and caller I/O timeout budget.",
            ))

        # 3. Adversarial Unkeyed Hash Mutation Knockout
        if mut_field and r_idx == 0:
            x_mut = _gen_id()
            ent_mut = rng.ident("ent_mut_")
            mut_payload = _render_template(bind_tpl, {"identity": x_mut, "entity_id": ent_mut})
            if isinstance(mut_payload, dict):
                mut_payload.pop(raw_field, None)
                mut_payload[mut_field] = hashlib.sha256(x_mut.lower().encode("ascii")).hexdigest()
                _http_post_json(bind_url, mut_payload, headers=bind_hdrs, timeout_s=timeout_s)
                cm0, _ = _probe_sink()
                _http_post_json(
                    trigger_url,
                    _render_template(trig_tpl, {"identity": x_mut, "entity_id": ent_mut}),
                    headers=trig_hdrs,
                    timeout_s=timeout_s,
                )
                cm1, _ = _probe_sink()
                delta_mut = cm1 - cm0
                ok_m = delta_mut == 0
                checks.append({
                    "round": r_idx, "case": "unkeyed_hash_mutation_knockout",
                    "delta_sink": delta_mut, "ok": ok_m,
                })
                if not ok_m:
                    findings.append(make_finding(
                        "MAAT-30",
                        "MAAT-30e",
                        f"MAAT-30e adversarial unkeyed-hash mutation unexpectedly triggered sink (delta={delta_mut}).",
                        suggested_fix="Bind consumer lookup strictly to server-private keyed HMAC derivations.",
                    ))

    if sink_oracle is not None:
        sink_oracle.set_delay_ms(0)

    return {
        "ok": not findings,
        "seed": seed,
        "rounds": n_rounds,
        "checks": checks,
        "findings": findings,
    }


def check_service_mesh(
    service_paths: Sequence[Path],
    *,
    extra_declarations: Sequence[Dict[str, Any]] = (),
    fuzz_spec: Optional[Dict[str, Any]] = None,
    seed: int = 0x4D41415433300001,
    rounds: int = 4,
    strict_discard: bool = True,
) -> Dict[str, Any]:
    """Unified MAAT-30 static IR + optional live fuzz report."""
    ir = build_service_mesh_ir(service_paths, extra_declarations=extra_declarations)
    findings = verify_service_mesh_ir(ir, strict_discard=strict_discard)
    fuzz_rep: Optional[Dict[str, Any]] = None
    if fuzz_spec:
        fuzz_rep = run_service_mesh_fuzz(fuzz_spec, seed=seed, rounds=rounds)
        findings.extend(fuzz_rep.get("findings", []))
    return {
        "ok": not findings,
        "services": list(ir.services),
        "derivations_count": len(ir.derivations),
        "timeouts_count": len(ir.timeouts),
        "side_effects_count": len(ir.side_effects),
        "declarations_count": len(ir.declarations),
        "fuzz": fuzz_rep,
        "findings": findings,
    }
