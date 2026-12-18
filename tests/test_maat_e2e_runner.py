#!/usr/bin/env python3
"""Unit & counterfactual tests for maat_e2e.contract_runner (5-way knockouts)."""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional

HERE = Path(__file__).resolve().parents[1]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from maat_e2e.contract_runner import load_e2e_spec, run_e2e_contract  # noqa: E402


class _PassServerState:
    def __init__(self, sabotage: Optional[str] = None) -> None:
        self.sabotage = sabotage
        self.lock = threading.Lock()
        self.seq = 0
        self.orders: Dict[str, Dict[str, Any]] = {}
        self.audit: List[Dict[str, Any]] = []
        self.upstream_fault = 0
        self.cleanup_calls = 0

    def reset_fault(self, status: int) -> None:
        self.upstream_fault = status


def _make_handler(state: _PassServerState, expected_token: str):
    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _send_json(self, code: int, payload: Any) -> None:
            raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> Dict[str, Any]:
            n = int(self.headers.get("Content-Length", "0") or "0")
            if n <= 0:
                return {}
            return json.loads(self.rfile.read(n).decode("utf-8"))

        def _is_authed(self) -> bool:
            return self.headers.get("X-Ops-Local-Key", "") == expected_token

        def do_GET(self) -> None:
            if not self._is_authed():
                self._send_json(401, {"ok": False, "error": "unauthorized"})
                return
            if self.path.startswith("/api/v1/audit"):
                self._send_json(200, {"ok": True, "entries": list(state.audit)})
                return
            self._send_json(404, {"ok": False, "error": "not_found"})

        def do_POST(self) -> None:
            if state.sabotage != "skip_auth" and not self._is_authed():
                self._send_json(401, {"ok": False, "error": "unauthorized"})
                return
            body = self._read_json()

            if self.path == "/api/v1/free-passes":
                if state.upstream_fault >= 400:
                    if state.sabotage == "swallow_upstream_500":
                        self._send_json(200, {"ok": True, "order_id": "swallowed", "one_time_code": "bp1_swallow"})
                        return
                    self._send_json(502, {"ok": False, "error": f"upstream_{state.upstream_fault}"})
                    return
                with state.lock:
                    state.seq += 1
                    oid = f"ord_{state.seq}"
                    code = f"bp1_code_{state.seq}"
                    order = {
                        "order_id": oid,
                        "one_time_code": code,
                        "ref_code": body.get("ref_handle", ""),
                        "revoked": False,
                        "consumed": False,
                        "meta": {"order": {"id": oid}},
                    }
                    state.orders[oid] = order
                    audit_rec: Dict[str, Any] = {"event": "mint", "order_id": oid, "email_present": bool(body.get("email"))}
                    if state.sabotage == "leak_canary_audit" and body.get("email"):
                        audit_rec["leaked_email"] = body["email"]
                    state.audit.append(audit_rec)
                self._send_json(200, {
                    "ok": True,
                    "order_id": oid,
                    "one_time_code": code,
                    "ref_code": order["ref_code"],
                    "email_delivered": True,
                    "meta": order["meta"],
                })
                return

            if self.path == "/api/v1/free-passes/reveal":
                oid = body.get("order_id", "")
                with state.lock:
                    order = state.orders.get(oid)
                    if order is None:
                        self._send_json(404, {"ok": False, "error": "missing"})
                        return
                    if order["revoked"] and state.sabotage != "post_revoke_reveal":
                        self._send_json(409, {"ok": False, "error": "revoked"})
                        return
                    code = order["one_time_code"]
                    if state.sabotage == "race_diverge":
                        state.seq += 1
                        code = f"bp1_race_{state.seq}"
                self._send_json(200, {"ok": True, "order_id": oid, "one_time_code": code})
                return

            if self.path == "/api/v1/free-passes/claim":
                oid = body.get("order_id", "")
                if state.sabotage == "race_double_claim":
                    order = state.orders.get(oid)
                    if order is None or order["revoked"]:
                        self._send_json(404, {"ok": False, "error": "missing"})
                        return
                    self._send_json(200, {"ok": True, "order_id": oid, "claimed": True})
                    return
                with state.lock:
                    order = state.orders.get(oid)
                    if order is None:
                        self._send_json(404, {"ok": False, "error": "missing"})
                        return
                    if order["consumed"]:
                        self._send_json(409, {"ok": False, "error": "already_claimed"})
                        return
                    order["consumed"] = True
                self._send_json(200, {"ok": True, "order_id": oid, "claimed": True})
                return

            if self.path == "/api/v1/free-passes/lifecycle":
                action = body.get("action", "")
                oid = body.get("order_id", "")
                with state.lock:
                    if action == "revoke":
                        if oid not in state.orders:
                            self._send_json(404, {"ok": False, "error": "missing"})
                            return
                        state.orders[oid]["revoked"] = True
                        self._send_json(200, {"ok": True, "revoked": True})
                        return
                    if action == "delete":
                        state.cleanup_calls += 1
                        state.orders.pop(oid, None)
                        self._send_json(200, {"ok": True, "deleted": True})
                        return
                self._send_json(400, {"ok": False, "error": "bad_action"})
                return

            self._send_json(404, {"ok": False, "error": "unknown_route"})

    return _Handler


def _start_server(sabotage: Optional[str] = None, token: str = "tok_ops_secret_123"):
    state = _PassServerState(sabotage=sabotage)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(state, token))
    th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
    th.start()
    return srv, state, f"http://127.0.0.1:{srv.server_port}"


def _base_spec_dict() -> Dict[str, Any]:
    return {
        "version": 1,
        "name": "ops_provisioning_e2e",
        "auth_header": "X-Ops-Local-Key",
        "variables": {"canary_email": "canary_maat@example.invalid"},
        "steps": [
            {
                "id": "mint_pass",
                "method": "POST",
                "path": "/api/v1/free-passes",
                "mutating": True,
                "idempotent_check": False,
                "body": {"plan": "monthly", "days": 30, "email": "{{canary_email}}", "ref_handle": "jon_e2e"},
                "expect_status": [200],
                "expect_json": {"ok": True, "ref_code": "jon_e2e", "email_delivered": True},
                "expect_json_prefix": {"one_time_code": "bp1_"},
                "capture": {"oid": "meta.order.id", "code": "one_time_code", "meta_obj": "meta"},
            },
            {
                "id": "reveal_pass",
                "method": "POST",
                "path": "/api/v1/free-passes/reveal",
                "mutating": True,
                "idempotent_check": True,
                "body": {"order_id": "{{meta_obj.order.id}}"},
                "expect_status": [200],
                "expect_json": {"ok": True, "order_id": "{{oid}}", "one_time_code": "{{code}}"},
            },
        ],
        "knockouts": {
            "auth_missing": True,
            "concurrent_replay": [
                {"step_id": "reveal_pass", "threads": 3, "expect_identical_field": "one_time_code"},
            ],
            "post_terminate": [
                {
                    "terminate_step": {
                        "method": "POST",
                        "path": "/api/v1/free-passes/lifecycle",
                        "body": {"action": "revoke", "order_id": "{{oid}}"},
                    },
                    "probe_steps": [
                        {
                            "method": "POST",
                            "path": "/api/v1/free-passes/reveal",
                            "body": {"order_id": "{{oid}}"},
                            "expect_status": [403, 404, 409],
                        }
                    ],
                }
            ],
            "canary_taint": {
                "canaries": ["{{canary_email}}", "{{code}}"],
                "scan_endpoints": ["/api/v1/audit?limit=50"],
            },
            "upstream_chaos": {
                "fault_status": 500,
                "probe_step": {"method": "POST", "path": "/api/v1/free-passes", "body": {"plan": "monthly", "days": 30}},
                "forbid_ok_true": True,
            },
        },
        "cleanup": [
            {"method": "POST", "path": "/api/v1/free-passes/lifecycle", "body": {"action": "delete", "order_id": "{{oid}}"}},
        ],
    }


def _load_from_dict(spec_dict: Dict[str, Any]) -> Dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="maat_e2e_test_") as td:
        p = Path(td) / "maat.e2e.json"
        p.write_text(json.dumps(spec_dict), encoding="utf-8")
        return load_e2e_spec(p)


class TestMaatE2ERunner(unittest.TestCase):
    def test_clean_server_passes_all_5_knockouts_and_deterministic_receipt(self) -> None:
        spec = _load_from_dict(_base_spec_dict())
        srv1, st1, url1 = _start_server()
        srv2, st2, url2 = _start_server()
        try:
            rep1 = run_e2e_contract(spec, url1, auth_token="tok_ops_secret_123", chaos_hook=st1.reset_fault)
            rep2 = run_e2e_contract(spec, url2, auth_token="tok_ops_secret_123", chaos_hook=st2.reset_fault)
        finally:
            srv1.shutdown()
            srv1.server_close()
            srv2.shutdown()
            srv2.server_close()

        self.assertTrue(rep1["ok"], rep1)
        self.assertEqual(rep1["findings_count"], 0)
        self.assertEqual(len(rep1["knockout_verdicts"]), 5)
        self.assertTrue(all(kv["passed"] and kv["status"] == "passed" for kv in rep1["knockout_verdicts"]))
        self.assertEqual(st1.cleanup_calls, 1)
        self.assertEqual(st1.upstream_fault, 0)
        self.assertEqual(len(st1.orders), 0)
        self.assertEqual(len(rep1["receipt_sha256"]), 64)
        self.assertEqual(rep1["receipt_sha256"], rep2["receipt_sha256"])
        self.assertLess(rep1["elapsed_ms"], 200.0)

    def test_chaos_hook_omitted_marks_upstream_chaos_skipped(self) -> None:
        spec = _load_from_dict(_base_spec_dict())
        srv, st, url = _start_server()
        try:
            rep = run_e2e_contract(spec, url, auth_token="tok_ops_secret_123", chaos_hook=None)
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertTrue(rep["ok"], rep)
        by_name = {k["name"]: k for k in rep["knockout_verdicts"]}
        self.assertEqual(by_name["upstream_chaos"]["status"], "skipped")
        self.assertEqual(st.cleanup_calls, 1)

    def test_sabotage_1_auth_missing_caught(self) -> None:
        spec = _load_from_dict(_base_spec_dict())
        srv, st, url = _start_server(sabotage="skip_auth")
        try:
            rep = run_e2e_contract(spec, url, auth_token="tok_ops_secret_123", chaos_hook=st.reset_fault)
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertFalse(rep["ok"])
        by_name = {k["name"]: k for k in rep["knockout_verdicts"]}
        self.assertFalse(by_name["auth_missing"]["passed"])
        self.assertTrue(any(f["subrule"] == "knockout:auth_missing" for f in rep["findings"]))
        self.assertEqual(st.cleanup_calls, 1)

    def test_sabotage_2a_concurrent_replay_divergence_caught(self) -> None:
        spec = _load_from_dict(_base_spec_dict())
        srv, st, url = _start_server(sabotage="race_diverge")
        try:
            rep = run_e2e_contract(spec, url, auth_token="tok_ops_secret_123", chaos_hook=st.reset_fault)
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertFalse(rep["ok"])
        by_name = {k["name"]: k for k in rep["knockout_verdicts"]}
        self.assertFalse(by_name["concurrent_replay"]["passed"])
        self.assertIn("race divergence", by_name["concurrent_replay"]["detail"])

    def test_sabotage_2b_concurrent_single_use_double_claim_caught(self) -> None:
        spec = _load_from_dict({
            "version": 1,
            "name": "single_use_race",
            "auth_header": "X-Ops-Local-Key",
            "steps": [
                {
                    "id": "mint_a",
                    "method": "POST",
                    "path": "/api/v1/free-passes",
                    "mutating": True,
                    "body": {"plan": "monthly", "days": 30, "ref_handle": "r1"},
                    "expect_status": [200],
                    "capture": {"oid": "order_id"},
                },
                {
                    "id": "mint_b",
                    "method": "POST",
                    "path": "/api/v1/free-passes",
                    "mutating": True,
                    "body": {"plan": "monthly", "days": 30, "ref_handle": "r2"},
                    "expect_status": [200],
                    "capture": {"oid2": "order_id"},
                },
                {
                    "id": "claim_a",
                    "method": "POST",
                    "path": "/api/v1/free-passes/claim",
                    "mutating": True,
                    "body": {"order_id": "{{oid}}"},
                    "expect_status": [200],
                },
            ],
            "knockouts": {
                "concurrent_replay": [
                    {"step_id": "claim_a", "threads": 3, "single_use": True, "body": {"order_id": "{{oid2}}"}},
                ]
            },
            "cleanup": [
                {"method": "POST", "path": "/api/v1/free-passes/lifecycle", "body": {"action": "delete", "order_id": "{{oid}}"}},
                {"method": "POST", "path": "/api/v1/free-passes/lifecycle", "body": {"action": "delete", "order_id": "{{oid2}}"}},
            ],
        })
        srv_ok, st_ok, url_ok = _start_server()
        srv_bad, st_bad, url_bad = _start_server(sabotage="race_double_claim")
        try:
            rep_ok = run_e2e_contract(spec, url_ok, auth_token="tok_ops_secret_123")
            rep_bad = run_e2e_contract(spec, url_bad, auth_token="tok_ops_secret_123")
        finally:
            srv_ok.shutdown()
            srv_ok.server_close()
            srv_bad.shutdown()
            srv_bad.server_close()

        self.assertTrue(rep_ok["ok"], rep_ok)
        self.assertEqual(rep_ok["knockout_verdicts"][0]["checks"][0]["statuses"], [200, 409, 409])
        self.assertFalse(rep_bad["ok"])
        self.assertFalse(rep_bad["knockout_verdicts"][0]["passed"])
        self.assertIn("exceeded limit 1", rep_bad["knockout_verdicts"][0]["detail"])
        self.assertEqual(st_ok.cleanup_calls, 2)
        self.assertEqual(st_bad.cleanup_calls, 2)

    def test_sabotage_3_post_terminate_allow_caught(self) -> None:
        spec = _load_from_dict(_base_spec_dict())
        srv, st, url = _start_server(sabotage="post_revoke_reveal")
        try:
            rep = run_e2e_contract(spec, url, auth_token="tok_ops_secret_123", chaos_hook=st.reset_fault)
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertFalse(rep["ok"])
        by_name = {k["name"]: k for k in rep["knockout_verdicts"]}
        self.assertFalse(by_name["post_terminate"]["passed"])
        self.assertTrue(any(f["subrule"] == "knockout:post_terminate" for f in rep["findings"]))

    def test_sabotage_4_canary_taint_caught_without_leaking_secret(self) -> None:
        spec = _load_from_dict(_base_spec_dict())
        srv, st, url = _start_server(sabotage="leak_canary_audit")
        try:
            rep = run_e2e_contract(spec, url, auth_token="tok_ops_secret_123", chaos_hook=st.reset_fault)
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertFalse(rep["ok"])
        by_name = {k["name"]: k for k in rep["knockout_verdicts"]}
        self.assertFalse(by_name["canary_taint"]["passed"])
        serialized = json.dumps(rep)
        self.assertNotIn("canary_maat@example.invalid", serialized)
        self.assertNotIn("tok_ops_secret_123", serialized)
        from maat_e2e.sarif_cli import build_receipt, findings_to_sarif
        sarif = findings_to_sarif(rep)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 1)
        receipt = build_receipt(rep)
        self.assertEqual(len(receipt["receipt_sha256"]), 64)

    def test_sabotage_5_upstream_chaos_swallow_caught_and_fault_reset(self) -> None:
        spec = _load_from_dict(_base_spec_dict())
        srv, st, url = _start_server(sabotage="swallow_upstream_500")
        try:
            rep = run_e2e_contract(spec, url, auth_token="tok_ops_secret_123", chaos_hook=st.reset_fault)
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertFalse(rep["ok"])
        by_name = {k["name"]: k for k in rep["knockout_verdicts"]}
        self.assertFalse(by_name["upstream_chaos"]["passed"])
        self.assertEqual(st.upstream_fault, 0)
        self.assertEqual(st.cleanup_calls, 1)

    def test_cleanup_runs_even_when_step_fails(self) -> None:
        raw = _base_spec_dict()
        raw["steps"].append({
            "id": "failing_step",
            "method": "POST",
            "path": "/api/v1/free-passes/reveal",
            "mutating": True,
            "body": {"order_id": "{{oid}}"},
            "expect_status": [418],
        })
        raw["knockouts"] = {}
        spec = _load_from_dict(raw)
        srv, st, url = _start_server()
        try:
            rep = run_e2e_contract(spec, url, auth_token="tok_ops_secret_123")
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertFalse(rep["ok"])
        self.assertEqual(st.cleanup_calls, 1)
        self.assertTrue(rep["cleanup_verdicts"][0]["passed"])
        self.assertEqual(len(st.orders), 0)

    def test_load_e2e_spec_fail_closed_validation_and_real_blindops_spec(self) -> None:
        real_spec = HERE / "maat.e2e.blindops.json"
        if real_spec.is_file():
            loaded = load_e2e_spec(real_spec)
            self.assertEqual(loaded["version"], 1)
            self.assertGreaterEqual(len(loaded["steps"]), 3)

        bad_cases = [
            {"version": 2, "name": "bad_ver", "steps": [{"id": "s1", "method": "GET", "path": "/ok"}]},
            {"version": 1, "name": "bad_tpl", "steps": [{"id": "s1", "method": "POST", "path": "/ok", "body": {"x": "{{__class__}}"}}]},
            {"version": 1, "name": "undef_var", "steps": [{"id": "s1", "method": "POST", "path": "/ok", "body": {"x": "{{missing}}"}}]},
            {"version": 1, "name": "bad_path", "steps": [{"id": "s1", "method": "GET", "path": "http://evil.invalid/x"}]},
            {"version": 1, "name": "bad_ko", "steps": [{"id": "s1", "method": "GET", "path": "/ok"}], "knockouts": {"unknown_ko": True}},
            {"version": 1, "name": "bad_cr", "steps": [{"id": "s1", "method": "GET", "path": "/ok"}], "knockouts": {"concurrent_replay": [{"step_id": "nope", "threads": 2}]}},
        ]
        for case in bad_cases:
            with self.assertRaises(ValueError):
                _load_from_dict(case)


if __name__ == "__main__":
    unittest.main()
