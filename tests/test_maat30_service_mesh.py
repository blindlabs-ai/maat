#!/usr/bin/env python3
"""MAAT-30 Cross-Service Side-Effect, Derivation-Domain, Timeout & SplitMix64 Fuzz Laws.

Verifies zero product hardcoding, all 5 laws (MAAT-30a..e) with paired buggy vs
fixed counterfactual knockouts, natural self-declarative HTML/JSON ontology
loading, and CLI integration.
"""

from __future__ import annotations

import hashlib
import hmac
import http.server
import json
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Dict

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from maat_e2e.ontology_spec import rule_to_platonic_axis, summarize_platonic_shape
from maat_e2e.service_mesh_fuzz import (
    LoopbackSinkOracle,
    SplitMix64,
    check_service_mesh,
    run_service_mesh_fuzz,
)
from maat_e2e.service_mesh_ir import build_service_mesh_ir, verify_service_mesh_ir


class _SyntheticMeshServer:
    """Generic domain-neutral 2-service fixture (Producer -> AuthStore -> SinkOracle)."""

    def __init__(
        self,
        sink_url: str,
        *,
        buggy_unkeyed_bind: bool = False,
        caller_timeout_s: float = 1.5,
    ) -> None:
        self.sink_url = sink_url
        self.buggy_unkeyed_bind = buggy_unkeyed_bind
        self.caller_timeout_s = caller_timeout_s
        self._secret = b"synthetic-server-private-hmac-key-0123456789"
        self._linked: Dict[str, str] = {}
        self._lock = threading.Lock()
        owner = self

        class _H(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send_json(self, code: int, obj: Dict[str, Any]) -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length", "0") or "0")
                body = json.loads(self.rfile.read(n).decode("utf-8")) if n > 0 else {}
                if self.path == "/api/bind":
                    ent = str(body.get("entity_id", ""))
                    if "email" in body and body["email"]:
                        em = str(body["email"]).strip().lower()
                        if owner.buggy_unkeyed_bind:
                            h = hashlib.sha256(em.encode("ascii")).hexdigest()
                        else:
                            h = hmac.new(owner._secret, f"AUTH-EMAIL:{em}".encode("ascii"), hashlib.sha256).hexdigest()
                        with owner._lock:
                            owner._linked[h] = ent
                        self._send_json(200, {"ok": True, "bound": True})
                        return
                    if "email_hash" in body and body["email_hash"]:
                        with owner._lock:
                            owner._linked[str(body["email_hash"])] = ent
                        self._send_json(200, {"ok": True, "bound": True})
                        return
                    self._send_json(400, {"ok": False})
                    return

                if self.path == "/api/trigger":
                    em = str(body.get("email", "")).strip().lower()
                    h = hmac.new(owner._secret, f"AUTH-EMAIL:{em}".encode("ascii"), hashlib.sha256).hexdigest()
                    with owner._lock:
                        found = h in owner._linked
                    if found:
                        import urllib.request
                        req = urllib.request.Request(
                            owner.sink_url,
                            data=json.dumps({"to": em, "kind": "signin_link"}).encode("utf-8"),
                            headers={"Content-Type": "application/json"},
                            method="POST",
                        )
                        try:
                            with urllib.request.urlopen(req, timeout=owner.caller_timeout_s) as r:
                                r.read()
                        except Exception:
                            # Mirrors anti-enumeration uniform 200 swallowing timeout!
                            pass
                    # Uniform anti-enumeration 200 OK regardless of found or sink failure
                    self._send_json(200, {"ok": True, "sent": True})
                    return

                self._send_json(404, {"ok": False})

        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _H)
        self.port: int = int(self._srv.server_address[1])
        self.base_url: str = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._srv.shutdown()
        self._srv.server_close()


class TestMaat30ZeroHardcodingAndLaws(unittest.TestCase):
    def test_zero_product_hardcoding_and_module_budgets(self) -> None:
        banned = (
            "blindvpn", "blindops", "blindmail", "blindlabs",
            "bvpn_", "bp1_", "jonxie", "bvpn-email",
        )
        for name in ("service_mesh_ir.py", "service_mesh_fuzz.py"):
            p = _ROOT / "maat_e2e" / name
            raw = p.read_bytes()
            self.assertLess(len(raw), 40960, f"{name} exceeds 40 KiB budget ({len(raw)} B)")
            self.assertTrue(all(b < 128 for b in raw), f"{name} must be 100% 7-bit ASCII")
            low = raw.decode("ascii").lower()
            self.assertNotIn(".clamp(", low)
            for tok in banned:
                self.assertNotIn(tok, low, f"Product-specific token '{tok}' leaked into {name}")

    def test_platonic_axis_projection_for_maat30(self) -> None:
        self.assertEqual(rule_to_platonic_axis("MAAT-30", "MAAT-30a"), "CARRIER")
        self.assertEqual(rule_to_platonic_axis("MAAT-30", "MAAT-30b"), "FLOW")
        self.assertEqual(rule_to_platonic_axis("MAAT-30", "MAAT-30c"), "FLOW")
        self.assertEqual(rule_to_platonic_axis("MAAT-30", "MAAT-30d"), "FLOW")
        self.assertEqual(rule_to_platonic_axis("MAAT-30", "MAAT-30e"), "AUTH")
        shape = summarize_platonic_shape([
            {"rule": "MAAT-30", "subrule": "MAAT-30a"},
            {"rule": "MAAT-30", "subrule": "MAAT-30b"},
            {"rule": "MAAT-30", "subrule": "MAAT-30e"},
        ])
        self.assertEqual(shape, {"CARRIER": 1, "FLOW": 1, "AUTH": 1, "total_defect": 3})

    def test_maat30a_derivation_domain_counterfactual(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "billing_svc").mkdir()
            (root / "auth_svc").mkdir()

            # Consumer (Rust) indexes email via keyed HMAC
            (root / "auth_svc" / "store.rs").write_text(
                'pub fn hash_email(&self, lower_email: &str) -> String {\n'
                '    hex_encode(&hmac_sha256(&self.secret, format!("CTX:{lower_email}").as_bytes()))\n'
                '}\n',
                encoding="ascii",
            )

            # Buggy Producer (Python) sends unkeyed sha256(email) as email_hash
            prod_py = root / "billing_svc" / "api.py"
            prod_py.write_text(
                "import hashlib\n"
                "def grant_access(client, order_id, email):\n"
                "    email_hash = hashlib.sha256(email.lower().encode('ascii')).hexdigest()\n"
                "    payload = {'action': 'grant', 'order_id': order_id}\n"
                "    if email_hash:\n"
                "        payload['email_hash'] = email_hash\n"
                "    client.post_json('auth', '/api/v1/entitlement', payload)\n",
                encoding="ascii",
            )

            buggy_findings = verify_service_mesh_ir(build_service_mesh_ir([root / "billing_svc", root / "auth_svc"]))
            subrules_buggy = [f["subrule"] for f in buggy_findings]
            self.assertIn("MAAT-30a", subrules_buggy)

            # Fixed Producer sends raw email so Consumer derives its own keyed HMAC
            prod_py.write_text(
                "import hashlib\n"
                "def grant_access(client, order_id, email):\n"
                "    audit_hash = hashlib.sha256(email.lower().encode('ascii')).hexdigest()\n"
                "    payload = {'action': 'grant', 'order_id': order_id}\n"
                "    if email:\n"
                "        payload['email'] = email\n"
                "    client.post_json('auth', '/api/v1/entitlement', payload)\n"
                "    return audit_hash\n",
                encoding="ascii",
            )
            fixed_findings = verify_service_mesh_ir(build_service_mesh_ir([root / "billing_svc", root / "auth_svc"]))
            self.assertEqual([f for f in fixed_findings if f["subrule"] == "MAAT-30a"], [])
            self.assertNotEqual(buggy_findings, fixed_findings)

    def test_maat30b_and_30c_timeout_monotonicity_and_silent_drop_counterfactual(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "gateway_svc").mkdir()
            (root / "relay_svc").mkdir()

            # Downstream mail/relay service performs 15s sync SMTP delivery
            (root / "relay_svc" / "deliver.py").write_text(
                "import smtplib\n"
                "def deliver_mx(host, msg):\n"
                "    with smtplib.SMTP(host, 25, timeout=15) as s:\n"
                "        s.sendmail('a@x', ['b@y'], msg)\n",
                encoding="ascii",
            )

            # Buggy caller uses 3s read timeout AND discards send_signin_link return value
            gw_rs = root / "gateway_svc" / "sender.rs"
            gw_rs.write_text(
                "pub fn send_signin_link(addr: SocketAddr) -> bool {\n"
                "    let timeout = Duration::from_secs(3);\n"
                "    let _ = stream.set_read_timeout(Some(timeout));\n"
                "    true\n"
                "}\n"
                "pub fn handle_signin() {\n"
                "    let _ = send_signin_link(addr);\n"
                "}\n",
                encoding="ascii",
            )

            buggy = verify_service_mesh_ir(build_service_mesh_ir([root / "gateway_svc", root / "relay_svc"]))
            subs = {f["subrule"] for f in buggy}
            self.assertIn("MAAT-30b", subs)
            self.assertIn("MAAT-30c", subs)

            # Fixed caller raises read timeout to 25s (>= 15s) and checks delivery return value
            gw_rs.write_text(
                "pub fn send_signin_link(addr: SocketAddr) -> bool {\n"
                "    let io_timeout = Duration::from_secs(25);\n"
                "    let _ = stream.set_read_timeout(Some(io_timeout));\n"
                "    true\n"
                "}\n"
                "pub fn handle_signin() {\n"
                "    if !send_signin_link(addr) { eprintln!(\"delivery failed\"); }\n"
                "}\n",
                encoding="ascii",
            )
            fixed = verify_service_mesh_ir(build_service_mesh_ir([root / "gateway_svc", root / "relay_svc"]))
            self.assertEqual(fixed, [])
            self.assertNotEqual(buggy, fixed)

    def test_maat30d_unbound_notification_closure_counterfactual(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "ops_svc").mkdir()
            notif_py = root / "ops_svc" / "notify.py"

            # Buggy: emails pass for order_id without binding recipient email on auth service
            notif_py.write_text(
                "def email_pass_to_user(client, order_id, email, code):\n"
                "    client.post_json('relay', '/api/v1/emails', {'to': email, 'text': code})\n",
                encoding="ascii",
            )
            buggy = verify_service_mesh_ir(build_service_mesh_ir([root / "ops_svc"]))
            self.assertIn("MAAT-30d", [f["subrule"] for f in buggy])

            # Fixed: binds raw recipient email onto order_id before emailing
            notif_py.write_text(
                "def email_pass_to_user(client, order_id, email, code):\n"
                "    client.post_json('auth', '/api/v1/entitlement', {'action': 'extend', 'order_id': order_id, 'email': email})\n"
                "    client.post_json('relay', '/api/v1/emails', {'to': email, 'text': code})\n",
                encoding="ascii",
            )
            fixed = verify_service_mesh_ir(build_service_mesh_ir([root / "ops_svc"]))
            self.assertEqual(fixed, [])
            self.assertNotEqual(buggy, fixed)

    def test_maat30e_splitmix64_fuzzer_catches_hash_bug_and_timeout_cliff_and_passes_healthy(self) -> None:
        oracle = LoopbackSinkOracle()
        try:
            # 1. Healthy mesh passes all 4 SplitMix64 rounds across 0ms & 120ms jitter + hash knockout
            healthy = _SyntheticMeshServer(oracle.url, buggy_unkeyed_bind=False, caller_timeout_s=2.0)
            try:
                spec = {
                    "bind_url": f"{healthy.base_url}/api/bind",
                    "bind_payload": {"entity_id": "{entity_id}", "email": "{identity}"},
                    "trigger_url": f"{healthy.base_url}/api/trigger",
                    "trigger_payload": {"email": "{identity}"},
                    "uniform_200": True,
                    "mutate_hash_field": "email_hash",
                    "raw_identity_field": "email",
                }
                rep_ok = run_service_mesh_fuzz(
                    spec, sink_oracle=oracle, seed=0x12345678, rounds=3, jitter_ms_schedule=(0, 80, 120),
                )
                self.assertTrue(rep_ok["ok"], rep_ok)
                self.assertEqual(rep_ok["findings"], [])
            finally:
                healthy.close()

            # 2. Counterfactual A: Unkeyed-hash bind bug (uniform 200 hides 0 deliveries -> CAUGHT!)
            buggy_hash = _SyntheticMeshServer(oracle.url, buggy_unkeyed_bind=True, caller_timeout_s=2.0)
            try:
                spec_h = {
                    "bind_url": f"{buggy_hash.base_url}/api/bind",
                    "bind_payload": {"entity_id": "{entity_id}", "email": "{identity}"},
                    "trigger_url": f"{buggy_hash.base_url}/api/trigger",
                    "trigger_payload": {"email": "{identity}"},
                    "uniform_200": True,
                }
                rep_h = run_service_mesh_fuzz(
                    spec_h, sink_oracle=oracle, seed=0x9999, rounds=2, jitter_ms_schedule=(0,),
                )
                self.assertFalse(rep_h["ok"])
                self.assertTrue(any(f["subrule"] == "MAAT-30e" for f in rep_h["findings"]))
            finally:
                buggy_hash.close()

            # 3. Counterfactual B: Caller timeout cliff (100ms caller timeout vs 250ms jitter -> CAUGHT!)
            buggy_to = _SyntheticMeshServer(oracle.url, buggy_unkeyed_bind=False, caller_timeout_s=0.10)
            try:
                spec_t = {
                    "bind_url": f"{buggy_to.base_url}/api/bind",
                    "bind_payload": {"entity_id": "{entity_id}", "email": "{identity}"},
                    "trigger_url": f"{buggy_to.base_url}/api/trigger",
                    "trigger_payload": {"email": "{identity}"},
                    "uniform_200": True,
                }
                rep_t = run_service_mesh_fuzz(
                    spec_t, sink_oracle=oracle, seed=0xCAFE, rounds=2, jitter_ms_schedule=(0, 260),
                )
                self.assertFalse(rep_t["ok"])
                self.assertTrue(any("delay_ms=260" in f["detail"] for f in rep_t["findings"]))
            finally:
                buggy_to.close()
        finally:
            oracle.close()

    def test_in_page_self_declarative_html_and_cli_integration(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "svc_a").mkdir()
            # Natural in-page declaration via <script type="application/maat+json">
            (root / "svc_a" / "index.html").write_text(
                '<!doctype html><html><body>'
                '<script type="application/maat+json">'
                '{"service_mesh":{"derivations":[{"service":"auth_api","role":"consumer","route":"/api/ent","field":"email_hash","domain":"keyed_hmac"}]}}'
                '</script></body></html>',
                encoding="ascii",
            )
            (root / "svc_a" / "client.py").write_text(
                "import hashlib\n"
                "def call(http, email):\n"
                "    eh = hashlib.sha256(email.encode()).hexdigest()\n"
                "    http.post_json('auth', '/api/ent', {'email_hash': eh})\n",
                encoding="ascii",
            )
            proc = subprocess.run(
                [sys.executable, str(_ROOT / "maat_check.py"), "--service", str(root / "svc_a"), "--json"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 1)
            rep = json.loads(proc.stdout)
            self.assertFalse(rep["ok"])
            self.assertEqual(rep["by_rule"].get("MAAT-30"), 1)
            self.assertEqual(rep["findings"][0]["subrule"], "MAAT-30a")


if __name__ == "__main__":
    unittest.main()
