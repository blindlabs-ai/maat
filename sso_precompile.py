"""Zero-dependency BlindLabs SSO token verifier & O(1) static HTML pre-compiler.

Parses suite_v1 (Cookie: suite_session / blindsuite_token, Authorization: Bearer,
or ?suite_token=) in < 0.05 ms on request and serves a pre-compiled static default
view from an O(1) RAM LRU cache with inert CSP-safe JSON boot blocks placed BEFORE
the first <script> tag for zero-RTT frame-1 hydration across every BlindLabs app.
"""

from __future__ import annotations

import base64
from collections import OrderedDict
import hashlib
import hmac
import html as html_lib
import json
import os
import re
import sqlite3
import threading
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple
from urllib.parse import parse_qs, unquote, urlparse

_EMAIL_RE = re.compile(r"^[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,190}\.[a-z]{2,24}$")
_FIRST_SCRIPT_RE = re.compile(r"<script\b", re.IGNORECASE)

DEFAULT_SECRET_PATH = "/var/lib/blindsuite/.session_secret"
DEFAULT_SUITE_DB = "/var/lib/blindsuite/suite.db"

_SECRET_LOCK = threading.Lock()
_SECRET_CACHE: Dict[str, Tuple[int, bytes]] = {}


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64u_decode(data: str) -> bytes:
    pad = "=" * ((4 - len(data) % 4) % 4)
    return base64.urlsafe_b64decode((data + pad).encode("ascii"))


def safe_json_for_html(obj: Any) -> str:
    raw = json.dumps(obj, separators=(",", ":"), ensure_ascii=True)
    return (
        raw.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def esc_html(val: Any) -> str:
    return html_lib.escape(str(val or ""), quote=True)


def parse_cookies(cookie_hdr: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    if not cookie_hdr:
        return out
    for part in cookie_hdr.split(";"):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        ck = k.strip()
        if ck:
            out[ck] = unquote(v.strip())
    return out


def load_session_secret(secret_path: str = DEFAULT_SECRET_PATH) -> Optional[bytes]:
    env_sec = (os.environ.get("BLINDSUITE_SESSION_SECRET") or "").strip()
    if env_sec:
        return hashlib.sha256(env_sec.encode("utf-8")).digest()
    path = (os.environ.get("BLINDSUITE_SESSION_SECRET_PATH") or secret_path or DEFAULT_SECRET_PATH).strip()
    if not path:
        return None
    try:
        st = os.stat(path)
        mtime = int(st.st_mtime_ns)
    except OSError:
        return None
    with _SECRET_LOCK:
        cached = _SECRET_CACHE.get(path)
        if cached is not None and cached[0] == mtime:
            return cached[1]
    try:
        with open(path, "rb") as fh:
            raw = fh.read().strip()
        if len(raw) < 32:
            return None
        key = raw[:32]
    except OSError:
        return None
    with _SECRET_LOCK:
        _SECRET_CACHE[path] = (mtime, key)
    return key


def _is_token_revoked(token: str, suite_db: str) -> bool:
    if not suite_db or not os.path.exists(suite_db):
        return False
    tok_sha = hashlib.sha256(token.encode("utf-8")).hexdigest()
    try:
        conn = sqlite3.connect(f"file:{suite_db}?mode=ro", uri=True, timeout=1.0)
        try:
            row = conn.execute(
                "SELECT 1 FROM revoked_tokens WHERE token_sha256 = ? LIMIT 1",
                (tok_sha,),
            ).fetchone()
            return row is not None
        finally:
            conn.close()
    except sqlite3.Error:
        return False


def mint_suite_v1_token(
    email: str,
    provider: str = "blindmail",
    *,
    ttl_s: int = 604800,
    secret_path: str = DEFAULT_SECRET_PATH,
) -> Optional[str]:
    clean_email = str(email or "").strip().lower()
    if not _EMAIL_RE.fullmatch(clean_email):
        return None
    secret = load_session_secret(secret_path)
    if not secret:
        return None
    exp = int(time.time()) + max(60, int(ttl_s))
    claims = json.dumps({"sub": clean_email, "prv": str(provider or "blindmail"), "exp": exp}, separators=(",", ":")).encode("utf-8")
    p_b64 = _b64u_encode(claims)
    mac = hmac.new(secret, p_b64.encode("ascii"), hashlib.sha256).digest()
    return f"suite_v1.{p_b64}.{_b64u_encode(mac)}"


def _cookie_domain_attr(host: str = "") -> str:
    clean = str(host or "").split(",", 1)[0].strip().split(":", 1)[0].lower().rstrip(".")
    if clean == "blindlabs.ai" or clean.endswith(".blindlabs.ai"):
        return "; Domain=.blindlabs.ai"
    return ""


def suite_cookie_header(token: str, *, max_age: int = 604800, host: str = "") -> str:
    dom = _cookie_domain_attr(host)
    return f"suite_session={token}; Path=/{dom}; HttpOnly; Secure; SameSite=Lax; Max-Age={int(max_age)}"


def verify_suite_v1_token(
    token: str,
    *,
    secret_path: str = DEFAULT_SECRET_PATH,
    suite_db: str = DEFAULT_SUITE_DB,
) -> Optional[Dict[str, Any]]:
    tok = str(token or "").strip()
    parts = tok.split(".")
    if len(parts) != 3 or parts[0] != "suite_v1":
        return None
    secret = load_session_secret(secret_path)
    if not secret:
        return None
    mac = hmac.new(secret, parts[1].encode("ascii"), hashlib.sha256).digest()
    if not hmac.compare_digest(parts[2], _b64u_encode(mac)):
        return None
    try:
        claims = json.loads(_b64u_decode(parts[1]).decode("utf-8"))
        email = str(claims.get("sub") or "").strip().lower()
        exp = int(claims.get("exp") or 0)
        prv = str(claims.get("prv") or "suite").strip() or "suite"
    except Exception:
        return None
    if not _EMAIL_RE.fullmatch(email) or exp <= int(time.time()):
        return None
    if _is_token_revoked(tok, suite_db):
        return None
    local_part = email.split("@", 1)[0][:32] or "member"
    return {
        "authenticated": True,
        "auth_mode": "sso",
        "user_id": f"sso:{email}",
        "email": email,
        "display_name": local_part,
        "provider": prv,
        "exp": exp,
        "mint_cookie": "",
    }


def guest_identity() -> Dict[str, Any]:
    return {
        "authenticated": False,
        "auth_mode": "guest",
        "user_id": "guest:guest-sandbox",
        "email": "",
        "display_name": "Guest",
        "provider": "",
        "exp": 0,
        "mint_cookie": "",
    }


def verify_request_sso(
    headers: Mapping[str, str],
    raw_path: str = "/",
    *,
    secret_path: str = DEFAULT_SECRET_PATH,
    suite_db: str = DEFAULT_SUITE_DB,
) -> Dict[str, Any]:
    parsed = urlparse(raw_path or "/")
    qs = parse_qs(parsed.query)
    q_tok = ((qs.get("suite_token") or [""])[0] or "").strip()
    if q_tok:
        ident = verify_suite_v1_token(q_tok, secret_path=secret_path, suite_db=suite_db)
        if ident is not None:
            ident["mint_cookie"] = q_tok
            return ident

    authz = (headers.get("Authorization") or "").strip()
    if authz.lower().startswith("bearer "):
        b_tok = authz[7:].strip()
        ident = verify_suite_v1_token(b_tok, secret_path=secret_path, suite_db=suite_db)
        if ident is not None:
            return ident

    cookies = parse_cookies(headers.get("Cookie") or "")
    for ck in ("suite_session", "blindsuite_token"):
        c_tok = (cookies.get(ck) or "").strip()
        if c_tok:
            ident = verify_suite_v1_token(c_tok, secret_path=secret_path, suite_db=suite_db)
            if ident is not None:
                return ident

    return guest_identity()


def inject_before_first_script(html_text: str, snippet: str) -> str:
    m = _FIRST_SCRIPT_RE.search(html_text)
    if m is not None:
        return html_text[: m.start()] + snippet + "\n" + html_text[m.start() :]
    idx = html_text.rfind("</body>")
    if idx >= 0:
        return html_text[:idx] + snippet + "\n</body>" + html_text[idx + len("</body>") :]
    return html_text + "\n" + snippet


def list_prewarm_suite_users(suite_db: str = DEFAULT_SUITE_DB, limit: int = 16) -> List[Dict[str, Any]]:
    identities: List[Dict[str, Any]] = [guest_identity()]
    if not suite_db or not os.path.exists(suite_db):
        return identities
    try:
        conn = sqlite3.connect(f"file:{suite_db}?mode=ro", uri=True, timeout=1.0)
        try:
            rows = conn.execute(
                "SELECT DISTINCT LOWER(email), COALESCE(provider, 'blindmail') FROM users LIMIT ?",
                (max(1, min(int(limit), 64)),),
            ).fetchall()
            for em, prv in rows:
                clean = str(em or "").strip().lower()
                if _EMAIL_RE.fullmatch(clean):
                    identities.append({
                        "authenticated": True,
                        "auth_mode": "sso",
                        "user_id": f"sso:{clean}",
                        "email": clean,
                        "display_name": clean.split("@", 1)[0][:32] or "member",
                        "provider": str(prv or "blindmail"),
                        "exp": 0,
                        "mint_cookie": "",
                    })
        finally:
            conn.close()
    except sqlite3.Error:
        pass
    return identities


class StaticHtmlPreCompiler:
    """Thread-safe O(1) RAM LRU cache for auth-token-parsed pre-compiled static views."""

    def __init__(self, *, max_entries: int = 256) -> None:
        self.max_entries = max(32, int(max_entries))
        self._lock = threading.Lock()
        self._cache: "OrderedDict[Tuple[Any, ...], bytes]" = OrderedDict()
        self._sig_cache: Dict[Tuple[int, int], str] = {}
        self.hits = 0
        self.misses = 0

    def _base_sig(self, base_bytes: bytes) -> str:
        k = (id(base_bytes), len(base_bytes))
        with self._lock:
            sig = self._sig_cache.get(k)
            if sig is not None:
                return sig
        sig = hashlib.sha256(base_bytes).hexdigest()[:16]
        with self._lock:
            if len(self._sig_cache) > 64:
                self._sig_cache.clear()
            self._sig_cache[k] = sig
        return sig

    def compile(
        self,
        *,
        app_id: str,
        base_html: Any,
        identity: Mapping[str, Any],
        version: int = 0,
        boot_id: str = "",
        boot_builder: Optional[Callable[[Mapping[str, Any]], Dict[str, Any]]] = None,
        html_patcher: Optional[Callable[[str, Mapping[str, Any], Dict[str, Any]], str]] = None,
    ) -> Tuple[bytes, str]:
        base_bytes = base_html if isinstance(base_html, bytes) else str(base_html).encode("utf-8")
        sig = self._base_sig(base_bytes)
        uid = str(identity.get("user_id") or "guest:guest-sandbox")
        authed = bool(identity.get("authenticated"))
        key = (app_id, sig, int(version), uid, authed)
        with self._lock:
            hit = self._cache.get(key)
            if hit is not None:
                self._cache.move_to_end(key)
                self.hits += 1
                return hit, "hit"
            self.misses += 1

        extra_boot = boot_builder(identity) if boot_builder is not None else {}
        auth_boot = {
            "ok": True,
            "precompiled": True,
            "app": app_id,
            "authenticated": authed,
            "auth_mode": str(identity.get("auth_mode") or "guest"),
            "user_id": uid,
            "email": str(identity.get("email") or ""),
            "display_name": str(identity.get("display_name") or "Guest"),
            "provider": str(identity.get("provider") or ""),
        }
        tags = [f'<script type="application/json" id="blindAuthBoot">{safe_json_for_html(auth_boot)}</script>']
        if boot_id:
            merged = {"ok": True, "precompiled": True, "user": auth_boot, **(extra_boot or {})}
            tags.append(f'<script type="application/json" id="{esc_html(boot_id)}">{safe_json_for_html(merged)}</script>')
        html_txt = base_bytes.decode("utf-8")
        if html_patcher is not None:
            html_txt = html_patcher(html_txt, identity, extra_boot or {})
        out_txt = inject_before_first_script(html_txt, "\n".join(tags))
        out_bytes = out_txt.encode("utf-8")
        with self._lock:
            self._cache[key] = out_bytes
            self._cache.move_to_end(key)
            while len(self._cache) > self.max_entries:
                self._cache.popitem(last=False)
        return out_bytes, "compiled"

    def prewarm(
        self,
        *,
        app_id: str,
        base_html: Any,
        suite_db: str = DEFAULT_SUITE_DB,
        version: int = 0,
        boot_id: str = "",
        boot_builder: Optional[Callable[[Mapping[str, Any]], Dict[str, Any]]] = None,
        html_patcher: Optional[Callable[[str, Mapping[str, Any], Dict[str, Any]], str]] = None,
    ) -> int:
        n = 0
        for ident in list_prewarm_suite_users(suite_db):
            try:
                self.compile(
                    app_id=app_id,
                    base_html=base_html,
                    identity=ident,
                    version=version,
                    boot_id=boot_id,
                    boot_builder=boot_builder,
                    html_patcher=html_patcher,
                )
                n += 1
            except Exception:
                pass
        return n
