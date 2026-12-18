"""
Maat Unified Adaptive Live Chrome Probe (MAAT-29e).

Zero-dependency Python stdlib CDP harness (pure 7-bit ASCII, zero Node.js,
zero product hardcoding). One `--live <url>` automatically adapts to the page:
  1. Spatial & Asset Conservation (always): 1440x900 non-vacuous viewport,
     horizontal overflow, clipped labels, topbar/banner height blowup, unsized
     SVG icons, broken images, uncaught JS exceptions, and HTTP >= 400 assets.
  2. Live Bus Singleton Conservation (implicit when Akasha bus is present):
     proves deferred ES modules never overwrite the singleton bus or drop
     pre-registered subscribers, and verifies transparent envelope access.
  3. Automatic 2-Peer WebRTC Escalation (implicit when DOM has <video> + join):
     spawns two isolated incognito BrowserContexts on the same Chrome process,
     joins both peers to a fresh room, asserts bidirectional visible unoccluded
     remote video, zero JS/HTTP errors, and peer-to-peer chat delivery.
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import shutil
import socket
import struct
import subprocess
import time
import urllib.request
from typing import Any, Dict, List, Optional, Tuple


def _pick_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _CdpClient:
    """Minimal zero-dep RFC 6455 WebSocket client for Chrome DevTools Protocol."""

    def __init__(self, ws_url: str, timeout_s: float = 15.0) -> None:
        if not ws_url.startswith("ws://"):
            raise ValueError(f"unsupported_ws_url:{ws_url}")
        rest = ws_url[5:]
        host_port, path = rest.split("/", 1)
        host, port_s = host_port.split(":", 1)
        self.sock = socket.create_connection((host, int(port_s)), timeout=timeout_s)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET /{path} HTTP/1.1\r\nHost: {host_port}\r\nUpgrade: websocket\r\n"
            f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
        self.sock.sendall(req)
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise RuntimeError("cdp_ws_handshake_eof")
            buf += chunk
        self._buf = buf.split(b"\r\n\r\n", 1)[1]
        self._seq = 0
        self.events: List[Dict[str, Any]] = []

    def _recv_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise RuntimeError("cdp_ws_closed")
            self._buf += chunk
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def _send_text(self, text: str) -> None:
        data = text.encode("utf-8")
        mask = os.urandom(4)
        hdr = bytearray([0x81])
        ln = len(data)
        if ln < 126:
            hdr.append(0x80 | ln)
        elif ln < 65536:
            hdr.append(0x80 | 126)
            hdr.extend(struct.pack("!H", ln))
        else:
            hdr.append(0x80 | 127)
            hdr.extend(struct.pack("!Q", ln))
        hdr.extend(mask)
        self.sock.sendall(bytes(hdr) + bytes(b ^ mask[i & 3] for i, b in enumerate(data)))

    def _recv_msg(self) -> Dict[str, Any]:
        while True:
            b1, b2 = self._recv_exact(2)
            op, ln = b1 & 0x0F, b2 & 0x7F
            if ln == 126:
                ln = struct.unpack("!H", self._recv_exact(2))[0]
            elif ln == 127:
                ln = struct.unpack("!Q", self._recv_exact(8))[0]
            payload = self._recv_exact(ln)
            if op == 8:
                raise RuntimeError("cdp_ws_close_frame")
            if op == 1:
                return json.loads(payload.decode("utf-8"))

    def call(
        self,
        method: str,
        params: Optional[Dict[str, Any]] = None,
        session_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        self._seq += 1
        cid = self._seq
        msg: Dict[str, Any] = {"id": cid, "method": method, "params": params or {}}
        if session_id:
            msg["sessionId"] = session_id
        self._send_text(json.dumps(msg))
        while True:
            reply = self._recv_msg()
            if reply.get("id") == cid:
                if "error" in reply:
                    raise RuntimeError(f"cdp_err:{method}:{reply['error']}")
                return reply.get("result", {})
            self.events.append(reply)

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


_ARM_BUS_PROBE_JS = r"""(() => {
  window.__maatBusProbe = { armed: false, sameRef: true, hitPayload: false, hitDirect: false };
  const arm = () => {
    const bus = (window.Maat && window.Maat.akasha) || window.Akasha;
    if (!bus || typeof bus.subscribe !== "function" || window.__maatBusProbe.armed) return;
    window.__maatBusProbe.armed = true;
    window.__maatBusProbe.firstRef = bus;
    bus.subscribe("__maat_probe__:ping", (ev) => {
      if (ev && ev.payload && ev.payload.ok === true) window.__maatBusProbe.hitPayload = true;
      if (ev && ev.ok === true) window.__maatBusProbe.hitDirect = true;
    }, { local: true });
  };
  document.addEventListener("DOMContentLoaded", arm, { once: true });
  arm();
})()"""


_SINGLE_PAGE_AUDIT_JS = r"""(() => {
  const vw = window.innerWidth || 0;
  const vh = window.innerHeight || 0;
  const docSw = document.documentElement ? document.documentElement.scrollWidth : 0;
  const hOverflow = vw > 0 && docSw > vw + 2;
  const clips = [];
  const bigSvgs = [];
  const tallBars = [];
  const brokenImgs = [];
  const vis = (el) => {
    const st = getComputedStyle(el);
    if (st.display === "none" || st.visibility === "hidden") return false;
    const r = el.getBoundingClientRect();
    return r.width >= 2 && r.height >= 2;
  };
  document.querySelectorAll("button,a.bc-btn,input").forEach((el) => {
    if (!vis(el) || el.tagName === "INPUT") return;
    if (getComputedStyle(el).textOverflow === "ellipsis") return;
    if (el.scrollWidth > el.clientWidth + 2) {
      clips.push({
        id: el.id || "",
        cls: typeof el.className === "string" ? el.className : "",
        txt: (el.textContent || "").trim().slice(0, 32),
        sw: Math.round(el.scrollWidth),
        cw: Math.round(el.clientWidth),
      });
    }
  });
  document.querySelectorAll("header,nav,[role='banner'],*").forEach((el) => {
    const tg = (el.tagName || "").toLowerCase();
    if (tg.endsWith("-topbar") || el.getAttribute("role") === "banner") {
      const r = el.getBoundingClientRect();
      if (r.height > 128) tallBars.push({ tag: tg, h: Math.round(r.height), w: Math.round(r.width) });
    }
  });
  document.querySelectorAll("svg").forEach((sv) => {
    if (!vis(sv)) return;
    const r = sv.getBoundingClientRect();
    let inTopbar = Boolean(sv.closest("header,nav,[role='banner']"));
    let cur = sv.parentElement;
    while (cur && !inTopbar) {
      if ((cur.tagName || "").toLowerCase().endsWith("-topbar")) inTopbar = true;
      cur = cur.parentElement;
    }
    if ((inTopbar && (r.width > 120 || r.height > 120)) || (vw > 0 && vh > 0 && r.width > vw * 0.65 && r.height > vh * 0.65)) {
      bigSvgs.push({ w: Math.round(r.width), h: Math.round(r.height), inTopbar });
    }
  });
  document.querySelectorAll("img").forEach((im) => {
    const st = getComputedStyle(im);
    if (st.display === "none" || st.visibility === "hidden") return;
    if (im.complete && im.naturalWidth === 0 && (im.getAttribute("src") || "").trim()) {
      brokenImgs.push((im.getAttribute("src") || "").slice(0, 80));
    }
  });
  let busCheck = { armed: false, sameRef: true, hitPayload: true, hitDirect: true };
  const p = window.__maatBusProbe;
  const curBus = (window.Maat && window.Maat.akasha) || window.Akasha;
  if (p && p.armed && curBus && typeof curBus.publish === "function") {
    p.sameRef = (curBus === p.firstRef);
    curBus.publish("__maat_probe__:ping", { ok: true }, { local: true });
    busCheck = { armed: true, sameRef: p.sameRef, hitPayload: p.hitPayload, hitDirect: p.hitDirect };
  }
  const hasVideo = document.querySelectorAll("video").length > 0;
  const hasJoin = Boolean(
    document.querySelector("[data-maat-rtc-join]")
    || Array.from(document.querySelectorAll("button")).some((b) => vis(b) && /^(join|enter|connect|start\s+call)/i.test((b.textContent || "").trim()))
  );
  return { vw, vh, docSw, hOverflow, clips, bigSvgs, tallBars, brokenImgs, busCheck, hasRtcSurface: hasVideo && hasJoin };
})()"""


_MOBILE_AND_PWA_AUDIT_JS = r"""(async () => {
  const vw = window.innerWidth || 0;
  const vh = window.innerHeight || 0;
  const docSw = document.documentElement ? document.documentElement.scrollWidth : 0;
  const hOverflow = vw > 0 && docSw > vw + 2;
  const clips = [];
  const offscreenInputs = [];
  const vis = (el) => {
    const st = getComputedStyle(el);
    if (st.display === "none" || st.visibility === "hidden") return false;
    const r = el.getBoundingClientRect();
    return r.width >= 2 && r.height >= 2;
  };
  document.querySelectorAll("button").forEach((el) => {
    if (!vis(el)) return;
    if (getComputedStyle(el).textOverflow === "ellipsis") return;
    if (el.scrollWidth > el.clientWidth + 2) {
      clips.push({ id: el.id || "", txt: (el.textContent || "").trim().slice(0, 28), sw: Math.round(el.scrollWidth), cw: Math.round(el.clientWidth) });
    }
  });
  document.querySelectorAll("form input[type='text'], form input:not([type])").forEach((el) => {
    if (!vis(el) || el.readOnly || el.disabled) return;
    const r = el.getBoundingClientRect();
    if (r.right > vw + 6 || r.left < -4) {
      offscreenInputs.push({ id: el.id || "", right: Math.round(r.right), vw });
    }
  });
  const manLink = document.querySelector("link[rel='manifest']");
  let pwa = { hasManifest: false };
  if (manLink && manLink.getAttribute("href")) {
    const manUrl = new URL(manLink.getAttribute("href"), location.href).href;
    const hasAppleIcon = Boolean(document.querySelector("link[rel='apple-touch-icon']"));
    pwa = { hasManifest: true, manUrl, hasAppleIcon, ok: false, display: "", has192: false, has512: false, swRegistered: false, swHasPush: false };
    try {
      const resp = await fetch(manUrl, { credentials: "same-origin" });
      if (resp.ok) {
        const mj = await resp.json();
        pwa.ok = true;
        pwa.display = String(mj.display || "");
        const icons = Array.isArray(mj.icons) ? mj.icons : [];
        pwa.has192 = icons.some((ic) => String(ic.type || "").includes("png") && String(ic.sizes || "").includes("192"));
        pwa.has512 = icons.some((ic) => String(ic.type || "").includes("png") && String(ic.sizes || "").includes("512"));
      }
    } catch (_) {}
    try {
      if (navigator.serviceWorker && navigator.serviceWorker.getRegistrations) {
        const regs = await navigator.serviceWorker.getRegistrations();
        if (regs && regs.length) {
          pwa.swRegistered = true;
          const swObj = regs[0].active || regs[0].waiting || regs[0].installing;
          if (swObj && swObj.scriptURL) {
            const sr = await fetch(swObj.scriptURL, { credentials: "same-origin" });
            if (sr.ok) {
              const stxt = await sr.text();
              pwa.swHasPush = stxt.includes("push") && stxt.includes("notificationclick");
            }
          }
        }
      }
    } catch (_) {}
  }
  return { vw, vh, docSw, hOverflow, clips, offscreenInputs, pwa };
})()"""


_JOIN_PEER_JS = r"""((peerName) => {
  const vis = (el) => {
    if (!el) return false;
    const st = getComputedStyle(el);
    if (st.display === "none" || st.visibility === "hidden" || parseFloat(st.opacity || "1") < 0.05) return false;
    const r = el.getBoundingClientRect();
    return r.width >= 4 && r.height >= 4;
  };
  let nameInp = document.querySelector("[data-maat-rtc-name]");
  if (!nameInp) {
    nameInp = Array.from(document.querySelectorAll("input[type='text'], input:not([type])")).find((el) => {
      if (!vis(el) || el.readOnly || el.disabled) return false;
      const hint = ((el.placeholder || "") + " " + (el.getAttribute("aria-label") || "") + " " + (el.id || "")).toLowerCase();
      return hint.includes("name") || hint.includes("handle");
    }) || null;
  }
  if (nameInp && vis(nameInp)) {
    nameInp.value = peerName;
    nameInp.dispatchEvent(new Event("input", { bubbles: true }));
  }
  let joinBtn = document.querySelector("[data-maat-rtc-join]");
  if (!joinBtn || !vis(joinBtn)) {
    joinBtn = Array.from(document.querySelectorAll("button")).find((b) => {
      if (!vis(b) || b.disabled) return false;
      return /^(join|enter|connect|start\s+call)/i.test((b.textContent || "").trim());
    }) || null;
  }
  if (joinBtn) {
    joinBtn.click();
    return { clicked: true };
  }
  return { clicked: false };
})"""


_PROBE_VIDEO_JS = r"""(() => {
  const videos = Array.from(document.querySelectorAll("video"));
  const list = videos.filter((v) => !v.muted);
  const pool = list.length ? list : videos;
  let best = { width: 0, height: 0, paused: true, visible: false, occludedBy: "", count: videos.length };
  for (const v of pool) {
    const st = getComputedStyle(v);
    const r = v.getBoundingClientRect();
    const visible = st.display !== "none" && st.visibility !== "hidden" && r.width >= 48 && r.height >= 48;
    let occludedBy = "";
    if (visible && v.videoWidth > 0) {
      const topEl = document.elementFromPoint(Math.floor(r.left + r.width / 2), Math.floor(r.top + r.height / 2));
      if (topEl && topEl !== v && !v.contains(topEl)) {
        const bg = getComputedStyle(topEl).backgroundColor || "";
        if (bg && bg !== "rgba(0, 0, 0, 0)" && bg !== "transparent") {
          occludedBy = (topEl.tagName || "").toLowerCase() + (topEl.id ? "#" + topEl.id : "");
        }
      }
    }
    if (v.videoWidth > best.width || (visible && !best.visible)) {
      best = { width: v.videoWidth || 0, height: v.videoHeight || 0, paused: Boolean(v.paused), visible, occludedBy, count: videos.length };
    }
  }
  return best;
})()"""


_SEND_CHAT_JS = r"""((nonce) => {
  const vis = (el) => {
    if (!el) return false;
    const st = getComputedStyle(el);
    const r = el.getBoundingClientRect();
    return st.display !== "none" && st.visibility !== "hidden" && r.width >= 4 && r.height >= 4;
  };
  const openBtn = document.querySelector("[data-maat-rtc-chat-toggle]")
    || Array.from(document.querySelectorAll("button")).find((b) => vis(b) && /^chat$/i.test((b.textContent || "").trim()));
  if (openBtn) openBtn.click();
  const inp = document.querySelector("[data-maat-rtc-chat-input]")
    || Array.from(document.querySelectorAll("form input[type='text'], form input:not([type])")).find((el) => {
      if (el.readOnly || el.disabled) return false;
      const hint = ((el.placeholder || "") + " " + (el.getAttribute("aria-label") || "") + " " + (el.id || "")).toLowerCase();
      return hint.includes("message") || hint.includes("chat");
    });
  if (!inp || !inp.form) return { sent: false };
  inp.value = nonce;
  inp.dispatchEvent(new Event("input", { bubbles: true }));
  if (typeof inp.form.requestSubmit === "function") inp.form.requestSubmit();
  else inp.form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
  return { sent: true };
})"""


def _build_room_url(base_url: str) -> str:
    if "#" in base_url:
        return base_url
    rid = "maatlive" + secrets.token_hex(5)
    key = base64.urlsafe_b64encode(os.urandom(32)).decode("ascii").rstrip("=")
    return f"{base_url}#r={rid}&k={key}&title=MaatLiveProbe"


def _mk(subrule: str, detail: str, fix: str, ui_path: str, axis: str) -> Dict[str, str]:
    return {
        "rule": "MAAT-29",
        "subrule": subrule,
        "detail": detail,
        "suggested_fix": fix,
        "file": ui_path,
        "line": "1",
        "shape_axis": axis,
    }


def _collect_cdp_errors(events: List[Dict[str, Any]]) -> Tuple[List[str], List[str]]:
    js_errs: List[str] = []
    http_errs: List[str] = []
    for ev in events:
        m = ev.get("method")
        if m == "Runtime.exceptionThrown":
            txt = ev.get("params", {}).get("exceptionDetails", {}).get("text", "js_exception")
            js_errs.append(str(txt)[:140])
        elif m == "Network.responseReceived":
            resp = ev.get("params", {}).get("response", {})
            status = int(resp.get("status", 200) or 200)
            url = str(resp.get("url", ""))
            if status >= 400 and "favicon" not in url.lower():
                http_errs.append(f"{status} {url[:100]}")
    return js_errs, http_errs


def _open_context_tab(
    cdp: _CdpClient,
    url: str,
    *,
    width: int,
    height: int,
    arm_bus_probe: bool = False,
) -> Tuple[str, str]:
    ctx = cdp.call("Target.createBrowserContext")["browserContextId"]
    tid = cdp.call("Target.createTarget", {"url": "about:blank", "browserContextId": ctx})["targetId"]
    sid = cdp.call("Target.attachToTarget", {"targetId": tid, "flatten": True})["sessionId"]
    cdp.call("Page.enable", {}, sid)
    cdp.call("Runtime.enable", {}, sid)
    cdp.call("Network.enable", {}, sid)
    if arm_bus_probe:
        cdp.call("Page.addScriptToEvaluateOnNewDocument", {"source": _ARM_BUS_PROBE_JS}, sid)
    cdp.call(
        "Emulation.setDeviceMetricsOverride",
        {"width": width, "height": height, "deviceScaleFactor": 1, "mobile": False},
        sid,
    )
    cdp.call("Page.navigate", {"url": url}, sid)
    return ctx, sid


def _eval_js(cdp: _CdpClient, sid: str, expr: str) -> Any:
    r = cdp.call("Runtime.evaluate", {"expression": expr, "returnByValue": True, "awaitPromise": True}, sid)
    return r.get("result", {}).get("value")


def _run_two_peer_phase(
    cdp: _CdpClient,
    url: str,
    ui_path: str,
    timeout_s: float,
    findings: List[Dict[str, str]],
    meta: Dict[str, Any],
) -> None:
    room_url = _build_room_url(url)
    meta["rtc_escalated"] = True
    meta["room_url"] = room_url
    _ctx_a, sid_a = _open_context_tab(cdp, room_url, width=1280, height=820)
    _ctx_b, sid_b = _open_context_tab(cdp, room_url, width=1280, height=820)
    time.sleep(2.2)
    _eval_js(cdp, sid_a, f"({_JOIN_PEER_JS})('PeerA')")
    _eval_js(cdp, sid_b, f"({_JOIN_PEER_JS})('PeerB')")

    deadline = time.monotonic() + timeout_s
    st_a: Dict[str, Any] = {}
    st_b: Dict[str, Any] = {}
    while time.monotonic() < deadline:
        time.sleep(0.5)
        st_a = _eval_js(cdp, sid_a, _PROBE_VIDEO_JS) or {}
        st_b = _eval_js(cdp, sid_b, _PROBE_VIDEO_JS) or {}
        if all(
            st.get("width", 0) > 0 and not st.get("paused", True) and st.get("visible") and not st.get("occludedBy")
            for st in (st_a, st_b)
        ):
            break

    meta["peer_a"] = st_a
    meta["peer_b"] = st_b
    peer_ok = True
    for label, st in (("PeerA", st_a), ("PeerB", st_b)):
        if not (st.get("width", 0) > 0 and not st.get("paused", True) and st.get("visible")):
            peer_ok = False
            findings.append(
                _mk(
                    "MAAT-29e",
                    f"Live 2-peer WebRTC failure on {label}: remote video did not decode visibly "
                    f"(width={st.get('width', 0)}, height={st.get('height', 0)}, paused={st.get('paused', True)}, visible={st.get('visible', False)}).",
                    "Verify signaling pub-sub singleton preservation, ICE/TURN exchange, and remote <video> play()/visibility.",
                    ui_path,
                    "FLOW",
                )
            )
        elif st.get("occludedBy"):
            peer_ok = False
            findings.append(
                _mk(
                    "MAAT-29e",
                    f"Live 2-peer WebRTC remote video on {label} is visually occluded at center by '{st.get('occludedBy')}'.",
                    "Hide placeholder/avatar overlay once remote video frames start decoding.",
                    ui_path,
                    "CARRIER",
                )
            )

    if peer_ok:
        time.sleep(0.8)
        nonce = "maat-rtc-ping-" + secrets.token_hex(4)
        sent = _eval_js(cdp, sid_a, f"({_SEND_CHAT_JS})({json.dumps(nonce)})") or {}
        if sent.get("sent"):
            chat_ok = False
            for _ in range(8):
                time.sleep(0.35)
                body_b = _eval_js(cdp, sid_b, "document.body ? (document.body.textContent || '') : ''") or ""
                if nonce in body_b:
                    chat_ok = True
                    break
            meta["chat_verified"] = chat_ok
            if not chat_ok:
                findings.append(
                    _mk(
                        "MAAT-29e",
                        "Live 2-peer WebRTC DataChannel/chat failed: PeerA message never arrived on PeerB.",
                        "Verify DataChannel open handler and peer chat delivery.",
                        ui_path,
                        "FLOW",
                    )
                )


def run_live_chrome_audit(
    url: str,
    ui_path: str,
    *,
    force_rtc: bool = False,
    timeout_s: float = 12.0,
) -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
    """Run unified single-tab + implicit singleton + auto-escalated 2-peer live audit."""
    chrome = shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("chromium-browser")
    if not chrome:
        return [], {"skipped": True, "reason": "chrome_not_found"}

    port = _pick_port()
    proc = subprocess.Popen(
        [
            chrome,
            "--headless=new",
            "--disable-gpu",
            "--no-sandbox",
            "--use-fake-ui-for-media-stream",
            "--use-fake-device-for-media-stream",
            "--autoplay-policy=no-user-gesture-required",
            "--window-size=1440,900",
            f"--remote-debugging-port={port}",
            "about:blank",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    findings: List[Dict[str, str]] = []
    meta: Dict[str, Any] = {"url": url, "rtc_escalated": False, "chat_verified": False}
    cdp: Optional[_CdpClient] = None
    try:
        ws_url = ""
        for _ in range(50):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version", timeout=1.0) as resp:
                    ws_url = json.loads(resp.read().decode("utf-8")).get("webSocketDebuggerUrl", "")
                    if ws_url:
                        break
            except Exception:
                time.sleep(0.15)
        if not ws_url:
            return [_mk("MAAT-29e", "Live Chrome probe failed to connect to CDP.", "Verify headless Chrome launches cleanly.", ui_path, "FLOW")], meta

        cdp = _CdpClient(ws_url, timeout_s=max(10.0, timeout_s))
        _ctx1, sid1 = _open_context_tab(cdp, url, width=1440, height=900, arm_bus_probe=True)
        time.sleep(1.8)
        res = _eval_js(cdp, sid1, _SINGLE_PAGE_AUDIT_JS) or {}
        meta["geometry"] = res

        if int(res.get("vw") or 0) < 100 or int(res.get("vh") or 0) < 100:
            findings.append(_mk("MAAT-29e", f"Live Chrome vacuous viewport ({res.get('vw')}x{res.get('vh')}).", "Verify target URL renders a visible document viewport.", ui_path, "CARRIER"))
        if res.get("hOverflow"):
            findings.append(_mk("MAAT-29e", f"Live Chrome viewport horizontal overflow: scrollWidth={res.get('docSw')} > innerWidth={res.get('vw')}", "Fix overflowing container width or add min-width:0 / flex-wrap.", ui_path, "CARRIER"))
        for cl in res.get("clips") or []:
            findings.append(_mk("MAAT-29e", f"Live Chrome text overflow/clip on #{cl.get('id') or cl.get('cls')} '{cl.get('txt')}': scrollWidth={cl.get('sw')}px > clientWidth={cl.get('cw')}px.", "Give control full grid span or flex: 0 0 auto so label fits cleanly.", ui_path, "CARRIER"))
        for tb in res.get("tallBars") or []:
            findings.append(_mk("MAAT-29e", f"Live Chrome topbar/banner height blowup on <{tb.get('tag')}>: height={tb.get('h')}px > 128px.", "Import shared shell stylesheet and isolate app CSS class prefixes.", ui_path, "CARRIER"))
        for sv in res.get("bigSvgs") or []:
            findings.append(_mk("MAAT-29e", f"Live Chrome unsized/exploded <svg> detected: {sv.get('w')}x{sv.get('h')}px (inTopbar={sv.get('inTopbar')}).", "Bind explicit width/height CSS on SVG icons and ensure shared shell CSS loads.", ui_path, "CARRIER"))
        for im in res.get("brokenImgs") or []:
            findings.append(_mk("MAAT-29e", f"Live Chrome broken <img> (naturalWidth=0): {im}", "Fix missing image asset or broken relative URL.", ui_path, "CARRIER"))

        bc = res.get("busCheck") or {}
        if bc.get("armed") and (not bc.get("sameRef") or not bc.get("hitPayload") or not bc.get("hitDirect")):
            findings.append(
                _mk(
                    "MAAT-29e",
                    f"Live pub-sub singleton broken across script/module loads (sameRef={bc.get('sameRef')}, hitPayload={bc.get('hitPayload')}, hitDirect={bc.get('hitDirect')}).",
                    "Preserve singleton bus via Symbol.for and transparent event envelope across UMD/ESM loads.",
                    ui_path,
                    "BOUNDARY",
                )
            )

        # Mobile Portrait (390x844) + Automatic PWA Installability & Push Audit
        cdp.call(
            "Emulation.setDeviceMetricsOverride",
            {"width": 390, "height": 844, "deviceScaleFactor": 3, "mobile": True},
            sid1,
        )
        time.sleep(0.45)
        mob = _eval_js(cdp, sid1, _MOBILE_AND_PWA_AUDIT_JS) or {}
        meta["mobile"] = mob
        if int(mob.get("vw") or 0) > 500:
            findings.append(_mk("MAAT-29e", f"Live Mobile (390x844) viewport meta missing: innerWidth={mob.get('vw')}px (desktop zoom-out).", "Add <meta name='viewport' content='width=device-width, initial-scale=1'> in <head>.", ui_path, "CARRIER"))
        if mob.get("hOverflow"):
            findings.append(_mk("MAAT-29e", f"Live Mobile (390x844) horizontal overflow: scrollWidth={mob.get('docSw')} > innerWidth={mob.get('vw')}", "Add responsive mobile breakpoint so containers fit 390px without horizontal scroll.", ui_path, "CARRIER"))
        for cl in mob.get("clips") or []:
            findings.append(_mk("MAAT-29e", f"Live Mobile (390x844) button text clip on #{cl.get('id')} '{cl.get('txt')}': {cl.get('sw')}px > {cl.get('cw')}px.", "Wrap or scroll mobile action bar with flex: 0 0 auto.", ui_path, "CARRIER"))
        for inp in mob.get("offscreenInputs") or []:
            findings.append(_mk("MAAT-29e", f"Live Mobile (390x844) input clipped off-screen: #{inp.get('id')} right={inp.get('right')} > {inp.get('vw')}.", "Set min-width: 0 and flex: 1 1 100% on mobile form inputs.", ui_path, "CARRIER"))
        pwa = mob.get("pwa") or {}
        if pwa.get("hasManifest"):
            if not pwa.get("ok"):
                findings.append(_mk("MAAT-29e", f"PWA manifest fetch/parse failed at {pwa.get('manUrl')}.", "Serve valid JSON at manifest URL with HTTP 200.", ui_path, "BOUNDARY"))
            else:
                if pwa.get("display") not in ("standalone", "minimal-ui", "fullscreen"):
                    findings.append(_mk("MAAT-29e", f"PWA manifest display='{pwa.get('display')}' is not installable standalone.", "Set display='standalone' in manifest.webmanifest.", ui_path, "CARRIER"))
                if not (pwa.get("has192") and pwa.get("has512")):
                    findings.append(_mk("MAAT-29e", "PWA manifest missing required 192x192 and 512x512 PNG icons.", "Add 192x192 and 512x512 image/png icons to manifest.", ui_path, "CARRIER"))
                if not pwa.get("hasAppleIcon"):
                    findings.append(_mk("MAAT-29e", "PWA page missing <link rel='apple-touch-icon'> for iOS Home Screen install.", "Add 180x180 PNG apple-touch-icon link in <head>.", ui_path, "CARRIER"))

        if force_rtc or res.get("hasRtcSurface"):
            _run_two_peer_phase(cdp, url, ui_path, timeout_s, findings, meta)

        js_errs, http_errs = _collect_cdp_errors(cdp.events)
        meta["js_errors"] = js_errs[:5]
        meta["http_errors"] = http_errs[:5]
        if js_errs:
            findings.append(_mk("MAAT-29e", f"Live Chrome uncaught JS exception: {js_errs[0]}", "Fix runtime JS error on page load or interaction.", ui_path, "FLOW"))
        if http_errs:
            findings.append(_mk("MAAT-29e", f"Live Chrome HTTP error response: {http_errs[0]}", "Ensure all page scripts, stylesheets, and signaling routes return 2xx/3xx.", ui_path, "BOUNDARY"))
    except Exception as exc:
        findings.append(_mk("MAAT-29e", f"Live Chrome probe error: {exc}", "Inspect target URL reachability and headless Chrome health.", ui_path, "FLOW"))
    finally:
        if cdp is not None:
            cdp.close()
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except Exception:
            proc.kill()

    return findings, meta
