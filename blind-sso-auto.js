/* BlindLabs Shared Zero-Click Pre-Load SSO Hydrator (0 deps, Safe-DOM, 7-bit ASCII). */
(function () {
  "use strict";

  var BOOT_IDS = [
    "blindAuthBoot",
    "bcBootData",
    "aiBootData",
    "suiteBootData",
    "mailBootData",
    "feedBootData",
    "signBootData",
    "financeBootData",
    "liveBootData",
    "callBootData"
  ];

  function readBootObject() {
    for (var i = 0; i < BOOT_IDS.length; i += 1) {
      try {
        var el = document.getElementById(BOOT_IDS[i]);
        if (!el || !el.textContent) continue;
        var obj = JSON.parse(el.textContent);
        if (!obj || typeof obj !== "object") continue;
        if (obj.user && typeof obj.user === "object") {
          return {
            authenticated: Boolean(obj.user.authenticated),
            email: String(obj.user.email || ""),
            display_name: String(obj.user.display_name || ""),
            user_id: String(obj.user.user_id || ""),
            provider: String(obj.user.provider || "")
          };
        }
        if ("authenticated" in obj) {
          return {
            authenticated: Boolean(obj.authenticated),
            email: String(obj.email || ""),
            display_name: String(obj.display_name || (obj.email ? String(obj.email).split("@")[0] : "")),
            user_id: String(obj.user_id || (obj.email ? ("sso:" + obj.email) : "")),
            provider: String(obj.provider || "")
          };
        }
      } catch (_) {}
    }
    return { authenticated: false, email: "", display_name: "", user_id: "", provider: "" };
  }

  function readLocalSuiteToken() {
    try {
      var raw = localStorage.getItem("blindsuite_session_v1");
      if (!raw) return "";
      var parsed = JSON.parse(raw);
      return (parsed && parsed.token && String(parsed.token).indexOf("suite_v1.") === 0)
        ? String(parsed.token).trim()
        : "";
    } catch (_) {
      return "";
    }
  }

  function readLocalMailVault() {
    try {
      var sRaw = localStorage.getItem("blindlabs_sso_v1");
      if (sRaw) {
        var s = JSON.parse(sRaw);
        if (s && s.email && s.sign_priv_jwk && s.sign_priv_jwk.d) {
          return {
            address: String(s.email).trim().toLowerCase(),
            sigPrivJwk: s.sign_priv_jwk,
            sigPubJwk: s.sign_pub_jwk || { kty: "EC", crv: "P-256", x: s.sign_priv_jwk.x, y: s.sign_priv_jwk.y }
          };
        }
      }
    } catch (_) {}
    try {
      var vRaw = localStorage.getItem("blindmail_p256_vault_v1");
      if (vRaw) {
        var v = JSON.parse(vRaw);
        if (v && v.address && v.sigPrivJwk && v.sigPrivJwk.d) {
          return {
            address: String(v.address).trim().toLowerCase(),
            sigPrivJwk: v.sigPrivJwk,
            sigPubJwk: v.sigPubJwk || { kty: "EC", crv: "P-256", x: v.sigPrivJwk.x, y: v.sigPrivJwk.y }
          };
        }
      }
    } catch (_) {}
    return null;
  }

  function hexBytes(u8) {
    var out = "";
    for (var i = 0; i < u8.length; i += 1) {
      out += (u8[i] < 16 ? "0" : "") + u8[i].toString(16);
    }
    return out;
  }

  function b64uBytes(u8) {
    var bin = "";
    for (var i = 0; i < u8.length; i += 1) bin += String.fromCharCode(u8[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  async function syncCookieFromLocalVault() {
    var suiteTok = readLocalSuiteToken();
    if (suiteTok) {
      try {
        var vr = await fetch("/chat/api/sso/verify", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ token: suiteTok })
        });
        if (vr.ok) return { ok: true, status: vr.status };
      } catch (_) {}
    }
    var vault = readLocalMailVault();
    if (!vault || !window.crypto || !window.crypto.subtle) {
      return { ok: false, status: 0 };
    }
    try {
      var enc = new TextEncoder();
      var bodyStr = "{}";
      var ts = Math.floor(Date.now() / 1000);
      var bodySha = hexBytes(new Uint8Array(await window.crypto.subtle.digest("SHA-256", enc.encode(bodyStr))));
      var nonceBytes = new Uint8Array(16);
      window.crypto.getRandomValues(nonceBytes);
      var nonce = hexBytes(nonceBytes);
      var msg = "POST:/api/v1/auth/session-sync:" + ts + ":" + bodySha + ":" + nonce;
      var priv = await window.crypto.subtle.importKey(
        "jwk",
        vault.sigPrivJwk,
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["sign"]
      );
      var sig = await window.crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, priv, enc.encode(msg));
      var hdrs = {
        "Content-Type": "application/json",
        "X-Mailbox-Addr": vault.address,
        "X-Mailbox-Ts": String(ts),
        "X-Mailbox-Body-Sha256": bodySha,
        "X-Mailbox-Nonce": nonce,
        "X-Mailbox-Sig": b64uBytes(new Uint8Array(sig))
      };
      if (vault.sigPubJwk) {
        hdrs["X-Mailbox-Pub"] = b64uBytes(enc.encode(JSON.stringify(vault.sigPubJwk)));
      }
      var res = await fetch("/mail/api/v1/auth/session-sync", {
        method: "POST",
        credentials: "same-origin",
        headers: hdrs,
        body: bodyStr
      });
      if (!res.ok) return { ok: false, status: res.status };
      var data = await res.json();
      if (data && data.session_token && String(data.session_token).indexOf("suite_v1.") === 0) {
        try {
          localStorage.setItem("blindsuite_session_v1", JSON.stringify({
            token: String(data.session_token).trim(),
            email: String((data && data.email) || vault.address).trim().toLowerCase(),
            ts: Date.now()
          }));
        } catch (_) {}
      }
      return { ok: Boolean(data && data.ok && data.authenticated), status: res.status, email: String((data && data.email) || vault.address) };
    } catch (_) {
      return { ok: false, status: 0 };
    }
  }

  var boot = readBootObject();
  window.__BLIND_SSO__ = boot;
  if (boot.authenticated && document.documentElement) {
    document.documentElement.dataset.blindAuth = "1";
    document.documentElement.dataset.blindEmail = boot.email;
  }

  var syncPromise = null;
  function syncNow(opts) {
    var cfg = opts || {};
    if (window.__BLIND_SSO__ && window.__BLIND_SSO__.authenticated && !cfg.force) {
      return Promise.resolve({ ok: true, status: 200, email: window.__BLIND_SSO__.email });
    }
    if (!syncPromise || cfg.force) {
      syncPromise = syncCookieFromLocalVault().then(function (r) {
        if (r && r.ok) {
          var em = r.email || (readLocalMailVault() && readLocalMailVault().address) || "";
          window.__BLIND_SSO__ = {
            authenticated: true,
            email: em,
            display_name: em ? em.split("@")[0] : "member",
            user_id: em ? ("sso:" + em) : "",
            provider: "blindmail"
          };
          if (document.documentElement) {
            document.documentElement.dataset.blindAuth = "1";
            document.documentElement.dataset.blindEmail = em;
          }
          try {
            window.dispatchEvent(new CustomEvent("blind:sso-ready", { detail: window.__BLIND_SSO__ }));
          } catch (_) {}
          try {
            var ak = (window.Maat && window.Maat.akasha) || window.Akasha;
            if (ak && typeof ak.publish === "function") {
              ak.publish("sso:ready", window.__BLIND_SSO__);
            }
          } catch (_) {}
        }
        return r;
      });
    }
    return syncPromise;
  }

  window.BlindAutoSso = Object.freeze({
    getBoot: function () { return window.__BLIND_SSO__ || boot; },
    syncNow: syncNow,
    hasLocalVault: function () { return Boolean(readLocalSuiteToken() || readLocalMailVault()); }
  });

  if (!boot.authenticated && (readLocalSuiteToken() || readLocalMailVault())) {
    syncNow({ force: false });
  }
})();
