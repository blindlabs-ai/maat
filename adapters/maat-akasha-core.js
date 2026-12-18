// Maat Akasha Data, Crypto, Payment (HTTP 402), Contract & App Client Adapter
// Pure 7-bit ASCII, zero external dependencies, zero unsafe DOM sinks.
(function (root) {
  "use strict";

  var textEnc = new TextEncoder();
  var IDENT_RE = /^[A-Za-z0-9_.:-]{1,128}$/;

  function getCrypto() {
    if (!globalThis.crypto || !globalThis.crypto.subtle) throw new Error("webcrypto_unavailable");
    return globalThis.crypto;
  }

  function toU8(input) {
    if (input instanceof Uint8Array) return input;
    if (input instanceof ArrayBuffer) return new Uint8Array(input);
    if (ArrayBuffer.isView(input)) return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    if (typeof input === "string") return textEnc.encode(input);
    throw new TypeError("expected_bytes_or_string");
  }

  function toBase64Url(bytes) {
    var arr = toU8(bytes);
    var b64;
    if (typeof Buffer !== "undefined") {
      b64 = Buffer.from(arr).toString("base64");
    } else {
      var bin = "";
      for (var i = 0; i < arr.length; i += 0x8000) {
        bin += String.fromCharCode.apply(null, Array.from(arr.subarray(i, i + 0x8000)));
      }
      b64 = btoa(bin);
    }
    return b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function fromBase64Url(str) {
    if (typeof str !== "string") throw new TypeError("expected_base64url_string");
    var norm = str.replace(/-/g, "+").replace(/_/g, "/");
    var pad = "=".repeat((4 - (norm.length % 4)) % 4);
    if (typeof Buffer !== "undefined") return new Uint8Array(Buffer.from(norm + pad, "base64"));
    var bin = atob(norm + pad);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
    return out;
  }

  function toHex(bytes) {
    var arr = toU8(bytes);
    var out = "";
    for (var i = 0; i < arr.length; i += 1) out += arr[i].toString(16).padStart(2, "0");
    return out;
  }

  function fromHex(hex) {
    if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
      throw new TypeError("invalid_hex_string");
    }
    var out = new Uint8Array(hex.length / 2);
    for (var i = 0; i < out.length; i += 1) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    return out;
  }

  function normCurve(curve, fallback) {
    var c = curve || fallback || "P-384";
    if (c !== "P-256" && c !== "P-384") throw new Error("unsupported_ec_curve:" + String(c));
    return c;
  }

  function ecdsaHash(key) {
    return key && key.algorithm && key.algorithm.namedCurve === "P-256" ? "SHA-256" : "SHA-384";
  }

  function pad2(bytes, minBlock) {
    var raw = toU8(bytes);
    var total = 4 + raw.length;
    var bucket = Math.max(16, minBlock || 256);
    while (bucket < total) bucket *= 2;
    var out = new Uint8Array(bucket);
    new DataView(out.buffer).setUint32(0, raw.length, false);
    out.set(raw, 4);
    return out;
  }

  function unpad2(paddedBytes) {
    var arr = toU8(paddedBytes);
    if (arr.length < 4) throw new Error("invalid_pad2_buffer");
    var len = new DataView(arr.buffer, arr.byteOffset, arr.byteLength).getUint32(0, false);
    if (4 + len > arr.length) throw new Error("corrupted_pad2_length");
    return arr.slice(4, 4 + len);
  }

  function generateAesKey() {
    var k = new Uint8Array(32);
    getCrypto().getRandomValues(k);
    return k;
  }

  async function encryptAesGcm(plaintext, keyBytes, options) {
    var cfg = options || {};
    var pad = cfg.pad !== false;
    var rawKey = typeof keyBytes === "string" ? fromBase64Url(keyBytes) : toU8(keyBytes);
    if (rawKey.length !== 32) throw new Error("aes256_key_must_be_32_bytes");
    var iv = new Uint8Array(12);
    getCrypto().getRandomValues(iv);
    var payload = pad ? pad2(plaintext, cfg.minBlock || 256) : toU8(plaintext);
    var ck = await getCrypto().subtle.importKey("raw", rawKey, { name: "AES-GCM" }, false, ["encrypt"]);
    var params = cfg.aad !== undefined && cfg.aad !== null
      ? { name: "AES-GCM", iv: iv, additionalData: toU8(cfg.aad) }
      : { name: "AES-GCM", iv: iv };
    var ct = new Uint8Array(await getCrypto().subtle.encrypt(params, ck, payload));
    return { alg: "AES-256-GCM", pad: pad ? "PAD2" : "NONE", iv: toBase64Url(iv), ciphertext: toBase64Url(ct) };
  }

  async function decryptAesGcm(envelope, keyBytes, options) {
    var cfg = options || {};
    var rawKey = typeof keyBytes === "string" ? fromBase64Url(keyBytes) : toU8(keyBytes);
    if (rawKey.length !== 32) throw new Error("aes256_key_must_be_32_bytes");
    var iv = fromBase64Url(envelope.iv);
    var ct = fromBase64Url(envelope.ciphertext);
    var ck = await getCrypto().subtle.importKey("raw", rawKey, { name: "AES-GCM" }, false, ["decrypt"]);
    var params = cfg.aad !== undefined && cfg.aad !== null
      ? { name: "AES-GCM", iv: iv, additionalData: toU8(cfg.aad) }
      : { name: "AES-GCM", iv: iv };
    var plain = new Uint8Array(await getCrypto().subtle.decrypt(params, ck, ct));
    return envelope.pad === "PAD2" ? unpad2(plain) : plain;
  }

  async function generateSigningKeyPair(options) {
    var crv = normCurve(options && options.curve, "P-384");
    var kp = await getCrypto().subtle.generateKey({ name: "ECDSA", namedCurve: crv }, true, ["sign", "verify"]);
    return {
      publicKey: kp.publicKey,
      privateKey: kp.privateKey,
      publicJwk: await getCrypto().subtle.exportKey("jwk", kp.publicKey),
      privateJwk: await getCrypto().subtle.exportKey("jwk", kp.privateKey)
    };
  }

  function importSigningPublicKey(jwk) {
    return getCrypto().subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: normCurve(jwk && jwk.crv, "P-384") }, true, ["verify"]);
  }

  function importSigningPrivateKey(jwk) {
    return getCrypto().subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: normCurve(jwk && jwk.crv, "P-384") }, true, ["sign"]);
  }

  async function signBytes(privateKey, data) {
    var key = privateKey instanceof CryptoKey ? privateKey : await importSigningPrivateKey(privateKey);
    var sig = await getCrypto().subtle.sign({ name: "ECDSA", hash: ecdsaHash(key) }, key, toU8(data));
    return toBase64Url(new Uint8Array(sig));
  }

  async function verifyBytes(publicKey, data, signatureBase64Url) {
    var key = publicKey instanceof CryptoKey ? publicKey : await importSigningPublicKey(publicKey);
    return getCrypto().subtle.verify({ name: "ECDSA", hash: ecdsaHash(key) }, key, fromBase64Url(signatureBase64Url), toU8(data));
  }

  async function generateEcdhKeyPair(options) {
    var crv = normCurve(options && options.curve, "P-384");
    var kp = await getCrypto().subtle.generateKey({ name: "ECDH", namedCurve: crv }, true, ["deriveBits", "deriveKey"]);
    return {
      publicKey: kp.publicKey,
      privateKey: kp.privateKey,
      publicJwk: await getCrypto().subtle.exportKey("jwk", kp.publicKey),
      privateJwk: await getCrypto().subtle.exportKey("jwk", kp.privateKey)
    };
  }

  function importEcdhPublicKey(jwk) {
    return getCrypto().subtle.importKey("jwk", jwk, { name: "ECDH", namedCurve: normCurve(jwk && jwk.crv, "P-384") }, true, []);
  }

  function importEcdhPrivateKey(jwk) {
    return getCrypto().subtle.importKey("jwk", jwk, { name: "ECDH", namedCurve: normCurve(jwk && jwk.crv, "P-384") }, true, ["deriveBits", "deriveKey"]);
  }

  async function deriveSharedKey(privateKey, peerPublicKey, info) {
    var priv = privateKey instanceof CryptoKey ? privateKey : await importEcdhPrivateKey(privateKey);
    var pub = peerPublicKey instanceof CryptoKey ? peerPublicKey : await importEcdhPublicKey(peerPublicKey);
    var curve = normCurve(priv.algorithm && priv.algorithm.namedCurve, "P-384");
    var bits = await getCrypto().subtle.deriveBits({ name: "ECDH", public: pub }, priv, curve === "P-256" ? 256 : 384);
    var hkdfKey = await getCrypto().subtle.importKey("raw", bits, "HKDF", false, ["deriveBits"]);
    var out = await getCrypto().subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: toU8(info || "akasha-e2ee-v1") },
      hkdfKey,
      256
    );
    return new Uint8Array(out);
  }

  async function sha256Hex(data) {
    return toHex(new Uint8Array(await getCrypto().subtle.digest("SHA-256", toU8(data))));
  }

  function PaymentRequiredError(message, challenge) {
    var err = new Error(message);
    err.name = "PaymentRequiredError";
    err.status = 402;
    err.challenge = challenge;
    return err;
  }

  function parsePaymentChallenge(response, body) {
    var hdrs = response && response.headers;
    var wwwAuth = (hdrs && hdrs.get && hdrs.get("www-authenticate")) || "";
    var payReq = (hdrs && hdrs.get && (hdrs.get("payment-required") || hdrs.get("x-payment-required"))) || "";
    var stacksReq = (hdrs && hdrs.get && hdrs.get("x-stacks-payment-required")) || "";
    var obj = body && typeof body === "object" ? body : {};
    var ext = obj.extensions && typeof obj.extensions === "object" ? obj.extensions : {};
    var protocols = [];
    if (payReq || obj.x402Version || /x402/i.test(wwwAuth)) protocols.push("x402");
    if (/L402/i.test(wwwAuth) || obj.macaroon || obj.invoice || Boolean(ext.lightning_l402 && ext.lightning_l402.enabled)) protocols.push("L402");
    if (stacksReq || /sBTC/i.test(wwwAuth) || obj.sbtcAddress || obj.sbtc || Boolean(ext.stacks_sbtc)) protocols.push("sBTC");
    return { status: 402, protocols: protocols, wwwAuthenticate: wwwAuth, paymentRequired: payReq, xPaymentRequired: payReq, stacksPaymentRequired: stacksReq, body: body };
  }

  // Declarative typed client contract helper (tokens, actions, writers, encryption)
  function defineContract(spec) {
    var cfg = spec || {};
    var tokens = cfg.tokens && typeof cfg.tokens === "object" ? cfg.tokens : {};
    var messages = Array.isArray(cfg.messages) ? cfg.messages.slice() : null;
    var e2eeRequired = cfg.e2eeRequired !== false;
    var writers = cfg.writers && typeof cfg.writers === "object" ? cfg.writers : {};

    function validateToken(role, value) {
      var rule = tokens[role];
      if (!rule) throw new Error("unknown_token_role:" + String(role));
      var s = String(value || "");
      if (rule.prefix && s.indexOf(rule.prefix) !== 0) return false;
      if (typeof rule.minLength === "number" && s.length < rule.minLength) return false;
      if (typeof rule.maxLength === "number" && s.length > rule.maxLength) return false;
      if (rule.pattern && !(new RegExp(rule.pattern)).test(s)) return false;
      return true;
    }

    return Object.freeze({
      tokens: Object.freeze(Object.assign({}, tokens)),
      writers: Object.freeze(Object.assign({}, writers)),
      e2eeRequired: e2eeRequired,
      hasMessage: function (name) {
        return !messages || messages.indexOf(String(name)) !== -1;
      },
      validateToken: validateToken,
      assertWriter: function (slotId, ownerName) {
        var expected = writers[slotId];
        if (expected && expected !== ownerName) {
          throw new Error("slot_writer_conflict:" + String(slotId) + ":" + String(ownerName));
        }
        return true;
      }
    });
  }

  function createDataClient(akasha, options) {
    var cfg = options || {};
    var ak = akasha || (root && root.Maat && root.Maat.akasha) || (root && root.Akasha) || null;
    var baseUrl = String(cfg.baseUrl || cfg.url || "").replace(/\/+$/, "");
    var token = cfg.token !== undefined && cfg.token !== null ? String(cfg.token) : "";
    var fetchImpl = typeof cfg.fetch === "function" ? cfg.fetch : (typeof cfg.fetchImpl === "function" ? cfg.fetchImpl : globalThis.fetch);
    var onPaymentRequired = typeof cfg.onPaymentRequired === "function" ? cfg.onPaymentRequired : null;
    if (typeof fetchImpl !== "function") throw new Error("fetch_unavailable");

    async function handleResponse(resp) {
      var ct = (resp.headers && resp.headers.get && resp.headers.get("content-type")) || "";
      var body = ct.indexOf("application/json") !== -1 ? await resp.json().catch(function () { return null; }) : await resp.text();
      if (!resp.ok) {
        var msg = typeof body === "string" ? body : (body && (body.error || body.message)) || ("http_" + resp.status);
        var err = new Error("request_failed_" + resp.status + ":" + String(msg));
        err.status = resp.status;
        err.body = body;
        throw err;
      }
      return body;
    }

    async function request(path, reqOpts) {
      var o = reqOpts || {};
      var method = o.method || "GET";
      var p = String(path || "");
      var url = baseUrl + (p.charAt(0) === "/" ? p : ("/" + p));
      var headers = Object.assign({ Accept: "application/json" }, o.headers || {});
      if (token && !headers.Authorization) headers.Authorization = "Bearer " + token;
      var wireBody = o.body;
      if (wireBody !== undefined && typeof wireBody === "object" && !(wireBody instanceof Uint8Array) && !(wireBody instanceof ArrayBuffer)) {
        headers["Content-Type"] = headers["Content-Type"] || "application/json";
        wireBody = JSON.stringify(wireBody);
      }
      var resp = await fetchImpl(url, { method: method, headers: headers, body: wireBody });
      if (resp.status === 402) {
        var body402 = await resp.json().catch(function () { return {}; });
        var challenge = parsePaymentChallenge(resp, body402);
        if (onPaymentRequired) {
          var payHeaders = await onPaymentRequired(challenge, { url: url, method: method, headers: headers, body: wireBody });
          if (payHeaders && typeof payHeaders === "object") {
            var retryResp = await fetchImpl(url, { method: method, headers: Object.assign({}, headers, payHeaders), body: wireBody });
            return handleResponse(retryResp);
          }
        }
        throw PaymentRequiredError("http_402_payment_required", challenge);
      }
      return handleResponse(resp);
    }

    function checkIdent(raw, name) {
      var v = String(raw || "").trim();
      if (!IDENT_RE.test(v)) throw new Error("invalid_" + name);
      return encodeURIComponent(v);
    }

    var blindSdk = (root && root.Maat && root.Maat.blind) || (root && root.MaatAkashaBlind) || null;
    var blindInst = blindSdk && typeof blindSdk.createBlindClient === "function"
      ? blindSdk.createBlindClient(ak, {
          url: baseUrl + (cfg.blindPrefix || "/ai/api/blind"),
          token: token,
          headers: cfg.headers,
          fetch: fetchImpl,
          vaultSecret: cfg.vaultSecret,
          vaultNamespace: cfg.vaultNamespace
        })
      : null;

    var client = {
      baseUrl: baseUrl,
      request: request,
      blind: blindInst,
      health: function () { return request("/health", { method: "GET" }); },
      pricing: function () { return request("/api/v1/pricing", { method: "GET" }); },
      queryJson: function (sql) { return request("/api/v1/query?format=json", { method: "POST", headers: { "Content-Type": "text/plain; charset=utf-8" }, body: String(sql) }); },
      queryBlind: function (payload) { return request("/api/v1/blind/query", { method: "POST", body: payload }); },
      queryBlindJsonb: function (payload) { return request("/api/v1/blind/jsonb/query", { method: "POST", body: payload }); },
      ingestBlindJsonb: function (payload) { return request("/api/v1/blind/jsonb/ingest", { method: "POST", body: payload }); },
      createBlindOpaqueTable: function (payload) { return request("/api/v1/blind/opaque/table", { method: "POST", body: payload }); },
      getBlindOpaqueTable: function (handle) { return request("/api/v1/blind/opaque/table?handle=" + encodeURIComponent(String(handle || "").trim()), { method: "GET" }); },
      ingestBlindOpaque: function (payload) { return request("/api/v1/blind/opaque/ingest", { method: "POST", body: payload }); },
      queryBlindOpaque: function (payload) { return request("/api/v1/blind/opaque/query", { method: "POST", body: payload }); },
      queryJsonb: function (collection, filter, opts) { return request("/v1/jsonb/query", { method: "POST", body: Object.assign({ collection: collection, filter: filter || {} }, opts || {}) }); },
      ingestJsonb: function (collection, documents, opts) { return request("/v1/jsonb/ingest", { method: "POST", body: Object.assign({ collection: collection, documents: documents }, opts || {}) }); },
      sklearnMnb: function (payload) { return request("/v1/ml/sklearn-mnb", { method: "POST", body: payload }); },
      putAsset: async function (collection, id, data, opts) {
        var o = opts || {};
        var hdrs = { "Content-Type": "application/octet-stream" };
        if (o.contentType) hdrs["X-Asset-Content-Type"] = o.contentType;
        if (o.kind) hdrs["X-Asset-Kind"] = o.kind;
        if (o.enc) hdrs["X-Asset-Enc"] = o.enc;
        return request("/api/v1/assets/" + checkIdent(collection, "collection") + "/" + checkIdent(id, "id"), { method: "PUT", headers: hdrs, body: toU8(data) });
      },
      getAsset: async function (collection, id, opts) {
        var o = opts || {};
        var url = baseUrl + "/api/v1/assets/" + checkIdent(collection, "collection") + "/" + checkIdent(id, "id") + (o.metaOnly ? "?meta=1" : "");
        var hdrs = {};
        if (token) hdrs.Authorization = "Bearer " + token;
        var resp = await fetchImpl(url, { method: "GET", headers: hdrs });
        if (!resp.ok) throw new Error("get_asset_failed_" + resp.status);
        return o.metaOnly ? resp.json() : new Uint8Array(await resp.arrayBuffer());
      },
      evolveCollection: function (collection, opts) {
        var o = opts || {};
        return request("/api/v1/assets/evolve", { method: "POST", body: { collection: collection, min_bytes: o.minBytes || 2048, top_n: o.topN || 256 } });
      }
    };

    return Object.freeze(client);
  }

  function createSignClient(dataClient) {
    return Object.freeze({
      createEnvelope: async function (p) {
        var raw = toU8(p.fileBytes);
        var keyBytes = generateAesKey();
        var keyB64 = toBase64Url(keyBytes);
        var digestHex = await sha256Hex(raw);
        var encrypted = await encryptAesGcm(raw, keyBytes, { pad: true });
        var title = p.title || "Untitled Envelope";
        var signature = p.signingPrivateKey ? await signBytes(p.signingPrivateKey, title + ":" + digestHex) : null;
        var response = await dataClient.request("/v1/sign/envelopes", {
          method: "POST",
          body: { title: title, file_name: p.fileName || "document.bin", mime_type: p.mimeType || "application/octet-stream", digest_sha256: digestHex, signers: p.signers || [], signature: signature, encrypted_blob: encrypted }
        });
        var envId = (response && (response.envelope_id || response.id)) || "";
        var origin = String(p.appOrigin || "").replace(/\/+$/, "");
        var inviteLink = (origin ? (origin + "/") : "") + "#env=" + encodeURIComponent(envId) + "&k=" + keyB64;
        return { envelopeId: envId, keyBase64Url: keyB64, digestHex: digestHex, inviteLink: inviteLink, response: response };
      },
      countersignEnvelope: async function (p) {
        var sig = await signBytes(p.signingPrivateKey, String(p.envelopeId) + ":" + String(p.digestHex));
        return dataClient.request("/v1/sign/envelopes/" + encodeURIComponent(p.envelopeId) + "/countersign", { method: "POST", body: { signer_id: p.signerId, digest_sha256: p.digestHex, signature: sig } });
      },
      shredEnvelope: function (id, reason) {
        return dataClient.request("/v1/sign/envelopes/" + encodeURIComponent(id), { method: "DELETE", body: { reason: reason || "user_requested" } });
      },
      storeVaultItem: async function (p) {
        var key = p.keyBytes ? toU8(p.keyBytes) : generateAesKey();
        var encrypted = await encryptAesGcm(p.itemBytes, key, { pad: true });
        var response = await dataClient.request("/v1/vault/items", { method: "POST", body: { label: p.label || "vault-item", metadata: p.metadata || {}, encrypted_blob: encrypted } });
        return { keyBase64Url: toBase64Url(key), response: response };
      }
    });
  }

  function createFeedClient(dataClient) {
    return Object.freeze({
      registerProfile: function (p) {
        return dataClient.request("/v1/feed/profiles", { method: "POST", body: { handle: p.handle, display_name: p.displayName, signing_public_jwk: p.signingPublicJwk, ecdh_public_jwk: p.ecdhPublicJwk, bio: p.bio || "" } });
      },
      createSignedPost: async function (p) {
        var ts = new Date().toISOString();
        var sig = await signBytes(p.signingPrivateKey, String(p.authorId) + ":" + ts + ":" + String(p.body));
        return dataClient.request("/v1/feed/posts", { method: "POST", body: { author_id: p.authorId, body: p.body, media_refs: p.mediaRefs || [], created_at: ts, signature: sig } });
      },
      sendEncryptedDm: async function (p) {
        var shared = await deriveSharedKey(p.senderEcdhPrivateKey, p.recipientEcdhPublicKey, "akasha-dm:" + p.senderId + ":" + p.recipientId);
        var enc = await encryptAesGcm(p.plaintext, shared, { pad: true });
        return dataClient.request("/v1/feed/dms", { method: "POST", body: { sender_id: p.senderId, recipient_id: p.recipientId, encrypted_blob: enc } });
      }
    });
  }

  function createMailClient(dataClient) {
    return Object.freeze({
      getHealth: function () { return dataClient.request("/health", { method: "GET" }); },
      getZkSalt: function (address) { return dataClient.request("/api/v1/auth/zk-salt?address=" + encodeURIComponent(String(address || "").trim().toLowerCase()), { method: "GET" }); },
      zkRegister: function (p) { return dataClient.request("/api/v1/auth/zk-register", { method: "POST", body: p }); },
      zkLogin: function (address, authVerifierB64) { return dataClient.request("/api/v1/auth/zk-login", { method: "POST", body: { address: address, auth_verifier_b64: authVerifierB64 } }); },
      sessionSync: function (signedHeaders) { return dataClient.request("/api/v1/auth/session-sync", { method: "POST", headers: signedHeaders || {}, body: {} }); },
      logout: function () { return dataClient.request("/api/v1/auth/logout", { method: "POST", body: {} }); },
      getInbox: function (address, signedHeaders) { return dataClient.request("/api/v1/mailboxes/" + encodeURIComponent(String(address || "").trim().toLowerCase()) + "/inbox", { method: "GET", headers: signedHeaders || {} }); },
      getBlindPubkey: function () { return dataClient.request("/api/v1/blind/pubkey", { method: "GET" }); },
      sendMail: function (p) {
        return dataClient.request("/api/v1/mail/send", { method: "POST", body: { from: p.from, to: p.to, subject: p.subject, text: p.text, html: p.html } });
      },
      requestMagicLink: function (email) { return dataClient.request("/api/v1/auth/magic-link", { method: "POST", body: { email: email } }); },
      verifyMagicLink: function (tokenVal) { return dataClient.request("/api/v1/auth/verify", { method: "POST", body: { token: tokenVal } }); },
      getDnsRecords: function () { return dataClient.request("/api/v1/dns-records", { method: "GET" }); }
    });
  }

  var Crypto = Object.freeze({
    pad2: pad2, unpad2: unpad2, generateAesKey: generateAesKey, encryptAesGcm: encryptAesGcm, decryptAesGcm: decryptAesGcm,
    generateSigningKeyPair: generateSigningKeyPair, importSigningPublicKey: importSigningPublicKey, importSigningPrivateKey: importSigningPrivateKey,
    signBytes: signBytes, verifyBytes: verifyBytes, generateEcdhKeyPair: generateEcdhKeyPair, importEcdhPublicKey: importEcdhPublicKey,
    importEcdhPrivateKey: importEcdhPrivateKey, deriveSharedKey: deriveSharedKey, sha256Hex: sha256Hex,
    toBase64Url: toBase64Url, fromBase64Url: fromBase64Url, toHex: toHex, fromHex: fromHex
  });

  var api = Object.freeze({
    Crypto: Crypto,
    PaymentRequiredError: PaymentRequiredError,
    parsePaymentChallenge: parsePaymentChallenge,
    defineContract: defineContract,
    createDataClient: createDataClient,
    createSignClient: createSignClient,
    createFeedClient: createFeedClient,
    createMailClient: createMailClient
  });

  if (root && root.Maat) root.Maat.core = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else if (root) root.MaatAkashaCore = api;
})(typeof window !== "undefined" ? window : globalThis);
