// Maat Akasha Drop-In Blind Encrypted SQL & Sealed RPC Adapter (MAAT_BLIND_SQL_V1)
// Bidirectional ephemeral ECDH-P256 + HKDF-SHA256 + AGQL CODEC_E2EE_SEALED transport
// plus Zero-Key BlindJSONB (AES-256-GCM + RFC 6901 HMAC-SHA256 containment tokens).
// Pure 7-bit ASCII, zero external dependencies, zero unsafe DOM sinks.
(function (root) {
  "use strict";

  var PROTOCOL = "MAAT_BLIND_SQL_V1";
  var ALG = "MAAT-AGQL-ECDH-P256-HKDF-SHA256-CTR-HMAC-V1";
  var REQ_HKDF_PREFIX = "MAAT-BLIND-SQL-REQ-V1:";
  var RES_HKDF_PREFIX = "MAAT-BLIND-SQL-RES-V1:";
  var RECEIPT_PREFIX = "MAAT-BLIND-RECEIPT-V1:";
  var BJNB_TOK_PREFIX = "MAAT-BJNB-TOK-V1";
  var BJNB_PATH_PREFIX = "MAAT-BJNB-PATH-V1";
  var ZK_DOC_AAD_PREFIX = "MAAT-ZK-DOC-V1|";
  var AGQL_HDR_LEN = 11;
  var CODEC_E2EE_SEALED = 3;
  var NONCE_BYTES = 16;
  var TAG_BYTES = 32;
  var GCM_IV_BYTES = 12;
  var TOK_TYPE_NULL = 0x01;
  var TOK_TYPE_BOOL = 0x02;
  var TOK_TYPE_INT64 = 0x03;
  var TOK_TYPE_FLOAT64 = 0x04;
  var TOK_TYPE_STR = 0x05;
  var TOK_FLAG_ARRAY = 0x20;
  var STOPWORDS = {
    a: 1, an: 1, and: 1, are: 1, as: 1, at: 1, be: 1, by: 1, for: 1, from: 1,
    has: 1, have: 1, how: 1, in: 1, is: 1, it: 1, my: 1, of: 1, on: 1, or: 1,
    our: 1, that: 1, the: 1, this: 1, to: 1, was: 1, we: 1, what: 1, where: 1,
    which: 1, who: 1, with: 1, you: 1, your: 1
  };
  var enc = new TextEncoder();
  var dec = new TextDecoder();

  function getSubtle() {
    var subtle = globalThis.crypto && globalThis.crypto.subtle;
    if (!subtle) throw new Error("webcrypto_unavailable");
    return subtle;
  }

  function toU8(v) {
    if (v instanceof Uint8Array) return v;
    if (ArrayBuffer.isView(v)) return new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
    if (v instanceof ArrayBuffer) return new Uint8Array(v);
    if (typeof v === "string") return enc.encode(v);
    throw new Error("blind_invalid_bytes");
  }

  function concatU8(parts) {
    var total = 0;
    for (var i = 0; i < parts.length; i += 1) total += parts[i].length;
    var out = new Uint8Array(total);
    var off = 0;
    for (var j = 0; j < parts.length; j += 1) {
      out.set(parts[j], off);
      off += parts[j].length;
    }
    return out;
  }

  function toHex(bytes) {
    var hex = "";
    for (var i = 0; i < bytes.length; i += 1) {
      hex += bytes[i].toString(16).padStart(2, "0");
    }
    return hex;
  }

  function toB64(bytes) {
    if (typeof Buffer !== "undefined") return Buffer.from(bytes).toString("base64");
    var bin = "";
    for (var i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }

  function fromB64(str) {
    if (typeof str !== "string" || !str.length) throw new Error("blind_invalid_b64");
    if (typeof Buffer !== "undefined") return new Uint8Array(Buffer.from(str, "base64"));
    var bin = atob(str);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
    return out;
  }

  function ctEqual(a, b) {
    if (!a || !b || a.length !== b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i += 1) diff |= (a[i] ^ b[i]);
    return diff === 0;
  }

  function randomBytes(n) {
    var out = new Uint8Array(n);
    globalThis.crypto.getRandomValues(out);
    return out;
  }

  async function sha256(data) {
    return new Uint8Array(await getSubtle().digest("SHA-256", toU8(data)));
  }

  async function hmacSha256(keyBytes, msgBytes) {
    var subtle = getSubtle();
    var k = await subtle.importKey("raw", toU8(keyBytes), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    return new Uint8Array(await subtle.sign("HMAC", k, toU8(msgBytes)));
  }

  async function hkdfSha256(ikm, salt, info, length) {
    var s = salt && salt.length ? toU8(salt) : new Uint8Array(32);
    var prk = await hmacSha256(s, toU8(ikm));
    var infoB = toU8(info);
    var out = new Uint8Array(length);
    var prev = new Uint8Array(0);
    var off = 0;
    var ctr = 1;
    while (off < length) {
      prev = await hmacSha256(prk, concatU8([prev, infoB, new Uint8Array([ctr])]));
      var take = Math.min(prev.length, length - off);
      out.set(prev.subarray(0, take), off);
      off += take;
      ctr += 1;
    }
    return out;
  }

  async function sha256CtrXor(encKey, nonce, data) {
    var out = new Uint8Array(data.length);
    var ctrBuf = new Uint8Array(4);
    var dv = new DataView(ctrBuf.buffer);
    var ctr = 0;
    for (var off = 0; off < data.length; off += 32) {
      dv.setUint32(0, ctr >>> 0, false);
      var ks = await sha256(concatU8([encKey, nonce, ctrBuf]));
      var end = Math.min(data.length, off + 32);
      for (var i = off; i < end; i += 1) out[i] = data[i] ^ ks[i - off];
      ctr += 1;
    }
    return out;
  }

  function packAgqlE2ee(origLen, body) {
    var frame = new Uint8Array(AGQL_HDR_LEN + body.length);
    frame[0] = 0x41; frame[1] = 0x47; frame[2] = 0x51; frame[3] = 0x4c;
    frame[4] = 1; frame[5] = CODEC_E2EE_SEALED; frame[6] = 0;
    new DataView(frame.buffer).setUint32(7, origLen >>> 0, true);
    frame.set(body, AGQL_HDR_LEN);
    return frame;
  }

  function unpackAgqlE2ee(wire, akasha) {
    if (akasha && typeof akasha.decodeAgqlFrame === "function") {
      var decFrame = akasha.decodeAgqlFrame(wire);
      if (decFrame.codec !== CODEC_E2EE_SEALED) throw new Error("blind_not_e2ee_frame");
      return decFrame;
    }
    var u8 = toU8(wire);
    if (u8.length < AGQL_HDR_LEN || u8[0] !== 0x41 || u8[1] !== 0x47 || u8[2] !== 0x51 || u8[3] !== 0x4c) {
      throw new Error("blind_bad_agql_magic");
    }
    if (u8[4] !== 1 || u8[5] !== CODEC_E2EE_SEALED) throw new Error("blind_not_e2ee_frame");
    var origLen = new DataView(u8.buffer, u8.byteOffset, u8.byteLength).getUint32(7, true);
    return { codec: u8[5], flags: u8[6], origLen: origLen, payload: u8.subarray(AGQL_HDR_LEN) };
  }

  function validatePublicJwk(jwk) {
    if (!jwk || typeof jwk !== "object") throw new Error("blind_invalid_jwk");
    if (Object.prototype.hasOwnProperty.call(jwk, "d")) throw new Error("blind_private_jwk_rejected");
    if (jwk.kty !== "EC" || jwk.crv !== "P-256" || typeof jwk.x !== "string" || typeof jwk.y !== "string") {
      throw new Error("blind_invalid_jwk_curve");
    }
    return { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y };
  }

  function jwkThumbprint(jwk) {
    var pub = validatePublicJwk(jwk);
    return pub.x + "." + pub.y;
  }

  function u16le(n) {
    var b = new Uint8Array(2);
    new DataView(b.buffer).setUint16(0, n & 0xffff, true);
    return b;
  }

  function validatePointer(pointer) {
    if (typeof pointer !== "string" || !pointer.length || pointer.charCodeAt(0) !== 47 || pointer.length > 256) {
      throw new Error("blind_invalid_json_pointer");
    }
    return enc.encode(pointer);
  }

  async function deriveVaultKeys(secretInput, namespace) {
    var ns = String(namespace || "default");
    var ikm = toU8(secretInput);
    var salt = enc.encode("MAAT-BLIND-VAULT-V1:" + ns);
    var okm = await hkdfSha256(ikm, salt, enc.encode("MAAT-BLIND-KEYS-V1"), 128);
    var aesKey = await getSubtle().importKey("raw", okm.subarray(0, 32), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
    return Object.freeze({
      namespace: ns,
      aesKey: aesKey,
      tokKey: okm.subarray(32, 64),
      pathKey: okm.subarray(64, 96),
      docIdKey: okm.subarray(96, 128)
    });
  }

  async function derivePathTokenHex(pathKey, pointer) {
    var pBytes = validatePointer(pointer);
    var msg = concatU8([enc.encode(BJNB_PATH_PREFIX), u16le(pBytes.length), pBytes]);
    return toHex(await hmacSha256(pathKey, msg));
  }

  async function deriveContainmentTokenHex(tokKey, pointer, val, isArrayElem) {
    var pBytes = validatePointer(pointer);
    var tag = TOK_TYPE_STR;
    var valBytes;
    if (val === null || val === undefined) {
      tag = TOK_TYPE_NULL;
      valBytes = new Uint8Array(0);
    } else if (typeof val === "boolean") {
      tag = TOK_TYPE_BOOL;
      valBytes = new Uint8Array([val ? 1 : 0]);
    } else if (typeof val === "number") {
      if (Number.isInteger(val)) {
        tag = TOK_TYPE_INT64;
        valBytes = new Uint8Array(8);
        new DataView(valBytes.buffer).setBigInt64(0, BigInt(val), true);
      } else {
        tag = TOK_TYPE_FLOAT64;
        valBytes = new Uint8Array(8);
        new DataView(valBytes.buffer).setFloat64(0, val === 0 ? 0 : val, true);
      }
    } else {
      tag = TOK_TYPE_STR;
      valBytes = enc.encode(String(val));
    }
    if (isArrayElem) tag |= TOK_FLAG_ARRAY;
    var msg = concatU8([enc.encode(BJNB_TOK_PREFIX), u16le(pBytes.length), pBytes, new Uint8Array([0, tag]), valBytes]);
    return toHex(await hmacSha256(tokKey, msg));
  }

  function tokenizeTerms(text, maxTerms) {
    var raw = String(text || "").toLowerCase().match(/[a-z0-9][a-z0-9_-]{1,31}/g) || [];
    var seen = {};
    var out = [];
    var cap = maxTerms || 28;
    for (var i = 0; i < raw.length && out.length < cap; i += 1) {
      var w = raw[i];
      if (STOPWORDS[w] || seen[w]) continue;
      seen[w] = 1;
      out.push(w);
    }
    return out;
  }

  async function shredBlindTerms(text, tokKey, maxTerms) {
    var terms = tokenizeTerms(text, maxTerms || 28);
    var toks = [];
    for (var i = 0; i < terms.length; i += 1) {
      toks.push(await deriveContainmentTokenHex(tokKey, "/terms", terms[i], true));
    }
    toks.sort();
    return toks;
  }

  async function deriveDocIdTokenHex(docIdKey, table, docId) {
    return toHex(await hmacSha256(docIdKey, enc.encode("MAAT-ZK-DOCID-V1|" + String(table) + "|" + String(docId))));
  }

  async function sealZeroKeyDoc(vaultKeys, table, docId, docObj, extraTerms, akasha) {
    var tbl = String(table || "personal_kb");
    var docIdTok = await deriveDocIdTokenHex(vaultKeys.docIdKey, tbl, docId);
    var versionTsNs = Date.now() * 1000000;
    var aad = enc.encode(ZK_DOC_AAD_PREFIX + tbl + "|" + docIdTok + "|" + String(versionTsNs));
    var plain = enc.encode(JSON.stringify(docObj));
    var wire;
    if (akasha && typeof akasha.sealEnvelope === "function") {
      wire = (await akasha.sealEnvelope(plain, vaultKeys.aesKey, aad)).wire;
    } else {
      var iv = randomBytes(GCM_IV_BYTES);
      var ct = new Uint8Array(await getSubtle().encrypt({ name: "AES-GCM", iv: iv, additionalData: aad }, vaultKeys.aesKey, plain));
      wire = packAgqlE2ee(plain.length, concatU8([iv, ct]));
    }
    var termSrc = [docObj && docObj.title, docObj && docObj.content, Array.isArray(docObj && docObj.tags) ? docObj.tags.join(" ") : "", extraTerms || ""].join(" ");
    var tokSlots = await shredBlindTerms(termSrc, vaultKeys.tokKey, 32);
    return {
      table: tbl,
      doc_id_tok_hex: docIdTok,
      version_ts_ns: versionTsNs,
      tok_slots_hex: tokSlots,
      sealed_blob_b64: toB64(wire)
    };
  }

  async function unsealZeroKeyDoc(vaultKeys, table, rec, akasha) {
    var tbl = String(table || (rec && rec.table) || "personal_kb");
    var aad = enc.encode(ZK_DOC_AAD_PREFIX + tbl + "|" + String(rec.doc_id_tok_hex) + "|" + String(rec.version_ts_ns));
    var wire = fromB64(rec.sealed_blob_b64);
    var plainBytes;
    if (akasha && typeof akasha.unsealEnvelope === "function") {
      try {
        plainBytes = (await akasha.unsealEnvelope(wire, vaultKeys.aesKey, aad)).payload;
      } catch (_err) {
        var fFallback = unpackAgqlE2ee(wire, null);
        var ivF = fFallback.payload.subarray(0, GCM_IV_BYTES);
        var ctF = fFallback.payload.subarray(GCM_IV_BYTES);
        plainBytes = new Uint8Array(await getSubtle().decrypt({ name: "AES-GCM", iv: ivF, additionalData: aad }, vaultKeys.aesKey, ctF));
      }
    } else {
      var fr = unpackAgqlE2ee(wire, null);
      var iv = fr.payload.subarray(0, GCM_IV_BYTES);
      var ct = fr.payload.subarray(GCM_IV_BYTES);
      plainBytes = new Uint8Array(await getSubtle().decrypt({ name: "AES-GCM", iv: iv, additionalData: aad }, vaultKeys.aesKey, ct));
    }
    return JSON.parse(dec.decode(plainBytes));
  }

  function createBlindClient(akasha, opts) {
    var cfg = opts || {};
    var ak = akasha || (root && root.Maat && root.Maat.akasha) || (root && root.Akasha) || null;
    var baseUrl = String(cfg.url || "").replace(/\/+$/, "");
    var pubkeyPath = cfg.pubkeyPath || "/pubkey";
    var queryPath = cfg.queryPath || "/query";
    var credentials = cfg.credentials || "same-origin";
    var cachedPub = null;
    var vaultPromise = null;

    function resolveFetch() {
      if (typeof cfg.fetch === "function") return cfg.fetch;
      if (typeof globalThis.fetch === "function") return globalThis.fetch;
      throw new Error("blind_fetch_unavailable");
    }

    async function resolveHeaders(extra, bodyStr, pathSuffix) {
      var hdrs = { "Content-Type": "application/json", Accept: "application/json" };
      if (cfg.token) hdrs.Authorization = "Bearer " + String(cfg.token);
      var src = typeof cfg.headers === "function" ? await cfg.headers(bodyStr, pathSuffix) : cfg.headers;
      if (src && typeof src === "object") {
        Object.keys(src).forEach(function (k) { hdrs[k] = src[k]; });
      }
      if (extra && typeof extra === "object") {
        Object.keys(extra).forEach(function (k) { hdrs[k] = extra[k]; });
      }
      return hdrs;
    }

    async function resolveVaultKeys() {
      if (cfg.vaultKeys) return cfg.vaultKeys;
      if (!cfg.vaultSecret) return null;
      if (!vaultPromise) vaultPromise = deriveVaultKeys(cfg.vaultSecret, cfg.vaultNamespace || "default");
      return vaultPromise;
    }

    async function fetchPubkey(force) {
      if (cachedPub && !force) return cachedPub;
      var fetchFn = resolveFetch();
      var hdrs = await resolveHeaders(null, "", pubkeyPath);
      var resp = await fetchFn(baseUrl + pubkeyPath, { method: "GET", headers: hdrs, credentials: credentials });
      var data = await resp.json();
      if (!resp.ok || !data || !data.server_ecdh_jwk || !data.key_id) {
        throw new Error((data && data.error) ? String(data.error) : ("blind_pubkey_http_" + resp.status));
      }
      cachedPub = {
        keyId: String(data.key_id),
        serverJwk: validatePublicJwk(data.server_ecdh_jwk),
        protocol: String(data.protocol || PROTOCOL)
      };
      return cachedPub;
    }

    async function sealRequest(queryObj, pubInfo) {
      var subtle = getSubtle();
      var srvKey = await subtle.importKey("jwk", pubInfo.serverJwk, { name: "ECDH", namedCurve: "P-256" }, false, []);
      var eph = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
      var rawPub = await subtle.exportKey("jwk", eph.publicKey);
      var clientPubJwk = validatePublicJwk(rawPub);
      var clientThumb = jwkThumbprint(clientPubJwk);
      var sharedX = new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: srvKey }, eph.privateKey, 256));
      var nonceReq = randomBytes(NONCE_BYTES);
      var okm = await hkdfSha256(sharedX, nonceReq, enc.encode(REQ_HKDF_PREFIX + pubInfo.keyId), 64);
      var pt = enc.encode(JSON.stringify(queryObj));
      var ct = await sha256CtrXor(okm.subarray(0, 32), nonceReq, pt);
      var aadReq = enc.encode(PROTOCOL + "|REQ|" + pubInfo.keyId + "|" + clientThumb);
      var tag = await hmacSha256(okm.subarray(32, 64), concatU8([nonceReq, aadReq, ct]));
      var frame = packAgqlE2ee(pt.length, concatU8([nonceReq, ct, tag]));
      return {
        wireBody: {
          protocol: PROTOCOL,
          alg: ALG,
          key_id: pubInfo.keyId,
          client_pub_jwk: clientPubJwk,
          nonce_req_b64: toB64(nonceReq),
          envelope_b64: toB64(frame)
        },
        state: { keyId: pubInfo.keyId, sharedX: sharedX, nonceReq: nonceReq, clientThumb: clientThumb }
      };
    }

    async function unsealResponse(wireResp, st) {
      if (!wireResp || wireResp.protocol !== PROTOCOL || wireResp.key_id !== st.keyId) {
        throw new Error("blind_response_protocol_mismatch");
      }
      var nonceRes = fromB64(wireResp.nonce_res_b64);
      var frameBytes = fromB64(wireResp.response_envelope_b64);
      if (nonceRes.length !== NONCE_BYTES) throw new Error("blind_bad_response_nonce");
      var expReceipt = toHex(await sha256(concatU8([enc.encode(RECEIPT_PREFIX + st.keyId), st.nonceReq, nonceRes, frameBytes])));
      if (!ctEqual(enc.encode(expReceipt), enc.encode(String(wireResp.receipt_sha256 || "")))) {
        throw new Error("blind_receipt_mismatch");
      }
      var fr = unpackAgqlE2ee(frameBytes, ak);
      if (fr.payload.length < NONCE_BYTES + TAG_BYTES) throw new Error("blind_truncated_response");
      var frameNonce = fr.payload.subarray(0, NONCE_BYTES);
      if (!ctEqual(frameNonce, nonceRes)) throw new Error("blind_nonce_mismatch");
      var ct = fr.payload.subarray(NONCE_BYTES, fr.payload.length - TAG_BYTES);
      var tag = fr.payload.subarray(fr.payload.length - TAG_BYTES);
      var okm = await hkdfSha256(st.sharedX, concatU8([st.nonceReq, nonceRes]), enc.encode(RES_HKDF_PREFIX + st.keyId), 64);
      var aadRes = enc.encode(PROTOCOL + "|RES|" + st.keyId + "|" + st.clientThumb);
      var expTag = await hmacSha256(okm.subarray(32, 64), concatU8([nonceRes, aadRes, ct]));
      if (!ctEqual(expTag, tag)) throw new Error("mac_verification_failed");
      var plain = await sha256CtrXor(okm.subarray(0, 32), nonceRes, ct);
      if (plain.length !== fr.origLen) throw new Error("blind_plain_len_mismatch");
      var out = JSON.parse(dec.decode(plain));
      if (out && typeof out === "object") {
        out._blind = { protocol: PROTOCOL, alg: ALG, key_id: st.keyId, receipt_sha256: expReceipt };
      }
      return out;
    }

    async function query(queryObj, extraHeaders) {
      var fetchFn = resolveFetch();
      for (var attempt = 0; attempt < 2; attempt += 1) {
        var pubInfo = await fetchPubkey(attempt > 0);
        var sealed = await sealRequest(queryObj, pubInfo);
        var bodyStr = JSON.stringify(sealed.wireBody);
        var hdrs = await resolveHeaders(extraHeaders, bodyStr, queryPath);
        var resp = await fetchFn(baseUrl + queryPath, {
          method: "POST",
          headers: hdrs,
          credentials: credentials,
          body: bodyStr
        });
        var data = await resp.json();
        if (resp.status === 409 && attempt === 0 && data && data.error === "key_id_rotated") {
          cachedPub = null;
          continue;
        }
        if (!resp.ok) {
          throw new Error((data && data.error) ? String(data.error) : ("blind_query_http_" + resp.status));
        }
        return unsealResponse(data, sealed.state);
      }
      throw new Error("blind_query_retry_exhausted");
    }

    async function upsertZeroKeyDoc(table, docId, docObj, extraTerms) {
      var vk = await resolveVaultKeys();
      if (!vk) throw new Error("blind_vault_secret_required");
      var sealedDoc = await sealZeroKeyDoc(vk, table, docId, docObj, extraTerms, ak);
      return query(Object.assign({ op: "BLIND_JSONB_UPSERT" }, sealedDoc));
    }

    async function containsZeroKeyDocs(table, queryTextOrTerms) {
      var vk = await resolveVaultKeys();
      if (!vk) throw new Error("blind_vault_secret_required");
      var text = Array.isArray(queryTextOrTerms) ? queryTextOrTerms.join(" ") : String(queryTextOrTerms || "");
      var toks = await shredBlindTerms(text, vk.tokKey, 16);
      if (!toks.length) return { ok: true, docs: [], matched_count: 0 };
      var res = await query({ op: "BLIND_JSONB_CONTAINS", table: String(table || "personal_kb"), contains_tokens_hex: toks });
      var outDocs = [];
      var rawDocs = Array.isArray(res && res.docs) ? res.docs : [];
      for (var i = 0; i < rawDocs.length; i += 1) {
        var decObj = await unsealZeroKeyDoc(vk, table, rawDocs[i], ak);
        outDocs.push(Object.assign({ doc_id_tok_hex: rawDocs[i].doc_id_tok_hex, version_ts_ns: rawDocs[i].version_ts_ns, zero_key: true }, decObj));
      }
      return { ok: true, docs: outDocs, matched_count: outDocs.length, _blind: res._blind };
    }

    async function listZeroKeyDocs(table) {
      var vk = await resolveVaultKeys();
      if (!vk) throw new Error("blind_vault_secret_required");
      var res = await query({ op: "BLIND_JSONB_LIST", table: String(table || "personal_kb") });
      var outDocs = [];
      var rawDocs = Array.isArray(res && res.docs) ? res.docs : [];
      for (var i = 0; i < rawDocs.length; i += 1) {
        try {
          var decObj = await unsealZeroKeyDoc(vk, table, rawDocs[i], ak);
          outDocs.push(Object.assign({ doc_id_tok_hex: rawDocs[i].doc_id_tok_hex, version_ts_ns: rawDocs[i].version_ts_ns, zero_key: true }, decObj));
        } catch (_locked) {
          outDocs.push({ doc_id_tok_hex: rawDocs[i].doc_id_tok_hex, version_ts_ns: rawDocs[i].version_ts_ns, zero_key: true, locked: true, title: "Encrypted Document (Key Locked)" });
        }
      }
      return { ok: true, docs: outDocs, _blind: res._blind };
    }

    async function deleteZeroKeyDoc(table, docIdTokHex) {
      return query({ op: "BLIND_JSONB_DELETE", table: String(table || "personal_kb"), doc_id_tok_hex: String(docIdTokHex) });
    }

    async function askEncrypted(prompt, askOpts) {
      var ao = askOpts || {};
      var vk = await resolveVaultKeys();
      var blindToks = vk ? await shredBlindTerms(prompt, vk.tokKey, 16) : [];
      var res = await query({
        op: ao.op || "BLIND_AGENT_ASK",
        table: ao.table || "personal_kb",
        prompt: String(prompt || ""),
        mode: ao.mode || "auto",
        thread_id: ao.thread_id || "",
        blind_tokens_hex: blindToks,
        extra: ao.extra || null
      }, ao.headers);
      if (vk && Array.isArray(res && res.blind_kb_blobs) && res.blind_kb_blobs.length) {
        var decrypted = [];
        for (var i = 0; i < res.blind_kb_blobs.length; i += 1) {
          try {
            var decDoc = await unsealZeroKeyDoc(vk, ao.table || "personal_kb", res.blind_kb_blobs[i], ak);
            decrypted.push(decDoc);
          } catch (_e) {}
        }
        res.decrypted_blind_kb = decrypted;
      }
      return res;
    }

    return Object.freeze({
      PROTOCOL: PROTOCOL,
      ALG: ALG,
      fetchPubkey: fetchPubkey,
      sealRequest: sealRequest,
      unsealResponse: unsealResponse,
      query: query,
      blindSql: function (op, table, params, extraHeaders) {
        return query(Object.assign({ op: String(op), table: String(table || "") }, params || {}), extraHeaders);
      },
      upsertZeroKeyDoc: upsertZeroKeyDoc,
      containsZeroKeyDocs: containsZeroKeyDocs,
      listZeroKeyDocs: listZeroKeyDocs,
      deleteZeroKeyDoc: deleteZeroKeyDoc,
      askEncrypted: askEncrypted
    });
  }

  var api = Object.freeze({
    PROTOCOL: PROTOCOL,
    ALG: ALG,
    createBlindClient: createBlindClient,
    deriveVaultKeys: deriveVaultKeys,
    deriveContainmentTokenHex: deriveContainmentTokenHex,
    derivePathTokenHex: derivePathTokenHex,
    shredBlindTerms: shredBlindTerms,
    sealZeroKeyDoc: sealZeroKeyDoc,
    unsealZeroKeyDoc: unsealZeroKeyDoc,
    jwkThumbprint: jwkThumbprint,
    hkdfSha256: hkdfSha256,
    sha256CtrXor: sha256CtrXor,
    packAgqlE2ee: packAgqlE2ee,
    unpackAgqlE2ee: unpackAgqlE2ee
  });

  if (root && root.Maat) {
    if (root.Maat.akasha && !Object.isFrozen(root.Maat.akasha)) root.Maat.akasha.blind = api;
    root.Maat.blind = api;
  }
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  } else if (root) {
    root.MaatAkashaBlind = api;
  }
})(typeof window !== "undefined" ? window : globalThis);
