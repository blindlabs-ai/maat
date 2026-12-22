// Maat Akasha: Zero-Dep Elm + HTMX + Pub-Sub GraphQL + Sidecars
// + IP-Safe Classical AGQL Codec + zero-rans WASM + AES-256-GCM E2EE.
// Pure 7-bit ASCII, Safe-DOM only (0 unsafe sinks, 0 external deps).
(function (root) {
  "use strict";

  var AGQL_MAGIC_0 = 0x41;
  var AGQL_MAGIC_1 = 0x47;
  var AGQL_MAGIC_2 = 0x51;
  var AGQL_MAGIC_3 = 0x4c;
  var AGQL_VERSION_V1 = 1;
  var AGQL_HEADER_BYTES = 11;
  var RLE_ESCAPE_TAG = 0xff;
  var RLE_MIN_RUN = 4;
  var RLE_MAX_RUN = 255;
  var MAX_DECODED_BYTES = 4 * 1024 * 1024;
  var ZRANS_MIN_BYTES = 64;
  var ZRANS_HEADROOM = 65536;
  var GCM_IV_BYTES = 12;
  var GCM_MIN_ENV_BYTES = 28;
  var MAX_HISTORY_LEN = 256;
  var AKASHA_BUS_NAME = "maat-akasha";
  var ZRANS_WASM_URL = "/cdn/zero_rans_bytes.wasm";
  var ZRANS_FALLBACK_URL = "/shared/mesh/v1/zero_rans_bytes.wasm?v=1";
  var PINNED_ZRANS_WASM_SHA256 = "4b9b2867913169c7040402ceab01288ae2322f21a0c7517cb1cda42eacce5e2c";
  var zransConfig = {
    enabled: true,
    url: ZRANS_WASM_URL,
    fallbackUrl: ZRANS_FALLBACK_URL,
    bytes: null,
    expectedSha256: PINNED_ZRANS_WASM_SHA256
  };
  var zransLoaded = false;

  var CODEC_PLAIN_UTF8 = 0;
  var CODEC_DICT_RLE_V1 = 1;
  var CODEC_ZRANS_WRAPPED = 2;
  var CODEC_E2EE_SEALED = 3;

  var ATTR_QUERY = "data-akasha-query";
  var ATTR_MUT = "data-akasha-mut";
  var ATTR_SUB = "data-akasha-sub";
  var ATTR_BIND = "data-akasha-bind";
  var ATTR_MSG = "data-akasha-msg";

  var CodecTag = Object.freeze({
    PlainUtf8: CODEC_PLAIN_UTF8,
    DictRleV1: CODEC_DICT_RLE_V1,
    ZransWrapped: CODEC_ZRANS_WRAPPED,
    E2eeSealed: CODEC_E2EE_SEALED
  });

  var enc = new TextEncoder();
  var dec = new TextDecoder();
  var zransPromise = null;

  function toU8(data) {
    if (data instanceof Uint8Array) return data;
    if (typeof data === "string") return enc.encode(data);
    return new Uint8Array(data);
  }

  // --- 1. Classical IP-Safe Optimal Wire Codec (byte-exact with Rust AGQL & C11 ABI) ---

  function rleEncode(input) {
    var out = [];
    var i = 0;
    while (i < input.length) {
      var b = input[i];
      var run = 1;
      while (i + run < input.length && input[i + run] === b && run < RLE_MAX_RUN) {
        run += 1;
      }
      if (run >= RLE_MIN_RUN || b === RLE_ESCAPE_TAG) {
        out.push(RLE_ESCAPE_TAG, run, b);
      } else {
        for (var k = 0; k < run; k += 1) out.push(b);
      }
      i += run;
    }
    return new Uint8Array(out);
  }

  function rleDecode(input, expectedLen) {
    if (expectedLen > MAX_DECODED_BYTES) throw new Error("agql_decoded_len_exceeds_max");
    var out = new Uint8Array(expectedLen);
    var i = 0;
    var o = 0;
    while (i < input.length) {
      var b = input[i];
      if (b === RLE_ESCAPE_TAG) {
        if (i + 2 >= input.length) throw new Error("agql_truncated_rle");
        var count = input[i + 1];
        var val = input[i + 2];
        if (count === 0 || o + count > expectedLen) throw new Error("agql_invalid_rle_run");
        out.fill(val, o, o + count);
        o += count;
        i += 3;
      } else {
        if (o >= expectedLen) throw new Error("agql_rle_overflow");
        out[o] = b;
        o += 1;
        i += 1;
      }
    }
    if (o !== expectedLen) throw new Error("agql_len_mismatch");
    return out;
  }

  function packAgqlFrame(codecTag, flags, origLen, bodyBytes) {
    var body = toU8(bodyBytes);
    var frame = new Uint8Array(AGQL_HEADER_BYTES + body.length);
    frame[0] = AGQL_MAGIC_0;
    frame[1] = AGQL_MAGIC_1;
    frame[2] = AGQL_MAGIC_2;
    frame[3] = AGQL_MAGIC_3;
    frame[4] = AGQL_VERSION_V1;
    frame[5] = codecTag & 0xff;
    frame[6] = flags & 0xff;
    new DataView(frame.buffer).setUint32(7, origLen >>> 0, true);
    frame.set(body, AGQL_HEADER_BYTES);
    return frame;
  }

  function encodeAgqlOptimal(payload, flags) {
    var fl = flags || 0;
    var raw = toU8(payload);
    if (raw.length > MAX_DECODED_BYTES) throw new Error("agql_payload_too_large");
    var comp = rleEncode(raw);
    if (comp.length < raw.length) {
      return packAgqlFrame(CODEC_DICT_RLE_V1, fl, raw.length, comp);
    }
    return packAgqlFrame(CODEC_PLAIN_UTF8, fl, raw.length, raw);
  }

  function decodeAgqlFrame(wire) {
    var u8 = toU8(wire);
    if (u8.length < AGQL_HEADER_BYTES) throw new Error("agql_short_header");
    if (u8[0] !== AGQL_MAGIC_0 || u8[1] !== AGQL_MAGIC_1 ||
        u8[2] !== AGQL_MAGIC_2 || u8[3] !== AGQL_MAGIC_3) {
      throw new Error("agql_bad_magic");
    }
    if (u8[4] !== AGQL_VERSION_V1) throw new Error("agql_bad_version");
    var codec = u8[5];
    var flags = u8[6];
    var origLen = new DataView(u8.buffer, u8.byteOffset, u8.byteLength).getUint32(7, true);
    if (origLen > MAX_DECODED_BYTES) throw new Error("agql_orig_len_too_large");
    var body = u8.subarray(AGQL_HEADER_BYTES);
    if (codec === CODEC_PLAIN_UTF8) {
      if (body.length !== origLen) throw new Error("agql_plain_len_mismatch");
      return { codec: codec, flags: flags, origLen: origLen, payload: body.slice() };
    }
    if (codec === CODEC_DICT_RLE_V1) {
      return { codec: codec, flags: flags, origLen: origLen, payload: rleDecode(body, origLen) };
    }
    if (codec === CODEC_ZRANS_WRAPPED || codec === CODEC_E2EE_SEALED) {
      return { codec: codec, flags: flags, origLen: origLen, payload: body.slice() };
    }
    throw new Error("agql_unknown_codec");
  }

  // --- 2. Optional zero-rans WASM Layer (CSP-safe additive compression) ---

  function configureZrans(opts) {
    var cfg = opts || {};
    if (typeof cfg.enabled === "boolean") zransConfig.enabled = cfg.enabled;
    if (typeof cfg.url === "string" && cfg.url.trim()) zransConfig.url = cfg.url.trim();
    if (typeof cfg.fallbackUrl === "string") zransConfig.fallbackUrl = cfg.fallbackUrl.trim();
    if (cfg.bytes !== undefined) zransConfig.bytes = cfg.bytes ? toU8(cfg.bytes) : null;
    if (typeof cfg.expectedSha256 === "string" && cfg.expectedSha256.trim()) {
      zransConfig.expectedSha256 = cfg.expectedSha256.trim().toLowerCase();
    }
    zransPromise = null;
    zransLoaded = false;
    return getZransStatus();
  }

  function getZransStatus() {
    return Object.freeze({
      enabled: Boolean(zransConfig.enabled),
      loaded: Boolean(zransLoaded),
      url: zransConfig.url,
      expectedSha256: zransConfig.expectedSha256
    });
  }

  async function verifyZransSha256(rawBytes) {
    var expected = zransConfig.expectedSha256;
    if (!expected) return false;
    var subtle = typeof crypto !== "undefined" && crypto.subtle ? crypto.subtle : null;
    if (!subtle) return false;
    var u8 = toU8(rawBytes);
    var dig = new Uint8Array(await subtle.digest("SHA-256", u8));
    var hex = "";
    for (var i = 0; i < dig.length; i++) hex += dig[i].toString(16).padStart(2, "0");
    if (hex.length !== expected.length) return false;
    var diff = 0;
    for (var j = 0; j < hex.length; j++) diff |= hex.charCodeAt(j) ^ expected.charCodeAt(j);
    return diff === 0;
  }

  async function instantiateZransFromUrl(url) {
    if (!url || typeof fetch === "undefined") return null;
    try {
      var resp = await fetch(url, { credentials: "same-origin" });
      if (!resp.ok) return null;
      var buf = new Uint8Array(await resp.arrayBuffer());
      if (!(await verifyZransSha256(buf))) return null;
      var inst = (await WebAssembly.instantiate(buf, {})).instance;
      var ver = inst && inst.exports && typeof inst.exports.zrb_version === "function" ? inst.exports.zrb_version() : 0;
      return ver >= 1 && ver <= 4 ? inst.exports : null;
    } catch (_e2) {
      return null;
    }
  }

  function loadZransExports() {
    if (!zransConfig.enabled) return Promise.resolve(null);
    if (!zransConfig.bytes && root && root.BlindZrans && typeof root.BlindZrans.ready === "function") {
      return root.BlindZrans.ready().then(function (ex) {
        if (ex) zransLoaded = true;
        return ex;
      });
    }
    if (!zransPromise) {
      zransPromise = (async function () {
        if (typeof WebAssembly === "undefined") return null;
        if (zransConfig.bytes) {
          try {
            if (!(await verifyZransSha256(zransConfig.bytes))) return null;
            var instB = (await WebAssembly.instantiate(zransConfig.bytes, {})).instance;
            var verB = instB && instB.exports && typeof instB.exports.zrb_version === "function" ? instB.exports.zrb_version() : 0;
            var exB = verB >= 1 && verB <= 4 ? instB.exports : null;
            if (exB) zransLoaded = true;
            return exB;
          } catch (_eb) {
            return null;
          }
        }
        var ex = await instantiateZransFromUrl(zransConfig.url);
        if (!ex && zransConfig.fallbackUrl && zransConfig.fallbackUrl !== zransConfig.url) {
          ex = await instantiateZransFromUrl(zransConfig.fallbackUrl);
        }
        if (ex) zransLoaded = true;
        return ex;
      })();
    }
    return zransPromise;
  }

  async function loadZrans(opts) {
    if (opts && typeof opts === "object") configureZrans(opts);
    var ex = await loadZransExports();
    return Boolean(ex);
  }

  async function compressWithZrans(payload, flags) {
    var fl = flags || 0;
    var classical = encodeAgqlOptimal(payload, fl);
    var ex = await loadZransExports();
    if (!ex || classical.length < ZRANS_MIN_BYTES) {
      return { wire: classical, stage: "agql-classical" };
    }
    var outCap = classical.length + ZRANS_HEADROOM;
    var inPtr = ex.zrb_alloc(classical.length);
    var outPtr = ex.zrb_alloc(outCap);
    if (!inPtr || !outPtr) {
      if (inPtr) ex.zrb_free(inPtr, classical.length);
      if (outPtr) ex.zrb_free(outPtr, outCap);
      return { wire: classical, stage: "agql-classical" };
    }
    try {
      new Uint8Array(ex.memory.buffer, inPtr, classical.length).set(classical);
      var n = typeof ex.zrb_compress_profile === "function"
        ? ex.zrb_compress_profile(inPtr, classical.length, outPtr, outCap, 2)
        : ex.zrb_compress(inPtr, classical.length, outPtr, outCap);
      if (n > 0 && n + AGQL_HEADER_BYTES < classical.length) {
        var comp = new Uint8Array(ex.memory.buffer, outPtr, n).slice();
        return {
          wire: packAgqlFrame(CODEC_ZRANS_WRAPPED, fl, classical.length, comp),
          stage: "agql+zero-rans-wasm"
        };
      }
      return { wire: classical, stage: "agql-classical" };
    } finally {
      ex.zrb_free(inPtr, classical.length);
      ex.zrb_free(outPtr, outCap);
    }
  }

  async function decompressWithZrans(wire) {
    var outer = decodeAgqlFrame(wire);
    if (outer.codec !== CODEC_ZRANS_WRAPPED) return outer;
    var ex = await loadZransExports();
    if (!ex) throw new Error("zero_rans_wasm_unavailable");
    var inPtr = ex.zrb_alloc(outer.payload.length);
    var outPtr = ex.zrb_alloc(outer.origLen);
    if (!inPtr || !outPtr) {
      if (inPtr) ex.zrb_free(inPtr, outer.payload.length);
      if (outPtr) ex.zrb_free(outPtr, outer.origLen);
      throw new Error("zero_rans_oom");
    }
    try {
      new Uint8Array(ex.memory.buffer, inPtr, outer.payload.length).set(outer.payload);
      var n = ex.zrb_decompress(inPtr, outer.payload.length, outPtr, outer.origLen);
      if (n !== outer.origLen) throw new Error("zero_rans_decompress_len_mismatch");
      var inner = new Uint8Array(ex.memory.buffer, outPtr, n).slice();
      return decodeAgqlFrame(inner);
    } finally {
      ex.zrb_free(inPtr, outer.payload.length);
      ex.zrb_free(outPtr, outer.origLen);
    }
  }

  function zransNoncePair(nonceSeed) {
    if (Array.isArray(nonceSeed) || ArrayBuffer.isView(nonceSeed)) {
      return [(nonceSeed[0] || 0) >>> 0, (nonceSeed[1] || 0) >>> 0];
    }
    if (typeof nonceSeed === "number") {
      return [nonceSeed >>> 0, Math.floor(nonceSeed / 4294967296) >>> 0];
    }
    var rnd = new Uint32Array(2);
    if (globalThis.crypto && typeof globalThis.crypto.getRandomValues === "function") {
      globalThis.crypto.getRandomValues(rnd);
    }
    return [rnd[0] >>> 0, rnd[1] >>> 0];
  }

  async function sealSecretAndUntrusted(secret, untrusted, opts) {
    var sec = toU8(secret);
    var untr = toU8(untrusted);
    var ex = await loadZransExports();
    if (!ex || typeof ex.zrb_seal_secret_and_untrusted !== "function") {
      throw new Error("zero_rans_abi_v4_unavailable");
    }
    var o = opts && typeof opts === "object" ? opts : {};
    var pcode = typeof o.profile === "number" ? o.profile : 2;
    var pair = zransNoncePair(o.nonceSeed);
    var totalLen = sec.length + untr.length;
    var outCap = typeof ex.zrb_max_compressed_len === "function"
      ? ex.zrb_max_compressed_len(totalLen) + 128
      : (totalLen + ZRANS_HEADROOM);
    var secPtr = ex.zrb_alloc(sec.length);
    var untrPtr = ex.zrb_alloc(untr.length);
    var outPtr = ex.zrb_alloc(outCap);
    if (!secPtr || !untrPtr || !outPtr) {
      if (secPtr) ex.zrb_free(secPtr, sec.length);
      if (untrPtr) ex.zrb_free(untrPtr, untr.length);
      if (outPtr) ex.zrb_free(outPtr, outCap);
      throw new Error("zero_rans_oom");
    }
    try {
      if (sec.length > 0) new Uint8Array(ex.memory.buffer, secPtr, sec.length).set(sec);
      if (untr.length > 0) new Uint8Array(ex.memory.buffer, untrPtr, untr.length).set(untr);
      var n = ex.zrb_seal_secret_and_untrusted(
        secPtr, sec.length, untrPtr, untr.length, outPtr, outCap, pcode, pair[0], pair[1]
      );
      if (n <= 0) throw new Error("zero_rans_zpe2_seal_failed:" + n);
      return new Uint8Array(ex.memory.buffer, outPtr, n).slice();
    } finally {
      ex.zrb_free(secPtr, sec.length);
      ex.zrb_free(untrPtr, untr.length);
      ex.zrb_free(outPtr, outCap);
    }
  }

  async function openZpe2Pair(wire, maxBytes) {
    var raw = toU8(wire);
    if (raw.length === 0) throw new Error("zero_rans_empty_wire");
    var ex = await loadZransExports();
    if (!ex || typeof ex.zrb_open_zpe2_pair !== "function") {
      throw new Error("zero_rans_abi_v4_unavailable");
    }
    var limit = typeof maxBytes === "number" && maxBytes > 0 ? maxBytes : MAX_DECODED_BYTES;
    var inPtr = ex.zrb_alloc(raw.length);
    if (!inPtr) throw new Error("zero_rans_oom");
    var secOutPtr = 0;
    var untrOutPtr = 0;
    var secLenPtr = 0;
    var totalLen = 0;
    try {
      new Uint8Array(ex.memory.buffer, inPtr, raw.length).set(raw);
      totalLen = ex.zrb_decompressed_len(inPtr, raw.length);
      if (totalLen < 0 || totalLen > limit) throw new Error("zero_rans_invalid_zpe2_header");
      secOutPtr = ex.zrb_alloc(totalLen);
      untrOutPtr = ex.zrb_alloc(totalLen);
      secLenPtr = ex.zrb_alloc(4);
      if (!secOutPtr || !untrOutPtr || !secLenPtr) throw new Error("zero_rans_oom");
      var untrLen = ex.zrb_open_zpe2_pair(
        inPtr, raw.length, secOutPtr, totalLen, untrOutPtr, totalLen, secLenPtr
      );
      if (untrLen < 0) throw new Error("zero_rans_zpe2_open_failed:" + untrLen);
      var secLen = new DataView(ex.memory.buffer, secLenPtr, 4).getUint32(0, true);
      if (secLen + untrLen !== totalLen) throw new Error("zero_rans_zpe2_len_mismatch");
      return {
        secret: new Uint8Array(ex.memory.buffer, secOutPtr, secLen).slice(),
        untrusted: new Uint8Array(ex.memory.buffer, untrOutPtr, untrLen).slice()
      };
    } finally {
      ex.zrb_free(inPtr, raw.length);
      if (secOutPtr) ex.zrb_free(secOutPtr, totalLen);
      if (untrOutPtr) ex.zrb_free(untrOutPtr, totalLen);
      if (secLenPtr) ex.zrb_free(secLenPtr, 4);
    }
  }

  async function setTunnelDomain(domainLo, domainHi) {
    var ex = await loadZransExports();
    if (!ex || typeof ex.zrb_tunnel_set_domain !== "function") {
      throw new Error("zero_rans_abi_v4_unavailable");
    }
    ex.zrb_tunnel_set_domain(domainLo >>> 0, (domainHi || 0) >>> 0);
  }

  async function domainTunnelEncode(domainLo, domainHi, payload) {
    var raw = toU8(payload);
    var ex = await loadZransExports();
    if (!ex || typeof ex.zrb_domain_tunnel_encode !== "function") {
      throw new Error("zero_rans_abi_v4_unavailable");
    }
    var outCap = raw.length + ZRANS_HEADROOM;
    var inPtr = ex.zrb_alloc(raw.length);
    var outPtr = ex.zrb_alloc(outCap);
    if (!inPtr || !outPtr) {
      if (inPtr) ex.zrb_free(inPtr, raw.length);
      if (outPtr) ex.zrb_free(outPtr, outCap);
      throw new Error("zero_rans_oom");
    }
    try {
      if (raw.length > 0) new Uint8Array(ex.memory.buffer, inPtr, raw.length).set(raw);
      var n = ex.zrb_domain_tunnel_encode(domainLo >>> 0, (domainHi || 0) >>> 0, inPtr, raw.length, outPtr, outCap);
      if (n <= 0) throw new Error("zero_rans_domain_tunnel_encode_failed:" + n);
      return new Uint8Array(ex.memory.buffer, outPtr, n).slice();
    } finally {
      ex.zrb_free(inPtr, raw.length);
      ex.zrb_free(outPtr, outCap);
    }
  }

  async function domainTunnelDecode(wire, maxBytes) {
    var raw = toU8(wire);
    if (raw.length === 0) throw new Error("zero_rans_empty_wire");
    var ex = await loadZransExports();
    if (!ex || typeof ex.zrb_domain_tunnel_decode !== "function") {
      throw new Error("zero_rans_abi_v4_unavailable");
    }
    var cap = typeof maxBytes === "number" && maxBytes > 0 ? maxBytes : MAX_DECODED_BYTES;
    var inPtr = ex.zrb_alloc(raw.length);
    var outPtr = ex.zrb_alloc(cap);
    if (!inPtr || !outPtr) {
      if (inPtr) ex.zrb_free(inPtr, raw.length);
      if (outPtr) ex.zrb_free(outPtr, cap);
      throw new Error("zero_rans_oom");
    }
    try {
      new Uint8Array(ex.memory.buffer, inPtr, raw.length).set(raw);
      var n = ex.zrb_domain_tunnel_decode(inPtr, raw.length, outPtr, cap);
      if (n < 0) throw new Error("zero_rans_domain_tunnel_decode_failed:" + n);
      return new Uint8Array(ex.memory.buffer, outPtr, n).slice();
    } finally {
      ex.zrb_free(inPtr, raw.length);
      ex.zrb_free(outPtr, cap);
    }
  }

  async function sealEnvelopeZpe2(secret, untrusted, aesKey, aad, opts) {
    var subtle = globalThis.crypto && globalThis.crypto.subtle;
    if (!subtle) throw new Error("webcrypto_unavailable");
    var zpe2 = await sealSecretAndUntrusted(secret, untrusted, opts);
    var iv = new Uint8Array(GCM_IV_BYTES);
    globalThis.crypto.getRandomValues(iv);
    var alg = aad ? { name: "AES-GCM", iv: iv, additionalData: toU8(aad) } : { name: "AES-GCM", iv: iv };
    var ct = new Uint8Array(await subtle.encrypt(alg, aesKey, zpe2));
    var body = new Uint8Array(GCM_IV_BYTES + ct.length);
    body.set(iv, 0);
    body.set(ct, GCM_IV_BYTES);
    return {
      wire: packAgqlFrame(CODEC_E2EE_SEALED, (opts && opts.flags) || 0, zpe2.length, body),
      stage: "zpe2-crime-shield+aes-256-gcm"
    };
  }

  async function unsealEnvelopeZpe2(wire, aesKey, aad, maxBytes) {
    var subtle = globalThis.crypto && globalThis.crypto.subtle;
    if (!subtle) throw new Error("webcrypto_unavailable");
    var env = decodeAgqlFrame(wire);
    if (env.codec !== CODEC_E2EE_SEALED || env.payload.length < GCM_MIN_ENV_BYTES) {
      throw new Error("agql_not_e2ee_envelope");
    }
    var iv = env.payload.subarray(0, GCM_IV_BYTES);
    var ct = env.payload.subarray(GCM_IV_BYTES);
    var alg = aad ? { name: "AES-GCM", iv: iv, additionalData: toU8(aad) } : { name: "AES-GCM", iv: iv };
    var zpe2 = new Uint8Array(await subtle.decrypt(alg, aesKey, ct));
    return openZpe2Pair(zpe2, maxBytes);
  }

  // --- 3. Compress-Then-Encrypt E2EE Envelope (AES-256-GCM, 0 Server Plaintext) ---

  async function sealEnvelope(payload, aesKey, aad, flags) {
    var subtle = globalThis.crypto && globalThis.crypto.subtle;
    if (!subtle) throw new Error("webcrypto_unavailable");
    var res = await compressWithZrans(payload, flags || 0);
    var iv = new Uint8Array(GCM_IV_BYTES);
    globalThis.crypto.getRandomValues(iv);
    var alg = aad ? { name: "AES-GCM", iv: iv, additionalData: toU8(aad) } : { name: "AES-GCM", iv: iv };
    var ct = new Uint8Array(await subtle.encrypt(alg, aesKey, res.wire));
    var body = new Uint8Array(GCM_IV_BYTES + ct.length);
    body.set(iv, 0);
    body.set(ct, GCM_IV_BYTES);
    return {
      wire: packAgqlFrame(CODEC_E2EE_SEALED, flags || 0, res.wire.length, body),
      stage: res.stage + "+aes-256-gcm"
    };
  }

  async function unsealEnvelope(wire, aesKey, aad) {
    var subtle = globalThis.crypto && globalThis.crypto.subtle;
    if (!subtle) throw new Error("webcrypto_unavailable");
    var env = decodeAgqlFrame(wire);
    if (env.codec !== CODEC_E2EE_SEALED || env.payload.length < GCM_MIN_ENV_BYTES) {
      throw new Error("agql_not_e2ee_envelope");
    }
    var iv = env.payload.subarray(0, GCM_IV_BYTES);
    var ct = env.payload.subarray(GCM_IV_BYTES);
    var alg = aad ? { name: "AES-GCM", iv: iv, additionalData: toU8(aad) } : { name: "AES-GCM", iv: iv };
    var innerWire = new Uint8Array(await subtle.decrypt(alg, aesKey, ct));
    return decompressWithZrans(innerWire);
  }

  // --- 4. Akasha Runtime: Elm Program + HTMX Hypermedia + Pub-Sub GraphQL + Sidecars ---

  function topicMatches(pattern, topic) {
    if (pattern === topic) return true;
    if (pattern.endsWith("*")) return topic.startsWith(pattern.slice(0, -1));
    return false;
  }

  function createAkasha(opts) {
    var cfg = opts || {};
    var endpoint = cfg.endpoint || "/api/v1/graphql";
    var sidecars = new Map();
    var subs = new Map();
    var signals = new Map();
    var bus = null;

    function getBus() {
      if (!bus && typeof BroadcastChannel !== "undefined") {
        try {
          bus = new BroadcastChannel(AKASHA_BUS_NAME);
          if (typeof bus.unref === "function") bus.unref();
          bus.onmessage = function (ev) {
            var m = ev && ev.data;
            if (!m || typeof m !== "object") return;
            if (m.type === "pub" && typeof m.topic === "string") dispatchLocal(m.topic, m.payload, true);
            else if (m.type === "sig" && typeof m.key === "string") setSignal(m.key, m.value, true);
          };
        } catch (e) {
          bus = null;
        }
      }
      return bus;
    }

    function makeEvent(topic, payload, fromBus) {
      var meta = {
        topic: { value: topic, enumerable: true },
        payload: { value: payload, enumerable: true },
        fromBus: { value: Boolean(fromBus), enumerable: true }
      };
      if (payload && typeof payload === "object" && !Array.isArray(payload) && !ArrayBuffer.isView(payload)) {
        return Object.create(payload, meta);
      }
      return Object.defineProperties({}, meta);
    }

    function dispatchLocal(topic, payload, fromBus) {
      var isBus = Boolean(fromBus);
      var ev = makeEvent(topic, payload, isBus);
      subs.forEach(function (listeners, pattern) {
        if (!topicMatches(pattern, topic)) return;
        listeners.forEach(function (entry) {
          if (isBus && entry.local) return;
          try { entry.fn(ev, payload); } catch (e) {}
        });
      });
    }

    function installSidecar(appId, manifest) {
      var m = manifest || {};
      var clean = {
        app_id: String(appId || "maat-app"),
        version: String(m.version || "1.0.0"),
        subscriptions: Array.isArray(m.subscriptions) ? m.subscriptions.map(String) : [],
        queries: m.queries || {},
        e2ee_required: m.e2ee_required === false ? false : true,
        installed_at: Date.now()
      };
      sidecars.set(clean.app_id, clean);
      getBus();
      return clean;
    }

    function subscribe(pattern, handler, opts) {
      var pat = String(pattern);
      var entry = { fn: handler, local: Boolean(opts && opts.local) };
      if (!subs.has(pat)) subs.set(pat, new Set());
      subs.get(pat).add(entry);
      if (!entry.local) getBus();
      return function () {
        var set = subs.get(pat);
        if (set) {
          set.delete(entry);
          if (set.size === 0) subs.delete(pat);
        }
      };
    }

    function publish(topic, payload, opts) {
      var t = String(topic);
      dispatchLocal(t, payload, false);
      if (opts && opts.local) return;
      var b = getBus();
      if (b) b.postMessage({ type: "pub", topic: t, payload: payload });
    }

    function setSignal(key, value, fromBus) {
      var slot = signals.get(key);
      if (!slot) {
        slot = { value: value, listeners: new Set() };
        signals.set(key, slot);
      } else {
        slot.value = value;
      }
      slot.listeners.forEach(function (fn) {
        try { fn(value); } catch (e) {}
      });
      if (!fromBus) {
        var b = getBus();
        if (b) b.postMessage({ type: "sig", key: key, value: value });
      }
    }

    function bindSignal(node, key, fmt) {
      var render = function (val) {
        if (node) node.textContent = fmt ? String(fmt(val)) : String(val === undefined || val === null ? "" : val);
      };
      var slot = signals.get(key);
      if (!slot) {
        slot = { value: undefined, listeners: new Set() };
        signals.set(key, slot);
      }
      slot.listeners.add(render);
      if (slot.value !== undefined) render(slot.value);
      return function () { slot.listeners.delete(render); };
    }

    async function execute(gqlDoc, reqOpts) {
      var o = reqOpts || {};
      var saraswati = o.saraswati || (root && root.Maat && root.Maat.saraswati) || null;
      if (saraswati && o.opName) {
        var op = saraswati.getOp(o.opName);
        if (!op) throw new Error("saraswati_unknown_op:" + o.opName);
        if (op.input && o.input !== undefined) {
          var chk = saraswati.validateModel(op.input, o.input);
          if (!chk.ok) throw new Error("saraswati_invalid_input:" + chk.error);
        }
      }
      var headers = Object.assign(
        { "Content-Type": "text/plain; charset=utf-8", Accept: "application/octet-stream" },
        o.headers || {}
      );
      var resp = await fetch(o.endpoint || endpoint, {
        method: "POST",
        headers: headers,
        credentials: "same-origin",
        body: String(gqlDoc)
      });
      if (!resp.ok) throw new Error("akasha_http_" + resp.status);
      var ctype = (resp.headers.get("content-type") || "").toLowerCase();
      var text = ctype.indexOf("application/octet-stream") >= 0
        ? dec.decode((await decompressWithZrans(new Uint8Array(await resp.arrayBuffer()))).payload)
        : await resp.text();
      var parsed = JSON.parse(text);
      if (Array.isArray(parsed.published_topics)) {
        for (var i = 0; i < parsed.published_topics.length; i += 1) {
          publish(parsed.published_topics[i], parsed.data);
        }
      }
      return parsed;
    }

    // Elm-inspired deterministic Model-Update-View program validated by Saraswati
    function program(spec) {
      var model = typeof spec.init === "function" ? spec.init() : spec.init;
      var saraswati = spec.contract || spec.saraswati || (root && root.Maat && root.Maat.saraswati) || null;
      var history = [];
      var unsubs = [];

      function render() {
        if (typeof spec.view === "function") spec.view(model, dispatch);
      }

      function dispatch(msgName, payload) {
        if (saraswati && typeof saraswati.hasMessage === "function" && !saraswati.hasMessage(msgName)) {
          throw new Error("saraswati_unknown_msg:" + msgName);
        }
        var next = spec.update(model, { type: msgName, payload: payload });
        var cmd = null;
        if (Array.isArray(next)) {
          model = next[0];
          cmd = next[1] || null;
        } else {
          model = next;
        }
        if (history.length >= MAX_HISTORY_LEN) history.shift();
        history.push({ type: msgName, ts: Date.now() });
        render();
        if (typeof cmd === "function") cmd(dispatch);
        return model;
      }

      if (spec.subscriptions && typeof spec.subscriptions === "object") {
        Object.keys(spec.subscriptions).forEach(function (topic) {
          var msgName = spec.subscriptions[topic];
          unsubs.push(subscribe(topic, function (ev) { dispatch(msgName, ev.payload); }));
        });
      }
      render();
      return Object.freeze({
        dispatch: dispatch,
        getModel: function () { return model; },
        getHistory: function () { return history.slice(); },
        destroy: function () {
          while (unsubs.length) unsubs.pop()();
        }
      });
    }

    // HTMX-inspired zero-tooling declarative HTML attribute hydrator (Safe-DOM textContent only)
    function hydrate(container, prog) {
      if (!container || typeof container.querySelectorAll !== "function") return function () {};
      var cleanups = [];

      var bound = container.querySelectorAll("[" + ATTR_BIND + "]");
      for (var i = 0; i < bound.length; i += 1) {
        var elB = bound[i];
        var sigKey = elB.getAttribute(ATTR_BIND);
        if (sigKey) cleanups.push(bindSignal(elB, sigKey));
      }

      var subEls = container.querySelectorAll("[" + ATTR_SUB + "]");
      for (var s = 0; s < subEls.length; s += 1) {
        (function (elS) {
          var topic = elS.getAttribute(ATTR_SUB);
          if (!topic) return;
          cleanups.push(subscribe(topic, function (ev) {
            elS.textContent = typeof ev.payload === "string" ? ev.payload : JSON.stringify(ev.payload);
          }));
        })(subEls[s]);
      }

      var msgEls = container.querySelectorAll("[" + ATTR_MSG + "]");
      for (var m = 0; m < msgEls.length; m += 1) {
        (function (elM) {
          var msgName = elM.getAttribute(ATTR_MSG);
          if (!msgName || !prog) return;
          var onClick = function () { prog.dispatch(msgName, elM.getAttribute("data-akasha-val") || null); };
          elM.addEventListener("click", onClick);
          cleanups.push(function () { elM.removeEventListener("click", onClick); });
        })(msgEls[m]);
      }

      var actEls = container.querySelectorAll("[" + ATTR_QUERY + "],[" + ATTR_MUT + "]");
      for (var a = 0; a < actEls.length; a += 1) {
        (function (elA) {
          var doc = elA.getAttribute(ATTR_QUERY) || elA.getAttribute(ATTR_MUT);
          if (!doc) return;
          var onAct = function () {
            execute(doc).then(function (res) {
              var targetSig = elA.getAttribute(ATTR_BIND);
              if (targetSig) setSignal(targetSig, JSON.stringify(res.data));
            }).catch(function () {});
          };
          elA.addEventListener("click", onAct);
          cleanups.push(function () { elA.removeEventListener("click", onAct); });
        })(actEls[a]);
      }

      return function () {
        while (cleanups.length) cleanups.pop()();
      };
    }

    function enableLiveReload(o) {
      o = o || {};
      var fn = function (x) { return typeof x === "function"; }, S = String, vc = "visibilitychange";
      var id = S(o.pageId || (root && root.location && root.location.pathname) || "default");
      var url = o.versionUrl || "/api/v1/asset-version", cm = o.cssMatch, onUp = fn(o.onUpdate) && o.onUpdate;
      var can = fn(o.canReloadNow) && o.canReloadNow, keep = o.preserveConnections !== false;
      var safe = o.cssHotSwapSafe !== false, ms = o.intervalMs || 5000, tmo = o.hotSwapTimeoutMs || 8000;
      var f = o.fetch || cfg.fetch || (typeof fetch === "function" && fetch), stop = 0, busy = 0, base = 0, pCs = 1, lVer = "", lMap = {}, pend = null;
      var gd = function () { return (root && root.document) || (typeof document !== "undefined" && document); };
      var st = function (u) { return S(u).split(/[?#]/)[0]; };
      var un = function (t) { if (t && t.unref) t.unref(); return t; };
      var mk = function (ini, chg, v, ls, co, m) { return { ok: true, initial: ini, changed: chg, pageId: id, version: v, changedAssets: ls, cssOnly: co, preserveConnections: keep, pendingUpdate: pend, manifest: m }; };
      var ev = function (k) { var d = gd(); if (d && d[k]) d[k](vc, onV); };
      function apply() {
        var l = root && root.location;
        if (!pend || !l || !l.reload) return false;
        pend = null; pCs = 1; l.reload(); return true;
      }
      function hotSwapCss(tok, ts) {
        var d = gd(), ls, m = [], i, e, h, c, sw = 0, fa = 0;
        if (d && d.querySelectorAll && d.createElement) {
          ls = d.querySelectorAll('link[rel="stylesheet"]');
          for (i = 0; i < ls.length; i += 1) {
            e = ls[i]; h = (e.getAttribute && e.getAttribute("href")) || e.href || ""; c = st(h);
            if (h && (!cm || (cm.test ? cm.test(h) : (fn(cm) ? cm(h) : h.indexOf(cm) >= 0))) && (!ts || !ts.length || ts.some(function (t) { t = st(t); return c === t || c.endsWith("/" + t) || (t[0] === "/" && c.endsWith(t)); }))) m.push([e, h]);
          }
        }
        if (!m.length) return Promise.resolve({ swapped: 0, failed: 0, total: 0 });
        tok = encodeURIComponent(tok == null ? Date.now() : tok);
        return Promise.all(m.map(function (it) {
          return new Promise(function (res) {
            var oe = it[0], ne = d.createElement("link"), done = 0, td, p = oe.parentNode;
            var sp = S(it[1]).split("#"), qp = sp[0].split("?"), qs = (qp[1] || "").replace(/(^|&)_ak_v=[^&]*/g, "").replace(/^&/, "");
            function fin(ok) {
              if (done) return;
              done = 1; clearTimeout(td);
              var n = ok ? oe : ne;
              if (ok) sw += 1; else fa += 1;
              if (n.parentNode) n.parentNode.removeChild(n);
              res(ok);
            }
            ne.rel = "stylesheet";
            ["type", "media", "crossOrigin"].forEach(function (k) { if (oe[k]) ne[k] = oe[k]; });
            ne.onload = fin.bind(0, 1); ne.onerror = fin.bind(0, 0);
            td = setTimeout(fin.bind(0, 0), tmo);
            ne.href = qp[0] + "?" + (qs ? qs + "&" : "") + "_ak_v=" + tok + (sp[1] != null ? "#" + sp[1] : "");
            if (p && p.insertBefore) p.insertBefore(ne, oe.nextSibling || null);
            else if (d.head) d.head.appendChild(ne);
            else fin(0);
          });
        })).then(function () { return { swapped: sw, failed: fa, total: m.length }; });
      }
      async function checkOnce() {
        if (!f) return { ok: false, status: 0 };
        var r = await f(url, { cache: "no-store", headers: { "Cache-Control": "no-cache" } });
        if (!r || !r.ok) return { ok: false, status: (r && +r.status) || 0 };
        var m = await r.json(), v = m && m.version != null ? S(m.version) : ((r.headers && r.headers.get && r.headers.get("etag")) || "");
        var a = (m && m.assets) || {}, cur = {}, ch = [], k;
        for (k in a) cur[k] = S(a[k]);
        if (!base) { base = 1; lVer = v; lMap = cur; return mk(true, false, v, ch, false, m); }
        for (k in cur) if (lMap[k] !== cur[k]) ch.push(k);
        for (k in lMap) if (!(k in cur)) ch.push(k);
        if (!ch.length && v === lVer) { if (pend && can && can()) apply(); return mk(false, false, v, ch, false, m); }
        lVer = v; lMap = cur;
        var css = ch.filter(function (x) { return /\.css([?#]|$)/i.test(x); }), nc = !ch.length || css.length < ch.length, co = css.length > 0 && !nc, cs = safe && pCs && !(m && m.cssHotSwapSafe === false);
        if (nc && !cs) pCs = 0;
        if (nc || pend) { pend = mk(false, true, v, Array.from(new Set((pend ? pend.changedAssets : []).concat(ch))), false, m); delete pend.pendingUpdate; }
        if (css.length && ((co && !pend) || cs)) await hotSwapCss(v || Date.now(), css);
        var info = mk(false, true, v, ch, co, m);
        publish("akasha:live:update:" + id, info);
        if (can && pend && can()) apply(); else if (onUp) onUp(info); else if (nc && !keep) apply();
        return info;
      }
      function tick() { var d = gd(); if (!stop && !busy && !(d && d.visibilityState && d.visibilityState !== "visible")) { busy = 1; checkOnce().catch(function () {}).then(function () { busy = 0; }); } }
      function onV() { var d = gd(); if (d && d.visibilityState === "visible") tick(); }
      var tm = un(setInterval(tick, ms));
      ev("addEventListener");
      return Object.freeze({ checkOnce: checkOnce, hotSwapCss: hotSwapCss, getPendingUpdate: function () { return pend; }, applyPendingUpdate: apply, stop: function () { stop = 1; clearInterval(tm); ev("removeEventListener"); } });
    }

    return Object.freeze({
      installSidecar: installSidecar,
      listSidecars: function () { return Array.from(sidecars.values()); },
      subscribe: subscribe,
      publish: publish,
      setSignal: setSignal,
      getSignal: function (k) { return signals.has(k) ? signals.get(k).value : undefined; },
      bindSignal: bindSignal,
      execute: execute,
      program: program,
      hydrate: hydrate,
      enableLiveReload: enableLiveReload,
      encodeAgqlOptimal: encodeAgqlOptimal,
      decodeAgqlFrame: decodeAgqlFrame,
      configureZrans: configureZrans,
      loadZrans: loadZrans,
      getZransStatus: getZransStatus,
      compressWithZrans: compressWithZrans,
      decompressWithZrans: decompressWithZrans,
      sealSecretAndUntrusted: sealSecretAndUntrusted,
      openZpe2Pair: openZpe2Pair,
      setTunnelDomain: setTunnelDomain,
      domainTunnelEncode: domainTunnelEncode,
      domainTunnelDecode: domainTunnelDecode,
      sealEnvelopeZpe2: sealEnvelopeZpe2,
      unsealEnvelopeZpe2: unsealEnvelopeZpe2,
      sealEnvelope: sealEnvelope,
      unsealEnvelope: unsealEnvelope,
      CodecTag: CodecTag
    });
  }

  var BUS_SYM = typeof Symbol === "function" ? Symbol.for("maat.akasha.v1") : "__maat_akasha_v1__";
  var existing = (root && root[BUS_SYM] && typeof root[BUS_SYM].subscribe === "function")
    ? root[BUS_SYM]
    : ((root && root.Maat && root.Maat.akasha && typeof root.Maat.akasha.subscribe === "function")
      ? root.Maat.akasha
      : ((root && root.Akasha && typeof root.Akasha.subscribe === "function") ? root.Akasha : null));
  var api = existing || Object.freeze(Object.assign({ create: createAkasha }, createAkasha()));

  if (root) {
    if (!root[BUS_SYM]) root[BUS_SYM] = api;
    if (!root.Maat) root.Maat = {};
    if (!root.Maat.akasha) root.Maat.akasha = api;
    if (!root.Akasha) root.Akasha = api;
  }
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
})(typeof window !== "undefined" ? window : globalThis);
