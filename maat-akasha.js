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
  var zransConfig = { enabled: true, url: ZRANS_WASM_URL, fallbackUrl: ZRANS_FALLBACK_URL, bytes: null };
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
    zransPromise = null;
    zransLoaded = false;
    return getZransStatus();
  }

  function getZransStatus() {
    return Object.freeze({
      enabled: Boolean(zransConfig.enabled),
      loaded: Boolean(zransLoaded),
      url: zransConfig.url
    });
  }

  async function instantiateZransFromUrl(url) {
    if (!url || typeof fetch === "undefined") return null;
    try {
      var resp = await fetch(url, { credentials: "same-origin" });
      if (!resp.ok) return null;
      var inst = null;
      if (WebAssembly.instantiateStreaming) {
        try {
          inst = (await WebAssembly.instantiateStreaming(resp.clone(), {})).instance;
        } catch (_e1) {
          inst = (await WebAssembly.instantiate(await resp.arrayBuffer(), {})).instance;
        }
      } else {
        inst = (await WebAssembly.instantiate(await resp.arrayBuffer(), {})).instance;
      }
      return inst && inst.exports && inst.exports.zrb_version() === 1 ? inst.exports : null;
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
            var instB = (await WebAssembly.instantiate(zransConfig.bytes, {})).instance;
            var exB = instB && instB.exports && instB.exports.zrb_version() === 1 ? instB.exports : null;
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
      var n = ex.zrb_compress(inPtr, classical.length, outPtr, outCap);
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
      encodeAgqlOptimal: encodeAgqlOptimal,
      decodeAgqlFrame: decodeAgqlFrame,
      configureZrans: configureZrans,
      loadZrans: loadZrans,
      getZransStatus: getZransStatus,
      compressWithZrans: compressWithZrans,
      decompressWithZrans: decompressWithZrans,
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
