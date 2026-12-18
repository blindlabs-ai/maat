// Maat Akasha Drop-In Realtime Client (Pusher / Ably Compatible Surface)
// Routes channel events over Maat.akasha + AGQL + zero-rans WASM + AES-256-GCM E2EE.
// Pure 7-bit ASCII, zero external dependencies, zero unsafe DOM sinks.
(function (root) {
  "use strict";

  var DEFAULT_PREFIX = "rt:";
  var KEY_DOMAIN_PREFIX = "maat-akasha-rt-v1:";
  var textEnc = new TextEncoder();
  var textDec = new TextDecoder();

  function toBytes(val) {
    if (val instanceof Uint8Array) return val;
    if (ArrayBuffer.isView(val)) return new Uint8Array(val.buffer, val.byteOffset, val.byteLength);
    if (val instanceof ArrayBuffer) return new Uint8Array(val);
    if (typeof val === "string") return textEnc.encode(val);
    return null;
  }

  function createRealtimeClient(akasha, opts) {
    var cfg = opts || {};
    var ak = akasha || (root && root.Maat && root.Maat.akasha) || (root && root.Akasha);
    if (!ak || typeof ak.subscribe !== "function" || typeof ak.publish !== "function" ||
        typeof ak.compressWithZrans !== "function" || typeof ak.decompressWithZrans !== "function") {
      throw new Error("akasha_runtime_missing");
    }

    var prefix = typeof cfg.prefix === "string" ? cfg.prefix : DEFAULT_PREFIX;
    var channels = new Map();
    var keyPromise = null;
    var connState = "connected";
    var connListeners = new Map();

    function resolveKey() {
      if (cfg.aesKey) return Promise.resolve(cfg.aesKey);
      if (cfg.secret === undefined && cfg.e2ee !== true) return Promise.resolve(null);
      if (!keyPromise) {
        keyPromise = (async function () {
          var subtle = globalThis.crypto && globalThis.crypto.subtle;
          if (!subtle) throw new Error("webcrypto_unavailable");
          if (cfg.secret !== undefined) {
            var secretBytes = typeof cfg.secret === "string"
              ? textEnc.encode(KEY_DOMAIN_PREFIX + cfg.secret)
              : toBytes(cfg.secret);
            if (!secretBytes) throw new Error("realtime_invalid_secret");
            var rawKey = new Uint8Array(await subtle.digest("SHA-256", secretBytes));
            return subtle.importKey("raw", rawKey, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
          }
          return subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
        })();
      }
      return keyPromise;
    }

    async function decodeWire(channelName, rawWire) {
      var wire = toBytes(rawWire);
      if (!wire) throw new Error("realtime_invalid_wire_frame");
      var frame = ak.decodeAgqlFrame(wire);
      var inner;
      if (frame.codec === ak.CodecTag.E2eeSealed) {
        var key = await resolveKey();
        if (!key) throw new Error("realtime_e2ee_key_missing");
        inner = await ak.unsealEnvelope(wire, key, channelName);
      } else {
        if (cfg.e2ee === true || cfg.aesKey || cfg.secret !== undefined) {
          throw new Error("realtime_unencrypted_frame_rejected");
        }
        inner = await ak.decompressWithZrans(wire);
      }
      var msg = JSON.parse(textDec.decode(inner.payload));
      if (!msg || msg.channel !== channelName || typeof msg.event !== "string") {
        throw new Error("realtime_channel_mismatch");
      }
      return msg;
    }

    function dispatchEvent(channelRec, eventName, payload, meta) {
      var direct = channelRec.events.get(eventName);
      if (direct) {
        direct.forEach(function (fn) {
          try { fn(payload, meta); } catch (_) {}
        });
      }
      var wild = channelRec.events.get("*");
      if (wild) {
        wild.forEach(function (fn) {
          try { fn(payload, meta); } catch (_) {}
        });
      }
    }

    function subscribe(channelName) {
      var name = String(channelName || "").trim();
      if (!name) throw new Error("realtime_empty_channel");
      if (channels.has(name)) return channels.get(name).handle;

      var events = new Map();
      var rec = { name: name, events: events, unsub: null, handle: null };

      rec.unsub = ak.subscribe(prefix + name, function (ev) {
        var wire = ev && ev.payload !== undefined ? ev.payload : ev;
        decodeWire(name, wire).then(function (msg) {
          dispatchEvent(rec, msg.event, msg.payload, {
            channel: name,
            event: msg.event,
            ts: msg.ts,
            fromBus: Boolean(ev && ev.fromBus)
          });
        }).catch(function (err) {
          if (typeof cfg.onError === "function") cfg.onError(err, name);
        });
      });

      var handle = {
        name: name,
        bind: function (eventName, fn) {
          var evName = String(eventName);
          if (typeof fn !== "function") throw new Error("realtime_handler_not_fn");
          if (!events.has(evName)) events.set(evName, new Set());
          events.get(evName).add(fn);
          return handle;
        },
        unbind: function (eventName, fn) {
          if (eventName === undefined) {
            events.clear();
            return handle;
          }
          var evName = String(eventName);
          var set = events.get(evName);
          if (!set) return handle;
          if (typeof fn === "function") {
            set.delete(fn);
            if (set.size === 0) events.delete(evName);
          } else {
            events.delete(evName);
          }
          return handle;
        },
        trigger: function (eventName, payload) {
          return trigger(name, eventName, payload);
        },
        unsubscribe: function () {
          unsubscribe(name);
        }
      };

      rec.handle = Object.freeze(handle);
      channels.set(name, rec);
      return rec.handle;
    }

    async function trigger(channelName, eventName, payload) {
      var name = String(channelName || "").trim();
      var evName = String(eventName || "").trim();
      if (!name || !evName) throw new Error("realtime_invalid_trigger_args");

      var envelope = JSON.stringify({
        v: 1,
        channel: name,
        event: evName,
        payload: payload === undefined ? null : payload,
        ts: Date.now()
      });
      var raw = textEnc.encode(envelope);
      var key = await resolveKey();
      var packed = key
        ? await ak.sealEnvelope(raw, key, name)
        : await ak.compressWithZrans(raw);

      ak.publish(prefix + name, packed.wire);
      if (typeof cfg.transport === "function") {
        await cfg.transport({
          channel: name,
          event: evName,
          wire: packed.wire,
          stage: packed.stage,
          rawBytes: raw.length,
          wireBytes: packed.wire.length
        });
      }
      return {
        ok: true,
        channel: name,
        event: evName,
        stage: packed.stage,
        rawBytes: raw.length,
        wireBytes: packed.wire.length
      };
    }

    function unsubscribe(channelName) {
      var name = String(channelName || "").trim();
      var rec = channels.get(name);
      if (!rec) return false;
      if (typeof rec.unsub === "function") rec.unsub();
      rec.events.clear();
      channels.delete(name);
      return true;
    }

    function disconnect() {
      Array.from(channels.keys()).forEach(unsubscribe);
      connState = "disconnected";
      var set = connListeners.get("disconnected");
      if (set) set.forEach(function (fn) { try { fn(); } catch (_) {} });
    }

    var connection = {
      get state() { return connState; },
      bind: function (ev, fn) {
        var name = String(ev);
        if (typeof fn !== "function") return connection;
        if (!connListeners.has(name)) connListeners.set(name, new Set());
        connListeners.get(name).add(fn);
        if (name === connState) {
          try { fn(); } catch (_) {}
        }
        return connection;
      }
    };

    return Object.freeze({
      subscribe: subscribe,
      trigger: trigger,
      unsubscribe: unsubscribe,
      channel: function (name) {
        var rec = channels.get(String(name || "").trim());
        return rec ? rec.handle : null;
      },
      listChannels: function () { return Array.from(channels.keys()); },
      connection: connection,
      disconnect: disconnect,
      destroy: disconnect
    });
  }

  var api = Object.freeze({
    createRealtimeClient: createRealtimeClient
  });

  if (root && root.Maat) {
    root.Maat.akashaRealtime = api;
  }
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  } else if (root) {
    root.MaatAkashaRealtime = api;
    root.AkashaRealtime = api;
  }
})(typeof window !== "undefined" ? window : globalThis);
