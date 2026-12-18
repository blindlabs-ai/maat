// Maat Akasha Drop-In Ephemeral Client (Upstash / Redis HTTP + Server Scripts)
// Targets POST /api/v1/ephemeral/upstash and POST /api/v1/script/eval.
// Pure 7-bit ASCII, zero external dependencies, zero unsafe DOM sinks.
(function (root) {
  "use strict";

  var ROUTE_UPSTASH = "/api/v1/ephemeral/upstash";
  var ROUTE_SCRIPT_EVAL = "/api/v1/script/eval";
  var ROUTE_STATS = "/api/v1/ephemeral/stats";
  var DEFAULT_LOCK_TTL_MS = 30000;

  function flattenStrings(items) {
    var out = [];
    for (var i = 0; i < items.length; i += 1) {
      var item = items[i];
      if (Array.isArray(item)) {
        for (var j = 0; j < item.length; j += 1) out.push(String(item[j]));
      } else if (item !== undefined && item !== null) {
        out.push(String(item));
      }
    }
    return out;
  }

  function serializeValue(val) {
    if (typeof val === "string") return val;
    if (typeof val === "number" || typeof val === "boolean") return String(val);
    return JSON.stringify(val);
  }

  function createEphemeralClient(opts) {
    var cfg = opts || {};
    var baseUrl = String(cfg.url || "").replace(/\/+$/, "");
    var token = cfg.token !== undefined && cfg.token !== null ? String(cfg.token) : "";
    var credentials = cfg.credentials || "same-origin";

    function resolveFetch() {
      if (typeof cfg.fetch === "function") return cfg.fetch;
      if (typeof globalThis.fetch === "function") return globalThis.fetch;
      throw new Error("ephemeral_fetch_unavailable");
    }

    function buildHeaders(contentType) {
      var headers = {
        "Content-Type": contentType,
        Accept: "application/json"
      };
      if (token) headers.Authorization = "Bearer " + token;
      if (cfg.headers && typeof cfg.headers === "object") {
        Object.keys(cfg.headers).forEach(function (k) {
          headers[k] = cfg.headers[k];
        });
      }
      return headers;
    }

    async function command(args) {
      if (!Array.isArray(args) || args.length === 0) {
        throw new Error("ephemeral_empty_command");
      }
      var fetchFn = resolveFetch();
      var wireArgs = args.map(function (a) { return String(a); });
      var resp = await fetchFn(baseUrl + ROUTE_UPSTASH, {
        method: "POST",
        headers: buildHeaders("application/json"),
        credentials: credentials,
        body: JSON.stringify(wireArgs)
      });
      var data = await resp.json();
      if (!resp.ok) {
        throw new Error(data && data.error ? String(data.error) : ("ephemeral_http_" + resp.status));
      }
      if (data && Object.prototype.hasOwnProperty.call(data, "error") && data.error) {
        throw new Error(String(data.error));
      }
      return data && Object.prototype.hasOwnProperty.call(data, "result") ? data.result : data;
    }

    async function evalScript(source) {
      if (typeof source !== "string" || !source.trim()) {
        throw new Error("ephemeral_empty_script");
      }
      var fetchFn = resolveFetch();
      var resp = await fetchFn(baseUrl + ROUTE_SCRIPT_EVAL, {
        method: "POST",
        headers: buildHeaders("text/plain; charset=utf-8"),
        credentials: credentials,
        body: source
      });
      var data = await resp.json();
      if (!resp.ok) {
        throw new Error(data && data.error ? String(data.error) : ("script_http_" + resp.status));
      }
      return data;
    }

    async function stats() {
      var fetchFn = resolveFetch();
      var resp = await fetchFn(baseUrl + ROUTE_STATS, {
        method: "GET",
        headers: buildHeaders("application/json"),
        credentials: credentials
      });
      if (!resp.ok) throw new Error("ephemeral_stats_http_" + resp.status);
      return resp.json();
    }

    return Object.freeze({
      command: command,
      exec: command,
      ping: function () { return command(["PING"]); },
      get: function (key) { return command(["GET", String(key)]); },
      set: function (key, value, setOpts) {
        var args = ["SET", String(key), serializeValue(value)];
        if (setOpts && typeof setOpts === "object") {
          if (setOpts.ex !== undefined) args.push("EX", String(setOpts.ex));
          else if (setOpts.px !== undefined) args.push("PX", String(setOpts.px));
          if (setOpts.nx) args.push("NX");
          else if (setOpts.xx) args.push("XX");
        }
        return command(args);
      },
      del: function () {
        var keys = flattenStrings(arguments);
        if (!keys.length) throw new Error("ephemeral_del_requires_key");
        return command(["DEL"].concat(keys));
      },
      exists: function () {
        var keys = flattenStrings(arguments);
        if (!keys.length) throw new Error("ephemeral_exists_requires_key");
        return command(["EXISTS"].concat(keys));
      },
      expire: function (key, ttlSec) {
        return command(["EXPIRE", String(key), String(ttlSec)]);
      },
      ttl: function (key) {
        return command(["TTL", String(key)]);
      },
      incr: function (key) {
        return command(["INCR", String(key)]);
      },
      incrby: function (key, delta) {
        return command(["INCRBY", String(key), String(delta)]);
      },
      lpush: function (key) {
        var vals = flattenStrings(Array.prototype.slice.call(arguments, 1));
        if (!vals.length) throw new Error("ephemeral_lpush_requires_value");
        return command(["LPUSH", String(key)].concat(vals));
      },
      rpop: function (key) {
        return command(["RPOP", String(key)]);
      },
      zadd: function (key, scoreOrEntry, member) {
        if (scoreOrEntry && typeof scoreOrEntry === "object") {
          return command([
            "ZADD",
            String(key),
            String(scoreOrEntry.score),
            String(scoreOrEntry.member)
          ]);
        }
        return command(["ZADD", String(key), String(scoreOrEntry), String(member)]);
      },
      zrangebyscore: function (key, min, max) {
        return command(["ZRANGEBYSCORE", String(key), String(min), String(max)]);
      },
      xadd: function (topic, payload) {
        return command(["XADD", String(topic), serializeValue(payload)]);
      },
      xread: function (topic, offset, count) {
        var args = ["XREAD", String(topic), String(offset === undefined ? 0 : offset)];
        if (count !== undefined) args.push(String(count));
        return command(args);
      },
      lock: function (path, owner, ttlMs) {
        return command(["LOCK", String(path), String(owner), String(ttlMs || DEFAULT_LOCK_TTL_MS)]);
      },
      renew: function (path, owner, fencingToken, ttlMs) {
        return command([
          "RENEW",
          String(path),
          String(owner),
          String(fencingToken),
          String(ttlMs || DEFAULT_LOCK_TTL_MS)
        ]);
      },
      unlock: function (path, owner, fencingToken) {
        return command(["UNLOCK", String(path), String(owner), String(fencingToken)]);
      },
      pipeline: function (commands) {
        if (!Array.isArray(commands)) throw new Error("ephemeral_pipeline_requires_array");
        return Promise.all(commands.map(command));
      },
      evalScript: evalScript,
      stats: stats
    });
  }

  var api = Object.freeze({
    createEphemeralClient: createEphemeralClient
  });

  if (root && root.Maat) {
    root.Maat.akashaUpstash = api;
  }
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  } else if (root) {
    root.MaatAkashaUpstash = api;
    root.AkashaUpstash = api;
  }
})(typeof window !== "undefined" ? window : globalThis);
