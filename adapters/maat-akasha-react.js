// Maat Akasha React 18/19 Zero-Dep Hook Factory
// Uses React.useSyncExternalStore with SSR getServerSnapshot and strict cleanup.
// Pure 7-bit ASCII, zero external dependencies, zero unsafe DOM sinks.
(function (root) {
  "use strict";

  function noop() {}

  function createAkashaHooks(React, akasha) {
    if (!React || typeof React.useSyncExternalStore !== "function") {
      throw new Error("akasha_react_requires_useSyncExternalStore");
    }
    var ak = akasha || (root && root.Maat && root.Maat.akasha) || (root && root.Akasha);
    if (!ak || typeof ak.getSignal !== "function" || typeof ak.bindSignal !== "function" ||
        typeof ak.subscribe !== "function" || typeof ak.program !== "function") {
      throw new Error("akasha_runtime_missing");
    }

    var hasUseRef = typeof React.useRef === "function";
    var hasUseCallback = typeof React.useCallback === "function";
    var hasUseEffect = typeof React.useEffect === "function";

    var fallbackTopics = new Map();
    var fallbackProgramObj = typeof WeakMap === "function" ? new WeakMap() : null;
    var fallbackProgramByKey = new Map();

    function useCallbackCompat(fn, deps) {
      return hasUseCallback ? React.useCallback(fn, deps) : fn;
    }

    function useAkashaSignal(key, initialValue) {
      var sigKey = String(key);

      var subscribe = useCallbackCompat(function (onStoreChange) {
        var active = false;
        var sink = { textContent: "" };
        var unsub = ak.bindSignal(sink, sigKey, function () {
          if (active) onStoreChange();
          return "";
        });
        active = true;
        return unsub;
      }, [sigKey]);

      function getSnapshot() {
        var v = ak.getSignal(sigKey);
        return v === undefined ? initialValue : v;
      }

      function getServerSnapshot() {
        var v = ak.getSignal(sigKey);
        return v === undefined ? initialValue : v;
      }

      return React.useSyncExternalStore(subscribe, getSnapshot, getServerSnapshot);
    }

    function getTopicSlot(pattern, initialValue) {
      if (hasUseRef) {
        var ref = React.useRef(null);
        if (!ref.current || ref.current.pattern !== pattern) {
          ref.current = { pattern: pattern, value: initialValue };
        }
        return ref.current;
      }
      var slot = fallbackTopics.get(pattern);
      if (!slot) {
        slot = { pattern: pattern, value: initialValue };
        fallbackTopics.set(pattern, slot);
      }
      return slot;
    }

    function useAkashaTopic(pattern, initialValue) {
      var pat = String(pattern);
      var slot = getTopicSlot(pat, initialValue);

      var subscribe = useCallbackCompat(function (onStoreChange) {
        return ak.subscribe(pat, function (ev) {
          var next = ev && Object.prototype.hasOwnProperty.call(ev, "payload") ? ev.payload : ev;
          slot.value = next;
          onStoreChange();
        });
      }, [pat, slot]);

      function getSnapshot() {
        return slot.value;
      }

      function getServerSnapshot() {
        return initialValue;
      }

      return React.useSyncExternalStore(subscribe, getSnapshot, getServerSnapshot);
    }

    function getProgramCell(spec) {
      var initVal = typeof spec.init === "function" ? spec.init() : spec.init;
      function makeCell() {
        return {
          spec: spec,
          prog: null,
          listeners: new Set(),
          snapshot: null,
          serverSnapshot: [initVal, noop]
        };
      }
      if (hasUseRef) {
        var ref = React.useRef(null);
        if (!ref.current || ref.current.spec !== spec) {
          ref.current = makeCell();
        }
        return ref.current;
      }
      if (fallbackProgramObj && typeof spec === "object") {
        var existing = fallbackProgramObj.get(spec);
        if (!existing) {
          existing = makeCell();
          fallbackProgramObj.set(spec, existing);
        }
        return existing;
      }
      var key = String(spec.id || "default");
      var cell = fallbackProgramByKey.get(key);
      if (!cell || cell.spec !== spec) {
        cell = makeCell();
        fallbackProgramByKey.set(key, cell);
      }
      return cell;
    }

    function useAkashaProgram(spec) {
      if (!spec || typeof spec.update !== "function") {
        throw new Error("akasha_program_invalid_spec");
      }
      var cell = getProgramCell(spec);

      function ensureProgram() {
        if (cell.prog) return cell.prog;
        var origView = spec.view;
        var wrappedSpec = Object.assign({}, spec, {
          view: function (model, dispatchFn) {
            cell.snapshot = [model, dispatchFn];
            cell.listeners.forEach(function (fn) {
              try { fn(); } catch (_) {}
            });
            if (typeof origView === "function") origView(model, dispatchFn);
          }
        });
        cell.prog = ak.program(wrappedSpec);
        if (!cell.snapshot) {
          cell.snapshot = [cell.prog.getModel(), cell.prog.dispatch];
        }
        return cell.prog;
      }

      if (hasUseEffect) {
        React.useEffect(function () {
          ensureProgram();
          return function () {
            if (cell.prog) {
              cell.prog.destroy();
              cell.prog = null;
            }
          };
        }, [cell]);
      }

      var subscribe = useCallbackCompat(function (onStoreChange) {
        ensureProgram();
        cell.listeners.add(onStoreChange);
        return function () {
          cell.listeners.delete(onStoreChange);
          if (cell.listeners.size === 0 && cell.prog && !hasUseEffect) {
            cell.prog.destroy();
            cell.prog = null;
          }
        };
      }, [cell]);

      function getSnapshot() {
        ensureProgram();
        return cell.snapshot;
      }

      function getServerSnapshot() {
        return cell.serverSnapshot;
      }

      return React.useSyncExternalStore(subscribe, getSnapshot, getServerSnapshot);
    }

    return Object.freeze({
      useAkashaSignal: useAkashaSignal,
      useAkashaTopic: useAkashaTopic,
      useAkashaProgram: useAkashaProgram,
      setSignal: function (k, v) { ak.setSignal(String(k), v); },
      publish: function (t, p) { ak.publish(String(t), p); },
      akasha: ak
    });
  }

  var api = Object.freeze({
    createAkashaHooks: createAkashaHooks
  });

  if (root && root.Maat) {
    root.Maat.akashaReact = api;
  }
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  } else if (root) {
    root.MaatAkashaReact = api;
    root.AkashaReact = api;
  }
})(typeof window !== "undefined" ? window : globalThis);
