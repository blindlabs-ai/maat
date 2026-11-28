(function(){
  "use strict";
  var M = window.Maat, h = M.h, svg = M.svg;
  var CFG = {"aOff":{"action_seq":0,"arg0":5,"arg1":6,"cap_tag32":8,"op":4,"reserved":12},"checkEnd":60,"checkStart":4,"disclosure":{"bullets":["Only active network traffic is routed while the tunnel is enabled.","No browsing history or traffic logs are stored or sold.","You can disconnect at any time with one tap."],"cta":"Accept and Continue","summary":"BlindVPN routes device internet traffic through an encrypted private tunnel to protect your network privacy.","title":"Prominent VPN Disclosure"},"errors":[{"code":0,"label":"Ready"},{"code":1,"label":"Accept disclosure before connecting"},{"code":2,"label":"Action rejected by policy"},{"code":3,"label":"Session check failed"}],"flags":{"disclosure_accepted":1,"killswitch_armed":2,"tun_fd_live":4},"name":"BlindVPN","ops":{"AcceptDisclosure":1,"Connect":2,"Disconnect":3,"SetRoute":4},"routes":[{"hops":2,"id":1,"label":"Auto Multi-Hop","region":"Nearest 2-Hop"},{"hops":2,"id":2,"label":"Zurich -> Reykjavik","region":"Europe 2-Hop"},{"hops":2,"id":3,"label":"Tokyo -> Helsinki","region":"Global 2-Hop"}],"sOff":{"check":60,"disclosure_ver":12,"err_code":5,"flags":6,"frame_tick":56,"hops":7,"last_action_seq":8,"route_id":14,"rtt_us":48,"rx_bytes":16,"seq":0,"ssm":32,"tun_state":4,"tx_bytes":24,"uptime_s":52},"ssm":{"dt_max":0.0333333333,"dt_min":0.0041666667,"omega_rad_s":12.0},"states":[{"badge":"Disclosure","code":0,"cta":"Accept and Continue","headline":"Prominent Disclosure","key":"disclosure","subline":"Review and accept VPN data handling before enabling tunnel protection.","tone":"warn"},{"badge":"Disconnected","code":1,"cta":"Connect","headline":"Disconnected","key":"disconnected","subline":"Tap the shield to request a private multi-hop tunnel.","tone":"muted"},{"badge":"Connecting","code":2,"cta":"Cancel","headline":"Connecting","key":"connecting","subline":"Establishing multi-hop path and waiting for kernel tunnel confirmation.","tone":"warn"},{"badge":"Protected","code":3,"cta":"Disconnect","headline":"Protected","key":"protected","subline":"Kernel confirmed active multi-hop tunnel with leak guard armed.","tone":"ok"}],"tagline":"Native Single-Atom Privacy Cockpit"};
  var SO = CFG.sOff, AO = CFG.aOff, OPS = CFG.ops;
  var activeAtom = null, lastAction = null, nextActionSeq = 1;

  function fnv1a32(u8, start, end){
    var acc = 0x811c9dc5;
    for (var i = start; i < end; i++) {
      acc = Math.imul((acc ^ u8[i]) >>> 0, 0x01000193) >>> 0;
    }
    return acc >>> 0;
  }

  function toUint8Array(input){
    if (input instanceof Uint8Array) return input;
    if (input instanceof ArrayBuffer) return new Uint8Array(input);
    if (ArrayBuffer.isView(input)) return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    if (typeof input === "string") {
      var hex = input.replace(/[^0-9a-fA-F]/g, "");
      if (hex.length !== 128) throw new Error("Expected 128 hex chars for StateAtom64");
      var out = new Uint8Array(64);
      for (var i = 0; i < 64; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
      return out;
    }
    if (Array.isArray(input)) return Uint8Array.from(input);
    throw new Error("Unsupported StateAtom64 input");
  }

  function readU64(dv, off){
    var lo = dv.getUint32(off, true);
    var hi = dv.getUint32(off + 4, true);
    var big = (BigInt(hi) << BigInt(32)) | BigInt(lo);
    return { big: big, hex: "0x" + big.toString(16).padStart(16, "0"), approx: Number(big) };
  }

  function decodeAtom(input){
    var bytes = toUint8Array(input);
    if (bytes.byteLength !== 64) throw new Error("StateAtom64 must be 64 bytes");
    var dv = new DataView(bytes.buffer, bytes.byteOffset, 64);
    var rx = readU64(dv, SO.rx_bytes);
    var tx = readU64(dv, SO.tx_bytes);
    var chk = dv.getUint32(SO.check, true);
    var calc = fnv1a32(bytes, CFG.checkStart, CFG.checkEnd);
    return {
      seq: dv.getUint32(SO.seq, true),
      tun_state: dv.getUint8(SO.tun_state),
      err_code: dv.getUint8(SO.err_code),
      flags: dv.getUint8(SO.flags),
      hops: dv.getUint8(SO.hops),
      last_action_seq: dv.getUint32(SO.last_action_seq, true),
      disclosure_ver: dv.getUint16(SO.disclosure_ver, true),
      route_id: dv.getUint16(SO.route_id, true),
      rx_bytes: rx.big.toString(),
      rx_bytes_hex: rx.hex,
      tx_bytes: tx.big.toString(),
      tx_bytes_hex: tx.hex,
      ssm: [
        dv.getFloat32(SO.ssm, true),
        dv.getFloat32(SO.ssm + 4, true),
        dv.getFloat32(SO.ssm + 8, true),
        dv.getFloat32(SO.ssm + 12, true)
      ],
      rtt_us: dv.getUint32(SO.rtt_us, true),
      uptime_s: dv.getUint32(SO.uptime_s, true),
      frame_tick: dv.getUint32(SO.frame_tick, true),
      check: chk,
      check_calc: calc,
      check_ok: chk === calc
    };
  }

  function encodeAction(op, arg0, arg1, capTag32){
    var code = op >>> 0;
    if (code < 1 || code > 4) throw new Error("Illegal ActionSlot16 op");
    var seq = Math.max(nextActionSeq, (activeAtom ? activeAtom.last_action_seq : 0) + 1) >>> 0;
    nextActionSeq = (seq + 1) >>> 0;
    var buf = new ArrayBuffer(16);
    var dv = new DataView(buf);
    dv.setUint32(AO.action_seq, seq, true);
    dv.setUint8(AO.op, code);
    dv.setUint8(AO.arg0, (arg0 || 0) & 255);
    dv.setUint16(AO.arg1, (arg1 || 0) & 65535, true);
    dv.setUint32(AO.cap_tag32, (capTag32 || 0) >>> 0, true);
    dv.setUint32(AO.reserved, 0, true);
    lastAction = new Uint8Array(buf);
    return lastAction;
  }

  function stepCockpitSsm(h4, tunState, dtRaw){
    var dt = Math.max(CFG.ssm.dt_min, Math.min(CFG.ssm.dt_max, dtRaw));
    var w = CFG.ssm.omega_rad_s;
    var wdt = w * dt;
    var e = Math.exp(-wdt);
    var a00 = e * (1 + wdt), a01 = e * dt;
    var a10 = -e * w * w * dt, a11 = e * (1 - wdt);
    var b0 = 1 - e * (1 + wdt), b1 = e * w * w * dt;
    var u = Math.max(0, Math.min(3, tunState)) / 3;
    return [
      a00 * h4[0] + a01 * h4[1] + b0 * u,
      a10 * h4[0] + a11 * h4[1] + b1 * u,
      a00 * h4[2] + a01 * h4[3] + b0 * u,
      a10 * h4[2] + a11 * h4[3] + b1 * u
    ];
  }

  function fmtBytes(rawStr){
    var n = Number(rawStr);
    if (!isFinite(n) || n < 1024) return rawStr + " B";
    if (n < 1048576) return (n / 1024).toFixed(1) + " KB";
    if (n < 1073741824) return (n / 1048576).toFixed(1) + " MB";
    return (n / 1073741824).toFixed(2) + " GB";
  }

  function fmtUptime(sec){
    var m = Math.floor(sec / 60), s = sec % 60;
    return (m < 10 ? "0" : "") + m + ":" + (s < 10 ? "0" : "") + s;
  }

  function shieldIcon(){
    return svg("svg", { viewBox: "0 0 40 40", width: 40, height: 40, "aria-hidden": "true" },
      svg("path", { d: "M20 4 L33 9 V19 C33 27 27.5 33 20 36 C12.5 33 7 27 7 19 V9 Z", fill: "none", stroke: "currentColor", "stroke-width": 2.2 }),
      svg("circle", { cx: 20, cy: 19, r: 4, fill: "currentColor" }));
  }

  function mkBtn(id, cls, fn, children){
    var attrs = { type: "button", className: cls };
    if (id) attrs.id = id;
    var b = h("button", attrs, children);
    b.addEventListener("click", fn);
    return b;
  }

  function requestAction(op, arg0, arg1){
    var slot = encodeAction(op, arg0, arg1, 0);
    if (typeof window.__MAAT_ACTION_SINK__ === "function") window.__MAAT_ACTION_SINK__(slot);
    return slot;
  }

  function render(){
    var root = document.getElementById("app");
    var a = activeAtom;
    var stIdx = a.tun_state >= 0 && a.tun_state <= 3 ? a.tun_state : 0;
    var st = CFG.states[stIdx];
    root.setAttribute("data-state", String(stIdx));
    var errEntry = CFG.errors[a.err_code] || CFG.errors[0];

    var stageItems = [];
    if (stIdx === 0) {
      stageItems.push(
        h("section", { id: "prominent-disclosure", className: "mc-disclosure", "aria-label": "Prominent VPN Disclosure" },
          h("h2", { className: "mc-disclosure-title" }, CFG.disclosure.title),
          h("p", { className: "mc-copy" }, CFG.disclosure.summary),
          h("ul", { className: "mc-disclosure-list" }, CFG.disclosure.bullets.map(function(line){
            return h("li", null, line);
          })),
          mkBtn("accept_disclosure", "mc-cta", function(){ requestAction(OPS.AcceptDisclosure, 0, 0); }, CFG.disclosure.cta))
      );
    } else {
      var primaryOp = stIdx === 1 ? OPS.Connect : OPS.Disconnect;
      stageItems.push(
        mkBtn("cockpit-orb", "mc-orb-btn", function(){ requestAction(primaryOp, a.hops || 2, a.route_id || 1); }, [
          shieldIcon(),
          h("span", { className: "mc-orb-label" }, st.cta)
        ]),
        h("h2", { id: "cockpit-state-headline", className: "mc-headline" }, st.headline),
        h("p", { id: "cockpit-state-subline", className: "mc-copy" }, st.subline),
        mkBtn("cockpit-cta", "mc-cta", function(){ requestAction(primaryOp, a.hops || 2, a.route_id || 1); }, st.cta)
      );
    }
    if (a.err_code !== 0) {
      stageItems.push(h("div", { id: "cockpit-err", className: "mc-err", role: "alert" }, errEntry.label));
    }

    var routeList = h("section", { className: "mc-routes", "aria-label": "Tunnel routes" }, [
      h("div", { className: "mc-routes-hd" }, [
        h("span", null, "Active Route"),
        h("span", null, String(a.hops || 2) + "-Hop")
      ])
    ].concat(CFG.routes.map(function(rt){
      var btn = mkBtn("route-" + rt.id, "mc-route-row", function(){ requestAction(OPS.SetRoute, rt.hops, rt.id); }, [
        h("span", { className: "mc-route-name" }, rt.label),
        h("span", { className: "mc-route-meta" }, rt.region)
      ]);
      btn.setAttribute("data-active", a.route_id === rt.id ? "1" : "0");
      return btn;
    })));

    var rttMs = (a.rtt_us / 1000).toFixed(1) + " ms";
    var shell = h("main", { className: "mc-shell" }, [
      h("header", { className: "mc-head" }, [
        h("div", { className: "mc-brand" }, [
          h("h1", { className: "mc-title" }, CFG.name),
          h("p", { className: "mc-sub" }, CFG.tagline)
        ]),
        h("span", { id: "cockpit-state-badge", className: "mc-pill" }, [
          h("span", { className: "mc-dot" }),
          st.badge
        ])
      ]),
      h("section", { className: "mc-stage" }, stageItems),
      h("section", { className: "mc-metrics", "aria-label": "Tunnel telemetry" }, [
        h("div", { className: "mc-metric" }, [h("span", { className: "mc-mk" }, "Received"), h("span", { id: "metric-rx", className: "mc-mv" }, fmtBytes(a.rx_bytes))]),
        h("div", { className: "mc-metric" }, [h("span", { className: "mc-mk" }, "Sent"), h("span", { id: "metric-tx", className: "mc-mv" }, fmtBytes(a.tx_bytes))]),
        h("div", { className: "mc-metric" }, [h("span", { className: "mc-mk" }, "Latency"), h("span", { id: "metric-rtt", className: "mc-mv" }, rttMs)]),
        h("div", { className: "mc-metric" }, [h("span", { className: "mc-mk" }, "Uptime"), h("span", { id: "metric-uptime", className: "mc-mv" }, fmtUptime(a.uptime_s))])
      ]),
      routeList
    ]);
    root.replaceChildren(shell);
  }

  function applyAtomBytes(input){
    activeAtom = decodeAtom(input);
    render();
    return activeAtom;
  }

  var initBytes = new Uint8Array(64);
  var initDv = new DataView(initBytes.buffer);
  initDv.setUint8(SO.hops, 2);
  initDv.setUint16(SO.disclosure_ver, 1, true);
  initDv.setUint16(SO.route_id, 1, true);
  initDv.setUint32(SO.check, fnv1a32(initBytes, CFG.checkStart, CFG.checkEnd), true);
  applyAtomBytes(initBytes);

  window.MaatCockpit = {
    decodeAtom: decodeAtom,
    encodeAction: encodeAction,
    applyAtomBytes: applyAtomBytes,
    stepSsm: function(dt){ return stepCockpitSsm(activeAtom.ssm, activeAtom.tun_state, dt); },
    getState: function(){ return { atom: activeAtom, lastAction: lastAction ? Array.from(lastAction) : null }; }
  };
})();
