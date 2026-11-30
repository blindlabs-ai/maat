/* Maat Storefront v1.0.0 - Daylight + Obsidian-Membrane Safe-DOM primitives (ES2020). */
((R) => {
  "use strict";

  let N = null,
    S = String,
    I = Array.isArray,
    A = Object.assign,
    E = Object.entries,
    M = Math,
    _d = "div",
    _s = "span",
    _p = "p",
    _st = "strong",
    _a = "after",
    _b = "before",
    _bt = "button",
    _cn = "className",
    _dc = "data-claim",
    _dv = _dc + "-val",
    _ds = "data-side",
    _k = "st-",
    F = (v) => typeof v == "function",
    P = (v) => typeof v == "string",
    B = (v) => typeof v == "number" && Number.isFinite(v),
    Y = (v) => !!v && typeof v == "object" && !I(v),
    O = (v) => (Y(v) ? v : {}),
    tx = (v, d = "") => (v != N ? S(v) : d),
    cls = (a, b) => _k + a + (b ? " " + b : ""),
    fail = (m) => {
      throw new Error("maat_disallowed_" + m);
    },
    HT = /^(div|section|article|p|span|strong|ul|li|button|a|details|summary|h[1-3]|header)$/,
    VT = /^(svg|g|rect|line|path|circle)$/,
    doc = () => R?.document || N,
    ga = (e, k) => e?.getAttribute?.(k),
    sa = (e, k, v) => e?.setAttribute?.(k, v),
    lim = (v, a, b) => M.max(a, M.min(b, v)),
    su = (v) => {
      if (!P(v)) return N;
      let u = v.trim();
      if (!u || u.length > 2048 || /[\x00-\x20\x7f\\]|^\/\/|&#|&(?:colon|tab|newline);/i.test(u)) return N;
      if (/^#[\w-]+$/.test(u)) return "./" + u;
      return /^(?:\.?\/|https:\/\/[a-z\d.-]+(?::\d+)?(?:[/?#]|$)|mailto:\S+@\S+\.\S+$)/i.test(u) ? u : N;
    },
    addK = (d, e, ks) => {
      for (let x of ks) x != N && x !== false && (I(x) ? addK(d, e, x) : e.appendChild(Y(x) && B(x.nodeType) ? x : d.createTextNode(S(x))));
      return e;
    },
    dom = (g, t, p, ...ks) => {
      let X = R?.Maat;
      if (g && F(X?.svg)) return X.svg(t, p, ...ks);
      if (!g && F(X?.h)) {
        return X.h(t, p?.href && /^#[\w-]+$/.test(S(p.href).trim()) ? A({}, p, { href: "./" + p.href.trim() }) : p, ...ks);
      }
      if (!P(t) || !(g ? VT : HT).test(t)) fail("tag:" + t);
      let d = doc(),
        e = g ? d.createElementNS("http://www.w3.org/2000/svg", t) : d.createElement(t);
      if (p != N) {
        !Y(p) && fail("props");
        for (let [k, v] of E(p)) {
          if (v == N) continue;
          if (/^on[a-z]+$/.test(k)) F(v) ? e.addEventListener(k.slice(2), v) : fail(k);
          else if (k == _cn) g ? sa(e, "class", S(v)) : (e.className = S(v));
          else if (k == "style") {
            !Y(v) && fail(k);
            for (let [a, b] of E(v)) a == "cssText" ? fail(a) : b != N && (e.style[a] = S(b));
          } else if (/^(disabled|hidden|open)$/.test(k)) {
            e[k] = !!v;
            v ? sa(e, k, "") : e.removeAttribute(k);
          } else if (k == "href") {
            let u = su(v);
            !u && fail("url");
            sa(e, k, u);
          } else if (/^(id|type|role|title|(?:aria|data)-[a-z\d-]+)$/.test(k) || (g && /^[a-z][\w-]*$/i.test(k) && !/^(on|href)/i.test(k))) {
            sa(e, k, S(v));
          } else fail("attr:" + k);
        }
      }
      return addK(d, e, ks);
    },
    h = (t, c, ...k) => dom(false, t, P(c) ? { [_cn]: c } : c, ...k),
    svg = (t, p, ...k) => dom(true, t, p, ...k),
    mnt = (o, e) => (o.id && sa(e, "id", o.id), F(o.mount?.appendChild) && ((o.mount.textContent = ""), o.mount.appendChild(e)), e),
    putC = (a, c) => {
      let p = { [_cn]: a };
      c.claim && (p[_dc] = tx(c.claim));
      c.claimVal != N && (p[_dv] = tx(c.claimVal));
      return p;
    },
    ST = {
      version: "1.0.0",
      freezeline: (o) => {
        o = O(o);
        let w = o.width > 40 ? +o.width : 240,
          n = o.height >= 16 ? +o.height : 28,
          y = M.round(n / 2),
          g = o.gaps,
          f = o.side == _a || o.tone == _a || (!o.side && !o.tone && (!g || (I(g) && !g.length))),
          l = w - 8,
          r = [],
          d;
        if (f) d = "M4 " + y + "H" + (w - 4);
        else {
          let p = I(g) && g.length ? g.map((x) => lim(+x || 0, 0.02, 0.98)).sort((a, b) => a - b) : [];
          if (!p.length) for (let c = lim(M.round(+g || 32), 1, 64), i = 1; i <= c; i++) p.push(i / (c + 1));
          let m = lim((l / (p.length + 1)) * 0.19, 1, 2),
            u = 4,
            j = (a, b) => b > a && r.push("M" + a.toFixed(1) + " " + y + "H" + b.toFixed(1));
          for (let x of p) {
            let v = 4 + x * l;
            j(u, v - m);
            u = M.max(u, v + m);
          }
          j(u, w - 4);
          d = r.join(" ");
        }
        return mnt(
          o,
          svg(
            "svg",
            {
              [_cn]: cls("freezeline", o.className),
              viewBox: "0 0 " + w + " " + n,
              role: "img",
              "aria-label": tx(o.label, f ? "Unbroken stream" : "Stream with stalls")
            },
            svg("rect", { x: 4, y: y - 2, width: l, height: 4, rx: 2, fill: "#e6e3dc" }),
            svg("path", { d: d, stroke: f ? "#0b7a55" : "#5b6472", "stroke-width": 4, "stroke-linecap": f ? "round" : N, fill: "none" })
          )
        );
      },
      beforeAfter: (o) => {
        o = O(o);
        let j = (s, c, d) => {
            c = O(c);
            let k = [h(_s, _k + "tag", tx(c.tag, s == _a ? "BlindVPN" : "Normal VPN"))],
              g = c.gaps != N ? c.gaps : d;
            o.freezeline != false && c.freezeline != false && g != false && k.push(ST.freezeline({ side: s, gaps: g, label: c.lineLabel }));
            k.push(h(_st, putC(_k + "n", c), tx(c.value)));
            c.sub && k.push(h(_s, _k + "quiet", tx(c.sub)));
            return h(_d, { [_cn]: _k + "side", [_ds]: s }, k);
          },
          s = o.source || o.caption;
        return mnt(
          o,
          h(
            _d,
            { [_cn]: cls("ba", o.className), "data-st": o.stage != N ? tx(o.stage) : N },
            j(_b, o.before, 32),
            j(_a, o.after, 0),
            s ? h(_p, _k + "src", tx(s)) : N
          )
        );
      },
      bars: (o) => {
        o = O(o);
        let r = I(o.rows) ? o.rows : I(o.items) ? o.items : [_b, _a].flatMap((k) => (o[k] ? [A({ side: k }, O(o[k]))] : [])),
          m = +o.max > 0 ? +o.max : M.max(1, ...r.map((x) => M.max(0, +x?.value || 0)));
        return mnt(
          o,
          h(
            _d,
            cls("bars", o.className),
            r.map((x) => {
              x = O(x);
              let v = M.max(0, +x.value || 0),
                w = v ? lim(M.round((v / m) * 100), 4, 100) : 0;
              return h(
                _d,
                { [_cn]: _k + "bar-row", [_ds]: x.side == _a ? _a : _b },
                h(_s, _k + "tag", tx(x.label)),
                h(_d, _k + "bar-track", h(_s, { [_cn]: _k + "bar-fill", style: { width: w + "%" } })),
                h(_s, putC(_k + "bar-val", x), tx(x.text != N ? x.text : v))
              );
            })
          )
        );
      },
      scene: (o) => {
        o = O(o);
        let k = [];
        o.title && k.push(h("h3", N, tx(o.title)));
        (o.summary != N || o.value != N) && k.push(h(_st, putC(_k + "n", o), tx(o.summary ?? o.value)));
        o.bars && k.push(ST.bars(I(o.bars) ? { rows: o.bars } : o.bars));
        (o.note || o.source) && k.push(h(_p, _k + "src", tx(o.note || o.source)));
        return mnt(o, h("article", cls("scene", o.className), k));
      },
      ticket: (o) => {
        o = O(o);
        let l = I(o.lines) && o.lines.length ? o.lines : ["Paid today: $12", "Next charge: none", "Refund yourself: 1 click, 30 days", "Devices: 5"],
          c = O(o.cta),
          g = O(o.ghost),
          k = [
            h(_st, { [_cn]: _k + "price", id: o.priceId }, tx(o.price, "$12")),
            h(_p, { [_cn]: _k + "per", id: o.perId }, tx(o.per, "for 12 months, about $1 a month")),
            h("ul", _k + "receipt", l.map((x) => h("li", x?.id ? { id: x.id } : N, Y(x) ? (x.label ? x.label + ": " + tx(x.value) : tx(x.text)) : tx(x))))
          ];
        o.cta != false && k.push(h(_bt, A({ [_cn]: _k + "act", id: c.id, type: _bt }, F(c.onClick) && { onclick: c.onClick }), tx(c.label, "Get a year for $12")));
        o.note && k.push(h(_p, _k + "act-sub", tx(o.note)));
        g.label && k.push(h(g.href ? "a" : _bt, A({ [_cn]: _k + "ghost", id: g.id, [g.href ? "href" : "type"]: g.href || _bt }, F(g.onClick) && { onclick: g.onClick }), tx(g.label)));
        return mnt(o, h("article", cls("ticket", o.className), k));
      },
      membrane: (o) => {
        o = O(o);
        let b = o.body ?? o.children ?? o.content,
          k = I(b) ? b : b == N ? [] : [P(b) ? h(_p, N, b) : b];
        return mnt(
          o,
          h("details", { [_cn]: cls("membrane", o.className), open: o.open === true ? true : N }, h("summary", N, tx(o.title || o.summary, "Details")), k)
        );
      },
      bindClaims: (e, o) => {
        o = O(o);
        let d = e?.ownerDocument || doc(),
          s = F(e?.querySelectorAll) ? e : d,
          m = Y(o.measured) ? o.measured : N;
        if (!m) try { m = JSON.parse(d.getElementById("st-measured").textContent); } catch {}
        let r = [];
        for (let n of s?.querySelectorAll?.("[" + _dc + "]") || []) {
          let k = ga(n, _dc) || "",
            c = k ? m?.[k] : N,
            v = /[-+]?\d+(?:\.\d+)?/.exec(tx(ga(n, _dv) ?? n.textContent)),
            x = v ? +v[0] : NaN,
            a = c ? +c.after : NaN,
            f = !!(c && B(x) && B(a) && ((c.dir ? c.dir == "lower" : a < +c.before) ? x >= a : x <= a));
          sa(n, "data-claim-verified", S(f));
          r.push({ key: k, ok: f, value: B(x) ? x : N, after: B(a) ? a : N });
        }
        return { ok: r.length > 0 && r.every((c) => c.ok), measured: m, claims: r };
      }
    };

  R && ((R.Maat = R.Maat || {}).store = ST);
  typeof module < "u" && module?.exports && (module.exports = ST);
})(typeof globalThis < "u" ? globalThis : this);
