#!/usr/bin/env python3
"""Maat-28 Typed Token-Contract IR, DOM Ownership, Adapter & Action Closure.

Ben L. Titzer (Virgil / Wizard) closed-world design:
  1) Zero product hardcoding: every token, DOM owner, delegate, adapter marker,
     and interactive action enters ContractIR naturally from HTML/JS/Python/Rust
     source, in-page ontology (data-maat-* / <script type="application/maat+json">),
     or optional client contract specs (maat.contract.json / --contract).
  2) Five O(N) algebraic closure laws (MAAT-28a/b/c/d/e).
  3) Live Wizard-style shadow probes (HTML maxlength + real JS classifier +
     DOM action/copy probes + truncated-token counterfactual knockout).

Pure Python 3 stdlib, 100% 7-bit ASCII.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Set, Tuple

from . import make_finding
from .action_probes import check_maat_28e_actions, run_dom_action_probe, validate_dom_action_step
from .ontology_spec import (
    MaatContractSpec,
    discover_contract_spec,
    extract_page_contract_spec,
    load_contract_spec,
    merge_contract_specs,
)

_HEX_REGEX_RE = re.compile(
    r"""(?:\^|\\b)([A-Za-z][A-Za-z0-9_-]{1,15}_)\[(?:0-9a-f(?:A-F)?|0-9A-F|a-f0-9|A-F0-9)\]\{(\d+)(?:,(\d+))?\}""",
)
_ELLIPSIS_PFX_RE = re.compile(r"""\b([A-Za-z][A-Za-z0-9_-]{1,15}_)\.\.\.""")
_STRUCT_CODE_RE = re.compile(
    r"""\^([A-Z]{2,8}-)(?:\[[0-9A-Za-z-]+\]\{(\d+)\}-?){2,4}\$""",
)
_RS_PREFIX_LEN_RE = re.compile(
    r"""strip_prefix\(\s*"([A-Za-z][A-Za-z0-9_-]{1,15}_)"\s*\)[\s\S]{0,180}?\.len\(\)\s*(?:!=|<|==)\s*(\d+)""",
)
_PY_MINT_HEX_RE = re.compile(
    r"""([A-Za-z_][A-Za-z0-9_]{0,30}\s*=\s*)?["']([A-Za-z][A-Za-z0-9_-]{1,15}_)["']\s*\+\s*secrets\.token_hex\((\d+)\)""",
)
_PY_FSTR_HEX_RE = re.compile(
    r"""([A-Za-z_][A-Za-z0-9_]{0,30}\s*=\s*)?f["']([A-Za-z][A-Za-z0-9_-]{1,15}_)\{secrets\.token_hex\((\d+)\)\}["']""",
)
_URL_RE = re.compile(r"""https?://[A-Za-z0-9.-]+(/[^"'\s<>`)]*)""")
_HASH_RE = re.compile(r"""#[a-z][a-z0-9_-]{1,31}""")
_JS_MAXLEN_OBJ_RE = re.compile(r"""\bmax[Ll]ength\s*[:=]\s*["']?(\d+)["']?""")
_DEFAULT_DOM_SINK_RE = re.compile(
    r"""\b(?:render[A-Z]\w*|tbl)\s*\(\s*(?:el|byId|document\.getElementById|\$)\(\s*["']([A-Za-z0-9_-]+)["']\s*\)"""
    r"""|(?:el|byId|document\.getElementById|\$)\(\s*["']([A-Za-z0-9_-]+)["']\s*\)\.replaceChildren\s*\(""",
)
_GENERIC_DELEGATE_RE = re.compile(
    r"""\b(?:dispatchEvent|CustomEvent|BroadcastChannel)\b"""
    r"""|\.(?:publish|emit|dispatch)\s*\("""
    r"""|\b(?:[A-Za-z_$][\w$]*[Ll]oaders|handlers|registry)\s*(?:\[|\.[A-Za-z_$])""",
)
_BASE_QUERY_SECRET_TERMS = (
    "api_key", "apikey", "token", "secret", "auth_key",
    "access_token", "password", "passwd", "pass_key", "passkey",
)
_SWALLOW_NON2XX_RE = re.compile(
    r"""if\s*\(\s*![A-Za-z_$][\w$]*\.ok\s*\)\s*(?:\{\s*)?return\s*(?:\[\]|\{\}|null|undefined|false)\s*;?""",
)
_REALTIME_OPEN_RE = re.compile(r"""\bnew\s+(?:WebSocket|EventSource)\s*\(""")
_REALTIME_CLOSE_RE = re.compile(r"""\.(?:close|unsubscribe|disconnect|abort)\s*\(""")
_GENERIC_ADAPTER_CLIENT_RE = re.compile(
    r"""(?:Authorization|X-API-Key|Bearer\s+)[\s\S]{0,600}?\bfetch\s*\("""
    r"""|\bfetch\s*\([\s\S]{0,600}?(?:Authorization|X-API-Key|Bearer\s+)"""
    r"""|\bnew\s+(?:WebSocket|EventSource)\s*\(""",
)
_FUNC_DECL_RE = re.compile(r"""\bfunction\s+([A-Za-z_$][\w$]*)\s*\(""")
_HASH_HANDLER_RE = re.compile(r"""["']#([a-z][a-z0-9_-]{1,31})["']""")


@dataclass(frozen=True, slots=True)
class TokenSpec:
    prefix: str
    min_len: int
    max_len: int
    role: str
    source: str


@dataclass(frozen=True, slots=True)
class InputSlot:
    file: str
    line: int
    elem_id: str
    input_type: str
    maxlength: Optional[int]
    placeholder: str
    label: str
    hinted_prefixes: Tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ProducerEmission:
    file: str
    line: int
    prefix: str
    target_paths: Tuple[str, ...]
    target_hashes: Tuple[str, ...]


@dataclass(frozen=True, slots=True)
class DomWriter:
    file: str
    line: int
    target_id: str
    fn_name: str
    delegates: bool


@dataclass(frozen=True, slots=True)
class ContractIR:
    tokens: Dict[str, TokenSpec]
    inputs: Tuple[InputSlot, ...]
    emissions: Tuple[ProducerEmission, ...]
    dom_writers: Tuple[DomWriter, ...]
    consumer_prefixes: FrozenSet[str]
    consumer_ids: FrozenSet[str]
    consumer_hashes: FrozenSet[str]
    consumer_routes: FrozenSet[str]
    spec: MaatContractSpec = MaatContractSpec()


def _merge_token(table: Dict[str, TokenSpec], spec: TokenSpec) -> None:
    prev = table.get(spec.prefix)
    if prev is None:
        table[spec.prefix] = spec
        return
    table[spec.prefix] = TokenSpec(
        prefix=spec.prefix,
        min_len=min(prev.min_len, spec.min_len),
        max_len=max(prev.max_len, spec.max_len),
        role=prev.role if prev.role != "unknown" else spec.role,
        source=prev.source,
    )


def _infer_role_from_context(lhs: str, pfx: str) -> str:
    low = f"{lhs} {pfx}".lower()
    if any(k in low for k in ("order", "trace", "job", "ref_id", "receipt")):
        return "reference"
    if any(k in low for k in ("live_", "test_", "api_key", "apikey", "key_", "sk_", "pk_")):
        return "api_key"
    return "redeemable"


def _infer_tokens_from_source(path: str, text: str, table: Dict[str, TokenSpec]) -> None:
    for m in _HEX_REGEX_RE.finditer(text):
        pfx = m.group(1)
        lo = len(pfx) + int(m.group(2))
        hi = len(pfx) + int(m.group(3) or m.group(2))
        _merge_token(table, TokenSpec(pfx, lo, hi, _infer_role_from_context("", pfx), path))
    for m in _STRUCT_CODE_RE.finditer(text):
        pfx = m.group(1)
        seg = int(m.group(2))
        total = len(pfx) + seg * 2 + 1
        _merge_token(table, TokenSpec(pfx, total, total, "redeemable", path))
    for m in _RS_PREFIX_LEN_RE.finditer(text):
        pfx, body_len = m.group(1), int(m.group(2))
        total = len(pfx) + body_len
        _merge_token(table, TokenSpec(pfx, total, total, _infer_role_from_context("", pfx), path))
    for pat in (_PY_MINT_HEX_RE, _PY_FSTR_HEX_RE):
        for m in pat.finditer(text):
            lhs, pfx, nbytes = m.group(1) or "", m.group(2), int(m.group(3))
            total = len(pfx) + nbytes * 2
            _merge_token(table, TokenSpec(pfx, total, total, _infer_role_from_context(lhs, pfx), path))


def _hinted_prefixes(text: str, known: Dict[str, TokenSpec]) -> Tuple[str, ...]:
    found: List[str] = []
    for pfx in sorted(known):
        if pfx in text and pfx not in found:
            found.append(pfx)
    return tuple(found)


class _HtmlSlotParser(HTMLParser):
    def __init__(self, path: str, known: Dict[str, TokenSpec]) -> None:
        super().__init__(convert_charrefs=True)
        self.path = path
        self.known = known
        self.ids: Set[str] = set()
        self.labels_by_for: Dict[str, str] = {}
        self._cur_for: Optional[str] = None
        self._cur_label: List[str] = []
        self._raw_inputs: List[Tuple[int, Dict[str, str], str]] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        amap = {k.lower(): (v or "") for k, v in attrs}
        if amap.get("id"):
            self.ids.add(amap["id"])
        t = tag.lower()
        if t == "label":
            self._cur_for = amap.get("for") or ""
            self._cur_label = []
        elif t == "input":
            line, _ = self.getpos()
            wrap_lbl = " ".join(self._cur_label).strip() if self._cur_for is not None else ""
            self._raw_inputs.append((line, amap, wrap_lbl))

    def handle_data(self, data: str) -> None:
        if self._cur_for is not None:
            self._cur_label.append(data.strip())

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "label" and self._cur_for is not None:
            txt = " ".join(p for p in self._cur_label if p).strip()
            if self._cur_for and txt:
                self.labels_by_for[self._cur_for] = txt
            self._cur_for = None
            self._cur_label = []

    def build_slots(self) -> List[InputSlot]:
        out: List[InputSlot] = []
        for line, amap, wrap_lbl in self._raw_inputs:
            eid = amap.get("id", "")
            itype = (amap.get("type") or "text").lower()
            if itype in ("hidden", "checkbox", "radio", "submit", "button"):
                continue
            raw_ml = amap.get("maxlength", "").strip()
            ml = int(raw_ml) if raw_ml.isdigit() else None
            ph = amap.get("placeholder", "")
            lbl = amap.get("aria-label", "") or self.labels_by_for.get(eid, "") or wrap_lbl
            extra_hint = " ".join(filter(None, (
                amap.get("data-maat-accepts", ""),
                amap.get("data-maat-token", ""),
                amap.get("pattern", ""),
            )))
            hints = _hinted_prefixes(f"{ph} {lbl} {extra_hint}", self.known)
            out.append(InputSlot(self.path, line, eid, itype, ml, ph, lbl, hints))
        return out


def _compile_delegate_re(extra_delegates: Sequence[str]) -> re.Pattern[str]:
    if not extra_delegates:
        return _GENERIC_DELEGATE_RE
    extra = "|".join(re.escape(d) for d in extra_delegates if d)
    return re.compile(_GENERIC_DELEGATE_RE.pattern + (f"|\\b(?:{extra})\\b" if extra else ""))


def _compile_sink_re(extra_sinks: Sequence[str]) -> re.Pattern[str]:
    if not extra_sinks:
        return _DEFAULT_DOM_SINK_RE
    extra = "|".join(re.escape(s) for s in extra_sinks if s)
    if not extra:
        return _DEFAULT_DOM_SINK_RE
    return re.compile(
        _DEFAULT_DOM_SINK_RE.pattern
        + r"""|\b(?:""" + extra + r""")\s*\(\s*(?:el|byId|document\.getElementById|\$)\(\s*["']([A-Za-z0-9_-]+)["']\s*\)"""
    )


def _extract_js_dom_writers(
    path: str,
    text: str,
    sink_re: re.Pattern[str],
    delegate_re: re.Pattern[str],
    owner_by_id: Dict[str, str],
) -> List[DomWriter]:
    writers: List[DomWriter] = []
    fn_spans: List[Tuple[int, int, str]] = []
    matches = list(_FUNC_DECL_RE.finditer(text))
    for i, m in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        fn_spans.append((m.start(), end, m.group(1)))
    for m in sink_re.finditer(text):
        pos = m.start()
        line = text.count("\n", 0, pos) + 1
        tid = next((g for g in m.groups() if g), "")
        if not tid:
            continue
        fn_name, body = "<module>", text[max(0, pos - 400):min(len(text), pos + 400)]
        for s, e, nm in fn_spans:
            if s <= pos < e:
                fn_name, body = nm, text[s:e]
                break
        owner_name = owner_by_id.get(tid, "")
        delegates = bool(delegate_re.search(body)) or bool(owner_name and owner_name in body)
        writers.append(DomWriter(path, line, tid, fn_name, delegates))
    return writers


def _extract_emissions(path: str, text: str, known: Dict[str, TokenSpec]) -> List[ProducerEmission]:
    """Infer emitted token + destination URL/hash pairs without hardcoding product names."""
    out: List[ProducerEmission] = []
    active_pfxs = [p for p in sorted(known) if known[p].role in ("redeemable", "api_key")]
    lines = text.splitlines()
    for idx, ln in enumerate(lines):
        pfxs = [p for p in active_pfxs if p in ln]
        for em_m in _ELLIPSIS_PFX_RE.finditer(ln):
            epfx = em_m.group(1)
            if epfx not in pfxs:
                pfxs.append(epfx)
        if not pfxs:
            continue
        window = "\n".join(lines[max(0, idx - 3):min(len(lines), idx + 12)])
        paths: List[str] = []
        hashes: List[str] = []
        for um in _URL_RE.finditer(window):
            raw_p = um.group(1).split("?", 1)[0]
            if "#" in raw_p:
                base_p, frag = raw_p.split("#", 1)
                if base_p and base_p not in paths:
                    paths.append(base_p)
                if frag and f"#{frag}" not in hashes:
                    hashes.append(f"#{frag}")
            elif raw_p and raw_p not in paths:
                paths.append(raw_p)
        for hm in _HASH_RE.finditer(window):
            if hm.group(0) not in hashes and not re.fullmatch(r"#[0-9a-f]{3,8}", hm.group(0), re.I):
                hashes.append(hm.group(0))
        if paths or hashes:
            for pfx in pfxs:
                out.append(ProducerEmission(path, idx + 1, pfx, tuple(paths), tuple(hashes)))
    return out


def build_contract_ir(
    html: str,
    ui_path: str,
    js_files: Sequence[Tuple[str, str]],
    server_files: Sequence[Path],
    consumer_files: Sequence[Path] = (),
    extra_tokens: Sequence[Dict[str, Any]] = (),
    contract_spec: Optional[MaatContractSpec] = None,
) -> ContractIR:
    """Single-pass builder producing immutable ContractIR with zero product hardcoding."""
    page_spec = extract_page_contract_spec(html, ui_path)
    merged_spec = merge_contract_specs(page_spec, contract_spec)

    tokens: Dict[str, TokenSpec] = {}
    for tok in list(merged_spec.tokens) + list(extra_tokens):
        if isinstance(tok, dict) and isinstance(tok.get("prefix"), str) and tok["prefix"]:
            pfx = tok["prefix"]
            lo = int(tok.get("min_len", len(pfx)))
            hi = int(tok.get("max_len", lo))
            _merge_token(tokens, TokenSpec(
                pfx, lo, hi, str(tok.get("role", "redeemable")), str(tok.get("source", "spec")),
            ))

    all_texts: List[Tuple[str, str]] = [(ui_path, html)] + list(js_files)
    srv_texts: List[Tuple[str, str]] = []
    for p in server_files:
        if p.is_file():
            txt = p.read_text("utf-8", errors="replace")
            srv_texts.append((str(p), txt))
            all_texts.append((str(p), txt))

    cons_pool: List[Path] = list(consumer_files)
    for cpath_str in merged_spec.consumers:
        cp = Path(cpath_str)
        if cp.is_file() and cp not in cons_pool:
            cons_pool.append(cp)
        elif cp.is_dir():
            for child in sorted(cp.rglob("*")):
                if child.is_file() and child.suffix.lower() in (".html", ".htm", ".js", ".mjs", ".ts", ".py", ".rs"):
                    if child not in cons_pool:
                        cons_pool.append(child)

    cons_texts: List[Tuple[str, str]] = []
    for p in cons_pool:
        if p.is_file():
            txt = p.read_text("utf-8", errors="replace")
            cons_texts.append((str(p), txt))
            all_texts.append((str(p), txt))

    for sp, txt in all_texts:
        _infer_tokens_from_source(sp, txt, tokens)

    inputs: List[InputSlot] = []
    seen_slots: Set[Tuple[str, int, str]] = set()
    dom_ids: Set[str] = set()

    def _add_slots(raw_slots: Sequence[InputSlot]) -> None:
        for s in raw_slots:
            key = (str(Path(s.file).resolve()) if Path(s.file).exists() else s.file, s.line, s.elem_id)
            if key not in seen_slots:
                seen_slots.add(key)
                inputs.append(s)

    p_main = _HtmlSlotParser(ui_path, tokens)
    p_main.feed(html)
    _add_slots(p_main.build_slots())
    dom_ids.update(p_main.ids)

    cons_prefixes: Set[str] = set()
    cons_hashes: Set[str] = set()
    cons_routes: Set[str] = set()
    for cp, txt in cons_texts:
        if cp.endswith((".html", ".htm")):
            pc = _HtmlSlotParser(cp, tokens)
            pc.feed(txt)
            _add_slots(pc.build_slots())
            dom_ids.update(pc.ids)
        for pfx in tokens:
            if pfx in txt:
                cons_prefixes.add(pfx)
        for hm in _HASH_HANDLER_RE.finditer(txt):
            cons_hashes.add("#" + hm.group(1))
        for rm in re.finditer(r"""["'](/[A-Za-z0-9_./-]*/api/[A-Za-z0-9_./-]+|/api/[A-Za-z0-9_./-]+)["']""", txt):
            cons_routes.add(rm.group(1))
    for jp, jtxt in js_files:
        for hm in _HASH_HANDLER_RE.finditer(jtxt):
            cons_hashes.add("#" + hm.group(1))
        for mm in _JS_MAXLEN_OBJ_RE.finditer(jtxt):
            win = jtxt[max(0, mm.start() - 220):min(len(jtxt), mm.end() + 220)]
            hints = _hinted_prefixes(win, tokens)
            if hints:
                ln = jtxt.count("\n", 0, mm.start()) + 1
                id_m = re.search(r"""\bid\s*[:=]\s*["']([A-Za-z0-9_-]+)["']""", win)
                _add_slots([InputSlot(jp, ln, id_m.group(1) if id_m else "js_input", "text", int(mm.group(1)), "", "", hints)])

    # Bind JS token validators to HTML InputSlots via tight local dataflow windows.
    js_bind_pool = list(js_files) + [(cp, ct) for cp, ct in cons_texts if cp.endswith((".js", ".mjs", ".ts"))]
    val_fn_re = re.compile(r"(?:classify|valid|parse|check|verify|lookup|redeem|infer|key|pass|token)", re.I)
    clf_pfxs_by_file: List[Tuple[str, Dict[str, Set[str]]]] = []
    for _jp, jtxt in js_bind_pool:
        fn_map: Dict[str, Set[str]] = {}
        ms = list(_FUNC_DECL_RE.finditer(jtxt))
        for idx_f, fm in enumerate(ms):
            fn_name = fm.group(1)
            if not val_fn_re.search(fn_name):
                continue
            end_f = ms[idx_f + 1].start() if idx_f + 1 < len(ms) else min(len(jtxt), fm.start() + 2400)
            fbody = jtxt[fm.start():end_f]
            fpfxs = {pfx for pfx, sp in tokens.items() if sp.role in ("redeemable", "api_key") and pfx in fbody}
            if fpfxs:
                fn_map[fn_name] = fpfxs
        clf_pfxs_by_file.append((jtxt, fn_map))

    bound_inputs: List[InputSlot] = []
    for slot in inputs:
        merged = set(slot.hinted_prefixes)
        if slot.elem_id:
            id_pat = re.compile(r"""["']""" + re.escape(slot.elem_id) + r"""["']""")
            for jtxt, fn_map in clf_pfxs_by_file:
                for im in id_pat.finditer(jtxt):
                    win = jtxt[max(0, im.start() - 80):min(len(jtxt), im.end() + 260)]
                    for pfx, sp in tokens.items():
                        if sp.role in ("redeemable", "api_key") and pfx in win:
                            merged.add(pfx)
                    for fn_nm, fpfxs in fn_map.items():
                        if f"{fn_nm}(" in win:
                            merged.update(fpfxs)
        bound_inputs.append(InputSlot(
            slot.file, slot.line, slot.elem_id, slot.input_type,
            slot.maxlength, slot.placeholder, slot.label, tuple(sorted(merged)),
        ))

    sink_re = _compile_sink_re(merged_spec.dom_sinks)
    delegate_re = _compile_delegate_re(merged_spec.delegates)
    owner_by_id = dict(merged_spec.owners)
    writers: List[DomWriter] = []
    for jp, jtxt in js_files:
        writers.extend(_extract_js_dom_writers(jp, jtxt, sink_re, delegate_re, owner_by_id))

    emissions: List[ProducerEmission] = []
    for sp, stxt in srv_texts + list(js_files):
        emissions.extend(_extract_emissions(sp, stxt, tokens))
    for em in emissions:
        for _cp, ctxt in cons_texts:
            if em.prefix in ctxt:
                cons_prefixes.add(em.prefix)

    return ContractIR(
        tokens=tokens,
        inputs=tuple(bound_inputs),
        emissions=tuple(emissions),
        dom_writers=tuple(writers),
        consumer_prefixes=frozenset(cons_prefixes),
        consumer_ids=frozenset(dom_ids),
        consumer_hashes=frozenset(cons_hashes),
        consumer_routes=frozenset(cons_routes),
        spec=merged_spec,
    )


def _compile_query_secret_re(extra_fields: Sequence[str]) -> re.Pattern[str]:
    terms = list(_BASE_QUERY_SECRET_TERMS)
    for f in extra_fields:
        if f and f not in terms:
            terms.append(f)
    body = "|".join(re.escape(t) for t in terms)
    return re.compile(r"""[?&](?:""" + body + r""")\s*=\s*["']?\s*\+""", re.IGNORECASE)


def check_maat_28(
    html: str,
    ui_path: str,
    js_files: Sequence[Tuple[str, str]],
    server_files: Sequence[Path],
    *,
    consumer_files: Sequence[Path] = (),
    adapter_files: Sequence[Path] = (),
    extra_tokens: Sequence[Dict[str, Any]] = (),
    contract_spec: Optional[MaatContractSpec] = None,
) -> List[Dict[str, str]]:
    """Run MAAT-28a/b/c/d/e typed closure laws over producer, consumer, adapters & UI actions."""
    ir = build_contract_ir(
        html, ui_path, js_files, server_files,
        consumer_files=consumer_files,
        extra_tokens=extra_tokens,
        contract_spec=contract_spec,
    )
    findings: List[Dict[str, str]] = []

    for err in ir.spec.errors:
        findings.append(make_finding(
            "MAAT-28",
            "MAAT-28-spec",
            err,
            "Fix the in-page data-maat-* / application/maat+json declaration or maat.contract.json schema.",
            ui_path,
            "1",
        ))

    # MAAT-28a: InputCapacityLaw (maxlength >= required token max_len)
    for slot in ir.inputs:
        if slot.maxlength is None or slot.maxlength <= 0:
            continue
        for pfx in slot.hinted_prefixes:
            spec = ir.tokens.get(pfx)
            if spec and slot.maxlength < spec.max_len:
                findings.append(make_finding(
                    "MAAT-28",
                    "MAAT-28a",
                    f"Input #{slot.elem_id or 'unnamed'} has maxlength={slot.maxlength}, truncating '{pfx}' tokens (requires >= {spec.max_len} chars).",
                    f"Raise maxlength on #{slot.elem_id or 'input'} to at least {max(spec.max_len, 160)} or remove maxlength.",
                    slot.file,
                    str(slot.line),
                ))

    # MAAT-28b: ProducerConsumerClosureLaw (when consumer surfaces are supplied or declared in spec)
    has_consumers = bool(consumer_files or ir.spec.consumers)
    if has_consumers:
        seen_28b: Set[Tuple[str, str]] = set()
        for em in ir.emissions:
            if em.prefix not in ir.consumer_prefixes and ("pfx", em.prefix) not in seen_28b:
                seen_28b.add(("pfx", em.prefix))
                findings.append(make_finding(
                    "MAAT-28",
                    "MAAT-28b",
                    f"Producer emits '{em.prefix}' token referencing {list(em.target_paths)}, but no consumer file accepts '{em.prefix}'.",
                    f"Add '{em.prefix}' handling to consumer UI classifier and lookup/auth endpoint.",
                    em.file,
                    str(em.line),
                ))
            for h in em.target_hashes:
                anchor = h.lstrip("#")
                if anchor not in ir.consumer_ids and h not in ir.consumer_hashes and ("hash", h) not in seen_28b:
                    seen_28b.add(("hash", h))
                    findings.append(make_finding(
                        "MAAT-28",
                        "MAAT-28b",
                        f"Producer emits fragment target '{h}', but consumer UI neither declares id='{anchor}' nor handles '{h}'.",
                        f"Add id='{anchor}' or a location.hash handler for '{h}' on the consumer page.",
                        em.file,
                        str(em.line),
                    ))

    # MAAT-28c: SingleWriterDomOwnershipLaw (split-writer container/table collision detection)
    by_target: Dict[str, List[DomWriter]] = {}
    for w in ir.dom_writers:
        by_target.setdefault(w.target_id, []).append(w)
    for tid, wlist in sorted(by_target.items()):
        non_delegating_files = {w.file for w in wlist if not w.delegates}
        if len(non_delegating_files) > 1:
            first = wlist[0]
            files_str = ", ".join(sorted(Path(f).name for f in non_delegating_files))
            findings.append(make_finding(
                "MAAT-28",
                "MAAT-28c",
                f"Split-writer DOM collision on #{tid}: multiple files ({files_str}) render into #{tid} without delegating through a single dispatcher.",
                f"Delegate all #{tid} renders through one authoritative loader, event channel, or data-maat-owner dispatcher.",
                first.file,
                str(first.line),
            ))

    # MAAT-28d: ClientAdapterContractLaw (explicit --adapter, spec.adapters, or generic client modules)
    adapter_pool: List[Tuple[str, str]] = []
    seen_ap: Set[str] = set()
    adap_paths: List[Path] = list(adapter_files)
    for ap_str in ir.spec.adapters:
        ap = Path(ap_str)
        if ap.is_file() and ap not in adap_paths:
            adap_paths.append(ap)
        elif ap.is_dir():
            for child in sorted(ap.rglob("*.js")):
                if child.is_file() and child not in adap_paths:
                    adap_paths.append(child)
    for p in adap_paths:
        if p.is_file() and str(p) not in seen_ap:
            seen_ap.add(str(p))
            adapter_pool.append((str(p), p.read_text("utf-8", errors="replace")))

    marker_re = (
        re.compile("|".join(re.escape(m) for m in ir.spec.adapter_markers if m))
        if ir.spec.adapter_markers
        else None
    )
    for jp, jtxt in js_files:
        if jp not in seen_ap and (
            (marker_re is not None and marker_re.search(jtxt))
            or _GENERIC_ADAPTER_CLIENT_RE.search(jtxt)
        ):
            seen_ap.add(jp)
            adapter_pool.append((jp, jtxt))

    query_secret_re = _compile_query_secret_re(ir.spec.secret_fields)
    for ap, atxt in adapter_pool:
        for m in query_secret_re.finditer(atxt):
            ln = atxt.count("\n", 0, m.start()) + 1
            findings.append(make_finding(
                "MAAT-28",
                "MAAT-28d",
                "Client adapter transmits credential/token in URL query string instead of Authorization/X-API-Key header.",
                "Move credentials into Authorization: Bearer or X-API-Key HTTP headers.",
                ap,
                str(ln),
            ))
        for m in _SWALLOW_NON2XX_RE.finditer(atxt):
            ln = atxt.count("\n", 0, m.start()) + 1
            findings.append(make_finding(
                "MAAT-28",
                "MAAT-28d",
                "Client adapter swallows non-2xx HTTP status (e.g. 422 / 401) into empty fallback.",
                "Throw an Error or return { ok: false, status } so callers see upstream errors.",
                ap,
                str(ln),
            ))
        if _REALTIME_OPEN_RE.search(atxt) and not _REALTIME_CLOSE_RE.search(atxt):
            findings.append(make_finding(
                "MAAT-28",
                "MAAT-28d",
                "Realtime client adapter opens WebSocket/EventSource without exposing close/unsubscribe/disconnect teardown.",
                "Provide and wire a teardown method calling .close() / unsubscribe() to prevent socket leaks.",
                ap,
                "1",
            ))

    # MAAT-28e: ActionFeedbackAndSinkClosureLaw (copy buttons, phantom lookup sinks, hidden scope sinks)
    findings.extend(check_maat_28e_actions(html, ui_path, js_files, ir.spec))

    return findings


def run_dom_input_probe(
    step: Dict[str, Any],
    token_value: str,
    spec_dir: Path,
) -> Tuple[bool, str]:
    """Wizard-style live shadow probe: verify real HTML maxlength & JS classifier on a live minted token."""
    raw_html_file = str(step.get("html_file") or "")
    input_id = str(step.get("input_id") or "").lstrip("#")
    if not raw_html_file or not input_id:
        return False, "dom_input_check requires html_file and input_id"
    hp = Path(raw_html_file)
    if not hp.is_absolute():
        hp = (spec_dir / hp).resolve()
    if not hp.is_file():
        return False, f"dom_input_check html_file not found: {hp}"
    parser = _HtmlSlotParser(str(hp), {})
    parser.feed(hp.read_text("utf-8", errors="replace"))
    slot = next((s for s in parser.build_slots() if s.elem_id == input_id), None)
    if slot is None:
        return False, f"input #{input_id} not found in {hp.name}"
    if slot.maxlength is not None and slot.maxlength < len(token_value):
        return False, f"input #{input_id} maxlength={slot.maxlength} truncates live {len(token_value)}-char token"

    clf = step.get("js_classifier")
    if isinstance(clf, dict) and clf.get("file") and clf.get("fn"):
        jp = Path(str(clf["file"]))
        if not jp.is_absolute():
            jp = (spec_dir / jp).resolve()
        if not jp.is_file():
            return False, f"js_classifier file not found: {jp}"
        node_bin = shutil.which("node")
        if not node_bin:
            return False, "node binary unavailable for js_classifier probe"
        fn_name = str(clf["fn"])
        expect_kind = clf.get("expect_kind")
        trunc_tok = token_value[: max(1, len(token_value) - 4)]
        probe_js = (
            "import * as mod from " + json.dumps(jp.as_uri()) + ";\n"
            "const fn = mod[" + json.dumps(fn_name) + "];\n"
            "if (typeof fn !== 'function') { console.error('missing_fn'); process.exit(2); }\n"
            "const full = fn(" + json.dumps(token_value) + ");\n"
            "const trunc = fn(" + json.dumps(trunc_tok) + ");\n"
            "console.log(JSON.stringify({ full, trunc }));\n"
        )
        proc = subprocess.run(
            [node_bin, "--input-type=module", "-e", probe_js],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode != 0:
            return False, f"js_classifier failed ({proc.returncode}): {proc.stderr.strip()[:160]}"
        out_obj = json.loads(proc.stdout.strip().splitlines()[-1])
        full_res, trunc_res = out_obj.get("full"), out_obj.get("trunc")
        full_kind = full_res.get("kind") if isinstance(full_res, dict) else full_res
        trunc_kind = trunc_res.get("kind") if isinstance(trunc_res, dict) else trunc_res
        if expect_kind is not None:
            if full_kind != expect_kind:
                return False, f"js_classifier {fn_name}(token) returned {full_kind!r}, expected {expect_kind!r}"
            if step.get("assert_truncated_rejected") and trunc_kind == expect_kind:
                return False, f"js_classifier {fn_name}(truncated) still matched {expect_kind!r}"
        elif not full_kind or full_kind == "invalid":
            return False, f"js_classifier {fn_name}(token) rejected live token ({full_res!r})"
    return True, "ok"


def validate_dom_step(raw: Dict[str, Any], label: str) -> Dict[str, Any]:
    """Validate declarative kind='dom_input_check' or kind='dom_action_check' steps."""
    if raw.get("kind") == "dom_action_check":
        return validate_dom_action_step(raw, label)
    sid = raw.get("id", "")
    if not isinstance(sid, str) or not sid or not re.match(r"^[A-Za-z0-9_.-]+$", sid):
        raise ValueError(f"{label}.id must match [A-Za-z0-9_.-]+")
    hf = raw.get("html_file")
    iid = raw.get("input_id")
    tok = raw.get("token")
    if not isinstance(hf, str) or not hf.strip():
        raise ValueError(f"{label}.html_file must be a non-empty string")
    if not isinstance(iid, str) or not iid.strip():
        raise ValueError(f"{label}.input_id must be a non-empty string")
    if not isinstance(tok, str) or not tok.strip():
        raise ValueError(f"{label}.token must be a non-empty string")
    out: Dict[str, Any] = {
        "id": sid,
        "kind": "dom_input_check",
        "method": "DOM",
        "path": f"{hf}#{iid.lstrip('#')}",
        "mutating": False,
        "idempotent_check": False,
        "html_file": hf.strip(),
        "input_id": iid.strip().lstrip("#"),
        "token": tok.strip(),
        "assert_truncated_rejected": bool(raw.get("assert_truncated_rejected", True)),
    }
    if isinstance(raw.get("js_classifier"), dict):
        out["js_classifier"] = dict(raw["js_classifier"])
    return out


def run_dom_step(
    step: Dict[str, Any],
    scope: Dict[str, Any],
    spec_dir: Path,
    render_fn: Any,
) -> Tuple[bool, str]:
    """Unified Wizard DOM step dispatcher for contract_runner.py."""
    if step.get("kind") == "dom_action_check":
        seed_raw = step.get("seed_text") or {}
        seed_rendered = {k: str(render_fn(v, scope)) for k, v in seed_raw.items()}
        exp_raw = str(step.get("expect_clipboard") or "")
        exp_rendered = str(render_fn(exp_raw, scope)) if exp_raw else ""
        return run_dom_action_probe(step, spec_dir, rendered_seed=seed_rendered, rendered_expect=exp_rendered)
    tok_val = render_fn(step["token"], scope)
    return run_dom_input_probe(step, str(tok_val), spec_dir)


def validate_truncated_ko(raw_tt: Any, val_step_fn: Any, norm_status_fn: Any) -> List[Dict[str, Any]]:
    """Validate declarative knockouts.truncated_token list."""
    items = raw_tt if isinstance(raw_tt, list) else [raw_tt]
    if not items:
        raise ValueError("knockouts.truncated_token must not be empty")
    out: List[Dict[str, Any]] = []
    for idx, it in enumerate(items):
        lbl = f"knockouts.truncated_token[{idx}]"
        if not isinstance(it, dict) or not isinstance(it.get("token_var"), str) or not it["token_var"]:
            raise ValueError(f"{lbl}.token_var must be a non-empty string")
        ps = val_step_fn(it.get("probe_step"), f"{lbl}.probe_step", req_id=False, def_status=[400, 401, 403, 404, 422])
        ent: Dict[str, Any] = {
            "token_var": it["token_var"],
            "probe_step": ps,
            "expect_status": norm_status_fn(it.get("expect_status"), [400, 401, 403, 404, 422], f"{lbl}.expect_status"),
        }
        if isinstance(it.get("truncate_to"), int) and not isinstance(it.get("truncate_to"), bool):
            ent["truncate_to"] = int(it["truncate_to"])
        out.append(ent)
    return out


def run_truncated_token_ko(
    spec_items: Sequence[Dict[str, Any]],
    scope: Dict[str, Any],
    base_url: str,
    consumer_url: str,
    call_step_fn: Any,
    auth_hdr: str,
    auth_tok: Optional[str],
    timeout: float,
    secrets: List[str],
) -> Dict[str, Any]:
    """6th knockout: send minted token[:-4] to consumer endpoint and assert fail-closed 4xx."""
    checks: List[Dict[str, Any]] = []
    fails: List[str] = []
    for item in spec_items:
        var_name = str(item.get("token_var") or "")
        orig_val = scope.get(var_name)
        if not isinstance(orig_val, str) or len(orig_val) < 8:
            checks.append({"var": var_name, "passed": False, "status": 0})
            fails.append(f"truncated_token missing/short variable '{var_name}'")
            continue
        trunc_len = int(item.get("truncate_to") or (len(orig_val) - 4))
        trunc_val = orig_val[: max(1, min(trunc_len, len(orig_val) - 1))]
        ko_scope = dict(scope)
        ko_scope[var_name] = trunc_val
        probe = item["probe_step"]
        tgt = consumer_url if probe.get("target") == "consumer" and consumer_url else base_url
        res, rerr = call_step_fn(tgt, probe, ko_scope, auth_hdr, auth_tok, timeout, secrets)
        exp = item.get("expect_status") or [400, 401, 403, 404, 422]
        if res is None:
            checks.append({"var": var_name, "passed": False, "status": 0})
            fails.append(f"truncated_token probe render failed: {rerr}")
            continue
        ok = (not res.error) and (res.status in exp)
        if isinstance(res.parsed_json, dict) and res.parsed_json.get("ok") is True:
            ok = False
        checks.append({"var": var_name, "path": probe["path"], "passed": ok, "status": res.status})
        if not ok:
            fails.append(f"{probe['path']} accepted or mis-handled truncated '{var_name}' (HTTP {res.status})")
    passed = bool(checks) and not fails
    return {"name": "truncated_token", "passed": passed, "checks": checks, "detail": "ok" if passed else "; ".join(fails)}


__all__ = [
    "ContractIR",
    "DomWriter",
    "InputSlot",
    "MaatContractSpec",
    "ProducerEmission",
    "TokenSpec",
    "build_contract_ir",
    "check_maat_28",
    "discover_contract_spec",
    "extract_page_contract_spec",
    "load_contract_spec",
    "merge_contract_specs",
    "run_dom_action_probe",
    "run_dom_input_probe",
    "run_dom_step",
    "run_truncated_token_ko",
    "validate_dom_action_step",
    "validate_dom_step",
    "validate_truncated_ko",
]
