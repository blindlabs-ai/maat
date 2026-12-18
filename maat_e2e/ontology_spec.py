#!/usr/bin/env python3
"""Maat Ontology Spec Loader: In-Page Natural Declarations + Client Contract Files.

Ben L. Titzer (Virgil / Wizard) closed-world design:
  Zero product hardcoding in Maat core. Every domain token, DOM owner,
  delegate, adapter marker, and UI action enters ContractIR from:
    1) Standard HTML5 attributes (<input pattern minlength maxlength>)
    2) Natural in-page Maat ontology (data-maat-* attrs + <script type="application/maat+json">)
    3) Optional client spec file (--contract <path> or sibling maat.contract.json)
    4) Automatic multi-language source inference in contract_ir.py.

Pure Python 3 stdlib, 100% 7-bit ASCII.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

_MAAT_JSON_SCRIPT_RE = re.compile(
    r"""<script\b([^>]*\btype\s*=\s*["']?application/maat\+json["']?[^>]*)>([\s\S]*?)</script>""",
    re.IGNORECASE,
)
_HTML_HEX_PATTERN_RE = re.compile(
    r"""^\^?([A-Za-z][A-Za-z0-9_-]{1,15}_)\[0-9a-fA-F\]\{(\d+)(?:,(\d+))?\}\$?$""",
)
_HTML_STRUCT_PATTERN_RE = re.compile(
    r"""^\^?([A-Z]{2,8}-)(?:\[[0-9A-Za-z-]+\]\{(\d+)\}-?){2,4}\$?$""",
)
_ROLE_VALUES = frozenset({"redeemable", "api_key", "session", "payout", "reference", "secret", "unknown"})


@dataclass(frozen=True, slots=True)
class MaatContractSpec:
    tokens: Tuple[Dict[str, Any], ...] = ()
    delegates: Tuple[str, ...] = ()
    dom_sinks: Tuple[str, ...] = ()
    adapter_markers: Tuple[str, ...] = ()
    actions: Tuple[Dict[str, Any], ...] = ()
    owners: Tuple[Tuple[str, str], ...] = ()
    consumers: Tuple[str, ...] = ()
    adapters: Tuple[str, ...] = ()
    secret_fields: Tuple[str, ...] = ()
    errors: Tuple[str, ...] = ()
    source: str = ""


def _clean_str_tuple(raw: Any, label: str, errors: List[str]) -> Tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        errors.append(f"{label} must be a list of non-empty strings")
        return ()
    out: List[str] = []
    for idx, item in enumerate(raw):
        if not isinstance(item, str) or not item.strip():
            errors.append(f"{label}[{idx}] must be a non-empty string")
            continue
        val = item.strip()
        if val not in out:
            out.append(val)
    return tuple(out)


def parse_token_shorthand(raw: str, source: str) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Parse data-maat-token='pfx:min[:max][:role]' (comma/whitespace separated)."""
    tokens: List[Dict[str, Any]] = []
    errors: List[str] = []
    for chunk in re.split(r"[\s,]+", raw.strip()):
        if not chunk:
            continue
        parts = chunk.split(":")
        if len(parts) < 2 or len(parts) > 4 or not parts[0]:
            errors.append(f"Invalid data-maat-token '{chunk}' (expected prefix:min[:max][:role])")
            continue
        pfx = parts[0]
        if not parts[1].isdigit():
            errors.append(f"Invalid data-maat-token min_len in '{chunk}'")
            continue
        lo = int(parts[1])
        hi = lo
        role = "redeemable"
        if len(parts) >= 3:
            if parts[2].isdigit():
                hi = int(parts[2])
            elif parts[2] in _ROLE_VALUES:
                role = parts[2]
            else:
                errors.append(f"Invalid data-maat-token segment '{parts[2]}' in '{chunk}'")
                continue
        if len(parts) == 4:
            if parts[3] in _ROLE_VALUES:
                role = parts[3]
            else:
                errors.append(f"Invalid data-maat-token role '{parts[3]}' in '{chunk}'")
                continue
        if hi < lo:
            errors.append(f"Invalid data-maat-token max_len < min_len in '{chunk}'")
            continue
        tokens.append({"prefix": pfx, "min_len": lo, "max_len": hi, "role": role, "source": source})
    return tokens, errors


def _validate_spec_dict(obj: Any, source: str, base_dir: Optional[Path] = None) -> MaatContractSpec:
    errors: List[str] = []
    if not isinstance(obj, dict):
        return MaatContractSpec(errors=(f"{source}: contract spec root must be a JSON object",), source=source)
    ver = obj.get("version", 1)
    if ver != 1 or isinstance(ver, bool):
        errors.append(f"{source}: contract spec version must be 1")

    tokens: List[Dict[str, Any]] = []
    raw_tokens = obj.get("tokens")
    if raw_tokens is not None:
        if not isinstance(raw_tokens, list):
            errors.append(f"{source}: tokens must be a list")
        else:
            for idx, item in enumerate(raw_tokens):
                if not isinstance(item, dict) or not isinstance(item.get("prefix"), str) or not item["prefix"]:
                    errors.append(f"{source}: tokens[{idx}].prefix must be a non-empty string")
                    continue
                pfx = item["prefix"]
                raw_lo = item.get("min_len", len(pfx))
                raw_hi = item.get("max_len", raw_lo)
                if isinstance(raw_lo, bool) or not isinstance(raw_lo, int) or raw_lo < len(pfx):
                    errors.append(f"{source}: tokens[{idx}].min_len must be an int >= len(prefix)")
                    continue
                if isinstance(raw_hi, bool) or not isinstance(raw_hi, int) or raw_hi < raw_lo:
                    errors.append(f"{source}: tokens[{idx}].max_len must be an int >= min_len")
                    continue
                role = str(item.get("role", "redeemable"))
                if role not in _ROLE_VALUES:
                    errors.append(f"{source}: tokens[{idx}].role '{role}' is unsupported")
                    continue
                tokens.append({
                    "prefix": pfx,
                    "min_len": raw_lo,
                    "max_len": raw_hi,
                    "role": role,
                    "source": source,
                })

    actions: List[Dict[str, Any]] = []
    raw_actions = obj.get("actions")
    if raw_actions is not None:
        if not isinstance(raw_actions, list):
            errors.append(f"{source}: actions must be a list")
        else:
            for idx, act in enumerate(raw_actions):
                if not isinstance(act, dict):
                    errors.append(f"{source}: actions[{idx}] must be an object")
                    continue
                bid = str(act.get("button_id") or "").strip().lstrip("#")
                kind = str(act.get("kind") or "copy").strip().lower()
                if not bid:
                    errors.append(f"{source}: actions[{idx}].button_id is required")
                    continue
                actions.append({
                    "button_id": bid,
                    "kind": kind,
                    "source_id": str(act.get("source_id") or "").strip().lstrip("#"),
                    "feedback_id": str(act.get("feedback_id") or "").strip().lstrip("#"),
                    "source": source,
                })

    owners: List[Tuple[str, str]] = []
    raw_owners = obj.get("owners")
    if isinstance(raw_owners, dict):
        for tid, own in raw_owners.items():
            if isinstance(tid, str) and tid.strip() and isinstance(own, str) and own.strip():
                owners.append((tid.strip().lstrip("#"), own.strip()))
    elif raw_owners is not None:
        errors.append(f"{source}: owners must be an object mapping target_id -> owner_name")

    def _resolve_paths(raw_list: Any, label: str) -> Tuple[str, ...]:
        vals = _clean_str_tuple(raw_list, f"{source}: {label}", errors)
        if base_dir is None:
            return vals
        out: List[str] = []
        for v in vals:
            p = Path(v)
            resolved = str(p if p.is_absolute() else (base_dir / p).resolve())
            if resolved not in out:
                out.append(resolved)
        return tuple(out)

    return MaatContractSpec(
        tokens=tuple(tokens),
        delegates=_clean_str_tuple(obj.get("delegates"), f"{source}: delegates", errors),
        dom_sinks=_clean_str_tuple(obj.get("dom_sinks"), f"{source}: dom_sinks", errors),
        adapter_markers=_clean_str_tuple(obj.get("adapter_markers"), f"{source}: adapter_markers", errors),
        actions=tuple(actions),
        owners=tuple(owners),
        consumers=_resolve_paths(obj.get("consumers"), "consumers"),
        adapters=_resolve_paths(obj.get("adapters"), "adapters"),
        secret_fields=_clean_str_tuple(obj.get("secret_fields"), f"{source}: secret_fields", errors),
        errors=tuple(errors),
        source=source,
    )


class _PageOntologyParser(HTMLParser):
    """Extract natural data-maat-* and HTML5 input pattern contracts from HTML."""

    def __init__(self, ui_path: str) -> None:
        super().__init__(convert_charrefs=True)
        self.ui_path = ui_path
        self.tokens: List[Dict[str, Any]] = []
        self.actions: List[Dict[str, Any]] = []
        self.owners: List[Tuple[str, str]] = []
        self.delegates: List[str] = []
        self.errors: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        amap = {k.lower(): (v or "") for k, v in attrs}
        t = tag.lower()
        eid = amap.get("id", "").strip()

        raw_tok = amap.get("data-maat-token", "").strip()
        if raw_tok:
            toks, errs = parse_token_shorthand(raw_tok, self.ui_path)
            self.tokens.extend(toks)
            self.errors.extend(errs)

        if t == "input":
            pat = amap.get("pattern", "").strip()
            if pat:
                m_hex = _HTML_HEX_PATTERN_RE.match(pat)
                if m_hex:
                    pfx = m_hex.group(1)
                    lo = len(pfx) + int(m_hex.group(2))
                    hi = len(pfx) + int(m_hex.group(3) or m_hex.group(2))
                    self.tokens.append({
                        "prefix": pfx, "min_len": lo, "max_len": hi,
                        "role": "redeemable", "source": self.ui_path,
                    })
                else:
                    m_st = _HTML_STRUCT_PATTERN_RE.match(pat)
                    if m_st:
                        pfx = m_st.group(1)
                        seg = int(m_st.group(2))
                        total = len(pfx) + seg * 2 + 1
                        self.tokens.append({
                            "prefix": pfx, "min_len": total, "max_len": total,
                            "role": "redeemable", "source": self.ui_path,
                        })

        act_kind = amap.get("data-maat-action", "").strip().lower()
        if act_kind and eid:
            self.actions.append({
                "button_id": eid,
                "kind": act_kind,
                "source_id": amap.get("data-maat-source", "").strip().lstrip("#"),
                "feedback_id": amap.get("data-maat-feedback", "").strip().lstrip("#"),
                "source": self.ui_path,
            })

        owner = amap.get("data-maat-owner", "").strip()
        if owner and eid:
            self.owners.append((eid, owner))
            if owner not in self.delegates:
                self.delegates.append(owner)


def extract_page_contract_spec(html: str, ui_path: str) -> MaatContractSpec:
    """Extract natural in-page contracts from data-maat-* attrs and application/maat+json blocks."""
    base_dir = Path(ui_path).resolve().parent if ui_path and Path(ui_path).exists() else None
    parser = _PageOntologyParser(ui_path)
    parser.feed(html)
    parser.close()

    specs: List[MaatContractSpec] = [
        MaatContractSpec(
            tokens=tuple(parser.tokens),
            delegates=tuple(parser.delegates),
            actions=tuple(parser.actions),
            owners=tuple(parser.owners),
            errors=tuple(parser.errors),
            source=ui_path,
        )
    ]
    for m in _MAAT_JSON_SCRIPT_RE.finditer(html):
        body = (m.group(2) or "").strip()
        if not body:
            continue
        line = html.count("\n", 0, m.start(2)) + 1
        src = f"{ui_path}:{line}"
        try:
            obj = json.loads(body)
        except Exception as exc:
            specs.append(MaatContractSpec(
                errors=(f"{src}: invalid application/maat+json block: {exc}",),
                source=src,
            ))
            continue
        specs.append(_validate_spec_dict(obj, src, base_dir=base_dir))
    return merge_contract_specs(*specs)


def load_contract_spec(path: Path) -> MaatContractSpec:
    """Load and validate a client maat.contract.json (or embedded contract block)."""
    resolved = path.resolve()
    try:
        raw = json.loads(resolved.read_text("utf-8"))
    except Exception as exc:
        return MaatContractSpec(
            errors=(f"{resolved}: failed to parse contract JSON: {exc}",),
            source=str(resolved),
        )
    if isinstance(raw, dict) and isinstance(raw.get("contract"), dict) and "steps" in raw:
        raw = raw["contract"]
    return _validate_spec_dict(raw, str(resolved), base_dir=resolved.parent)


def discover_contract_spec(ui_path: Optional[Path]) -> Optional[MaatContractSpec]:
    """Auto-discover sibling maat.contract.json beside the UI entrypoint."""
    if ui_path is None:
        return None
    base = ui_path.resolve().parent if ui_path.exists() else ui_path.parent
    cands = [base / "maat.contract.json"]
    if base.name in ("static", "public", "web", "templates"):
        cands.append(base.parent / "maat.contract.json")
    for cand in cands:
        if cand.is_file():
            return load_contract_spec(cand)
    return None


def merge_contract_specs(*specs: Optional[MaatContractSpec]) -> MaatContractSpec:
    """Deterministically union multiple MaatContractSpec sources."""
    tokens: List[Dict[str, Any]] = []
    delegates: List[str] = []
    dom_sinks: List[str] = []
    adapter_markers: List[str] = []
    actions: List[Dict[str, Any]] = []
    owners: List[Tuple[str, str]] = []
    consumers: List[str] = []
    adapters: List[str] = []
    secret_fields: List[str] = []
    errors: List[str] = []
    sources: List[str] = []

    seen_actions: set[Tuple[str, str, str, str]] = set()
    for sp in specs:
        if sp is None:
            continue
        if sp.source and sp.source not in sources:
            sources.append(sp.source)
        tokens.extend(sp.tokens)
        for d in sp.delegates:
            if d not in delegates:
                delegates.append(d)
        for s in sp.dom_sinks:
            if s not in dom_sinks:
                dom_sinks.append(s)
        for a in sp.adapter_markers:
            if a not in adapter_markers:
                adapter_markers.append(a)
        for act in sp.actions:
            key = (act.get("button_id", ""), act.get("kind", ""), act.get("source_id", ""), act.get("feedback_id", ""))
            if key not in seen_actions:
                seen_actions.add(key)
                actions.append(act)
        for ow in sp.owners:
            if ow not in owners:
                owners.append(ow)
        for c in sp.consumers:
            if c not in consumers:
                consumers.append(c)
        for ad in sp.adapters:
            if ad not in adapters:
                adapters.append(ad)
        for sf in sp.secret_fields:
            if sf not in secret_fields:
                secret_fields.append(sf)
        for er in sp.errors:
            if er not in errors:
                errors.append(er)

    return MaatContractSpec(
        tokens=tuple(tokens),
        delegates=tuple(delegates),
        dom_sinks=tuple(dom_sinks),
        adapter_markers=tuple(adapter_markers),
        actions=tuple(actions),
        owners=tuple(owners),
        consumers=tuple(consumers),
        adapters=tuple(adapters),
        secret_fields=tuple(secret_fields),
        errors=tuple(errors),
        source=",".join(sources),
    )


PLATONIC_RULE_AXIS: Dict[str, str] = {
    "MAAT-01": "CARRIER",
    "MAAT-02": "CARRIER",
    "MAAT-03": "CARRIER",
    "MAAT-04": "FLOW",
    "MAAT-05": "FLOW",
    "MAAT-06": "CARRIER",
    "MAAT-07": "CARRIER",
    "MAAT-08": "AUTH",
    "MAAT-09": "CARRIER",
    "MAAT-10": "CARRIER",
    "MAAT-11": "FLOW",
    "MAAT-12": "FLOW",
    "MAAT-13": "AUTH",
    "MAAT-14": "CARRIER",
    "MAAT-15": "FLOW",
    "MAAT-16": "AUTH",
    "MAAT-17": "AUTH",
    "MAAT-18": "FLOW",
    "MAAT-19": "CARRIER",
    "MAAT-20": "AUTH",
    "MAAT-21": "FLOW",
    "MAAT-22": "AUTH",
    "MAAT-23": "AUTH",
    "MAAT-24": "FLOW",
    "MAAT-25": "AUTH",
    "MAAT-26": "CARRIER",
    "MAAT-27": "FLOW",
    "MAAT-28a": "CARRIER",
    "MAAT-28b": "FLOW",
    "MAAT-28c": "FLOW",
    "MAAT-28d": "AUTH",
    "MAAT-28e": "FLOW",
    "MAAT-29": "FLOW",
    "MAAT-30": "FLOW",
    "MAAT-30a": "CARRIER",
    "MAAT-30b": "FLOW",
    "MAAT-30c": "FLOW",
    "MAAT-30d": "FLOW",
    "MAAT-30e": "AUTH",
}


def rule_to_platonic_axis(rule_id: str, subrule: str = "") -> str:
    """Project any MAAT rule or subrule ID onto its canonical Lean-proved Platonic axis."""
    sub = str(subrule or "").strip()
    if sub in PLATONIC_RULE_AXIS:
        return PLATONIC_RULE_AXIS[sub]
    rid = str(rule_id or "").strip()
    if rid in PLATONIC_RULE_AXIS:
        return PLATONIC_RULE_AXIS[rid]
    if "-" in rid:
        tail = rid.split("-", 1)[1]
        norm = f"MAAT-{tail}"
        if norm in PLATONIC_RULE_AXIS:
            return PLATONIC_RULE_AXIS[norm]
    return "FLOW"


def summarize_platonic_shape(findings: Sequence[Dict[str, Any]]) -> Dict[str, int]:
    """Compute exact non-negative 3-axis defect norm Phi(M) = CARRIER + FLOW + AUTH."""
    counts = {"CARRIER": 0, "FLOW": 0, "AUTH": 0}
    for f in findings:
        ax = rule_to_platonic_axis(str(f.get("rule", "")), str(f.get("subrule", "")))
        counts[ax] = counts.get(ax, 0) + 1
    counts["total_defect"] = counts["CARRIER"] + counts["FLOW"] + counts["AUTH"]
    return counts


__all__ = [
    "MaatContractSpec",
    "PLATONIC_RULE_AXIS",
    "discover_contract_spec",
    "extract_page_contract_spec",
    "load_contract_spec",
    "merge_contract_specs",
    "parse_token_shorthand",
    "rule_to_platonic_axis",
    "summarize_platonic_shape",
]
