#!/usr/bin/env python3
"""Maat-28e Action/Copy Closure Law & Wizard Live DOM Action Probes.

Ben L. Titzer (Virgil / Wizard) closed-world verification:
  1) Builds a DOM Visibility Scope Graph directly from any HTML page (zero spec required).
  2) Statically verifies every Copy / interactive action handler against:
       - Phantom lookup-table properties (e.g. ui.missingProp === undefined)
       - Missing DOM element IDs
       - Cross-scope / hidden-container / collapsed-<details> feedback sinks
       - Unhandled navigator.clipboard.writeText rejections
  3) Executes live Wizard-style Node shadow DOM action probes (kind='dom_action_check')
     including a counterfactual clipboard-rejection knockout.

Zero product hardcoding. Pure Python 3 stdlib, 100% 7-bit ASCII.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from . import make_finding
from .ontology_spec import MaatContractSpec

_VOID_TAGS = frozenset({
    "area", "base", "br", "col", "embed", "hr", "img", "input",
    "link", "meta", "param", "source", "track", "wbr",
})
_ID_ARRAY_RE = re.compile(
    r"""\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*\[([\s\S]{1,4000}?)\]\s*;""",
)
_FROM_ENTRIES_MAP_RE = re.compile(
    r"""\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*Object\.fromEntries\(\s*([A-Za-z_$][\w$]*)\.map\(""",
)
_GRAB_ELS_ARRAY_RE = re.compile(
    r"""\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:grabEls|collectEls|getEls)\s*\(""",
)
_OBJ_GET_BY_ID_RE = re.compile(
    r"""\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*\{([\s\S]{1,3000}?)\}""",
)
_PROP_BY_ID_RE = re.compile(
    r"""([A-Za-z_$][\w$]*)\s*:\s*(?:doc|document)?\.?getElementById\(\s*["']([A-Za-z0-9_-]+)["']\s*\)|([A-Za-z_$][\w$]*)\s*:\s*\$\(\s*["']([A-Za-z0-9_-]+)["']\s*\)""",
)
_LOCAL_EL_ALIAS_RE = re.compile(
    r"""\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:(?:doc|document)\.)?(?:getElementById|\$)\(\s*["']([A-Za-z0-9_-]+)["']\s*\)""",
)
_FUNC_DEF_RE = re.compile(
    r"""(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)\s*\{""",
)
_CLICK_LISTENER_RE = re.compile(
    r"""([A-Za-z_$][\w$.]*)\s*\.addEventListener\(\s*["']click["']\s*,\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*\{""",
)
_CLICK_TUPLE_RE = re.compile(
    r"""\[\s*([A-Za-z_$][\w$.]*)\s*,\s*["']click["']\s*,\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*\{""",
)
_STR_LIT_RE = re.compile(r"""["']([A-Za-z0-9_-]+)["']""")
_CLIP_CALL_RE = re.compile(r"""navigator\.clipboard\??\.writeText\s*\(|execCommand\s*\(\s*["']copy["']\s*\)""")
_CATCH_RE = re.compile(r"""\bcatch\s*(?:\(|\{)|\.catch\s*\(""")
_TEXT_ASSIGN_RE = re.compile(r"""([A-Za-z_$][\w$.]*)\.textContent\s*=""")
_SET_TEXT_CALL_RE = re.compile(r"""\b(?:setText|setStatus|showStatus)\s*\(\s*([^,()]+),""")
_DIRECT_ID_RE = re.compile(r"""(?:(?:doc|document)\.)?(?:getElementById|\$)\(\s*["']([A-Za-z0-9_-]+)["']\s*\)""")
_MEMBER_EXPR_RE = re.compile(r"""^([A-Za-z_$][\w$]*)\.([A-Za-z_$][\w$]*)$""")
_IDENT_ONLY_RE = re.compile(r"""^[A-Za-z_$][\w$]*$""")


@dataclass(frozen=True, slots=True)
class DomNodeInfo:
    tag: str
    line: int
    elem_id: str
    text: str
    attrs: Dict[str, str]
    hidden_ancestors: Tuple[str, ...]
    closed_details: Tuple[str, ...]


@dataclass(frozen=True, slots=True)
class DomScopeGraph:
    path: str
    nodes: Dict[str, DomNodeInfo]
    elements_ordered: Tuple[DomNodeInfo, ...]


class _DomScopeGraphParser(HTMLParser):
    """Single-pass HTMLParser recording visibility scopes for every element with an id."""

    def __init__(self, path: str) -> None:
        super().__init__(convert_charrefs=True)
        self.path = path
        # stack item: (tag, elem_id, is_hidden, is_closed_details, text_buf, line, attrs)
        self._stack: List[Tuple[str, str, bool, bool, List[str], int, Dict[str, str]]] = []
        self.nodes: Dict[str, DomNodeInfo] = {}
        self.ordered: List[DomNodeInfo] = []

    def _current_scopes(self) -> Tuple[Tuple[str, ...], Tuple[str, ...]]:
        hid: List[str] = []
        det: List[str] = []
        for idx, (tag, eid, is_h, is_d, _tb, _ln, _am) in enumerate(self._stack):
            label = eid or f"{tag}@{idx}"
            if is_h:
                hid.append(label)
            if is_d:
                det.append(label)
        return tuple(hid), tuple(det)

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        amap = {k.lower(): ("" if v is None else v) for k, v in attrs}
        eid = amap.get("id", "").strip()
        is_hidden = "hidden" in amap
        is_closed_details = t == "details" and "open" not in amap
        line, _ = self.getpos()
        if t in _VOID_TAGS:
            if eid:
                h_anc, d_anc = self._current_scopes()
                info = DomNodeInfo(t, line, eid, "", amap, h_anc, d_anc)
                self.nodes[eid] = info
                self.ordered.append(info)
            return
        self._stack.append((t, eid, is_hidden, is_closed_details, [], line, amap))

    def handle_startendtag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        amap = {k.lower(): ("" if v is None else v) for k, v in attrs}
        eid = amap.get("id", "").strip()
        if eid:
            line, _ = self.getpos()
            h_anc, d_anc = self._current_scopes()
            info = DomNodeInfo(t, line, eid, "", amap, h_anc, d_anc)
            self.nodes[eid] = info
            self.ordered.append(info)

    def handle_data(self, data: str) -> None:
        if self._stack and data:
            self._stack[-1][4].append(data)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in _VOID_TAGS:
            return
        for idx in range(len(self._stack) - 1, -1, -1):
            if self._stack[idx][0] == t:
                popped = self._stack[idx:]
                del self._stack[idx:]
                for ptag, eid, _ish, _isd, tbuf, line, amap in reversed(popped):
                    if eid:
                        h_anc, d_anc = self._current_scopes()
                        txt = " ".join(" ".join(tbuf).split())
                        info = DomNodeInfo(ptag, line, eid, txt, amap, h_anc, d_anc)
                        self.nodes[eid] = info
                        self.ordered.append(info)
                return


def parse_dom_scope_graph(html: str, path: str) -> DomScopeGraph:
    p = _DomScopeGraphParser(path)
    p.feed(html)
    p.close()
    return DomScopeGraph(path=path, nodes=p.nodes, elements_ordered=tuple(p.ordered))


def check_sink_visibility(graph: DomScopeGraph, trigger_id: str, sink_id: str) -> Tuple[bool, str]:
    """Return (visible, reason) proving whether sink_id is visible when trigger_id is clicked."""
    sink = graph.nodes.get(sink_id)
    if sink is None:
        return False, f"feedback sink #{sink_id} does not exist in DOM"
    trig = graph.nodes.get(trigger_id)
    if trig is None:
        return True, "ok"
    trig_det = set(trig.closed_details)
    extra_det = [d for d in sink.closed_details if d not in trig_det]
    if extra_det:
        return False, f"feedback sink #{sink_id} is inside collapsed <details #{extra_det[0]}> while #{trigger_id} is outside"
    trig_hid = set(trig.hidden_ancestors)
    extra_hid = [h for h in sink.hidden_ancestors if h not in trig_hid]
    if extra_hid:
        return False, f"feedback sink #{sink_id} is inside hidden container #{extra_hid[0]} outside #{trigger_id}'s active scope"
    return True, "ok"


def _extract_brace_block(text: str, open_idx: int) -> Tuple[str, int]:
    """Return balanced { ... } substring starting at open_idx and end index."""
    n = len(text)
    depth = 0
    in_str: Optional[str] = None
    esc = False
    i = open_idx
    while i < n:
        ch = text[i]
        if in_str is not None:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == in_str:
                in_str = None
        else:
            if ch in ("'", '"', "`"):
                in_str = ch
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return text[open_idx:i + 1], i + 1
        i += 1
    return text[open_idx:min(n, open_idx + 1200)], min(n, open_idx + 1200)


def _split_top_args(arg_str: str) -> List[str]:
    out: List[str] = []
    buf: List[str] = []
    depth = 0
    in_str: Optional[str] = None
    esc = False
    for ch in arg_str:
        if in_str is not None:
            buf.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == in_str:
                in_str = None
        else:
            if ch in ("'", '"', "`"):
                in_str = ch
                buf.append(ch)
            elif ch in "([{":
                depth += 1
                buf.append(ch)
            elif ch in ")]}":
                depth = max(0, depth - 1)
                buf.append(ch)
            elif ch == "," and depth == 0:
                out.append("".join(buf).strip())
                buf = []
            else:
                buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        out.append(tail)
    return out


def _extract_lookup_maps(jtxt: str) -> Tuple[Dict[str, Dict[str, str]], Dict[str, str]]:
    """Extract static DOM lookup objects (ui/els) and local element variable aliases."""
    arr_vals: Dict[str, List[str]] = {}
    for m in _ID_ARRAY_RE.finditer(jtxt):
        arr_vals[m.group(1)] = _STR_LIT_RE.findall(m.group(2))

    maps: Dict[str, Dict[str, str]] = {}
    for m in _FROM_ENTRIES_MAP_RE.finditer(jtxt):
        obj_name, arr_name = m.group(1), m.group(2)
        if arr_name in arr_vals:
            maps[obj_name] = {k: k for k in arr_vals[arr_name]}

    # Support grabEls helper pattern: function grabEls(){ const ids=[...]; return Object.fromEntries(...); }
    for fm in _FUNC_DEF_RE.finditer(jtxt):
        fn_name = fm.group(1)
        body, _ = _extract_brace_block(jtxt, fm.end() - 1)
        if "getElementById" in body:
            lits = _STR_LIT_RE.findall(body)
            if len(lits) >= 3:
                for call_m in re.finditer(
                    r"""\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*""" + re.escape(fn_name) + r"""\s*\(""",
                    jtxt,
                ):
                    maps[call_m.group(1)] = {k: k for k in lits}

    for m in _OBJ_GET_BY_ID_RE.finditer(jtxt):
        obj_name, body = m.group(1), m.group(2)
        found: Dict[str, str] = {}
        for pm in _PROP_BY_ID_RE.finditer(body):
            prop = pm.group(1) or pm.group(3)
            eid = pm.group(2) or pm.group(4)
            if prop and eid:
                found[prop] = eid
        if found:
            maps.setdefault(obj_name, {}).update(found)

    aliases: Dict[str, str] = {}
    for m in _LOCAL_EL_ALIAS_RE.finditer(jtxt):
        aliases[m.group(1)] = m.group(2)
    return maps, aliases


@dataclass(frozen=True, slots=True)
class _CopyHelperInfo:
    name: str
    status_param_idx: Optional[int]
    btn_param_idx: Optional[int]
    has_catch: bool
    mutates_btn: bool


def _extract_copy_helpers(jtxt: str) -> Dict[str, _CopyHelperInfo]:
    """Identify local/imported functions that perform clipboard writes and their parameter roles."""
    helpers: Dict[str, _CopyHelperInfo] = {}
    for fm in _FUNC_DEF_RE.finditer(jtxt):
        fn_name = fm.group(1)
        params = [p.strip().split("=")[0].strip() for p in fm.group(2).split(",") if p.strip()]
        body, _ = _extract_brace_block(jtxt, fm.end() - 1)
        if not _CLIP_CALL_RE.search(body):
            continue
        status_idx: Optional[int] = None
        btn_idx: Optional[int] = None
        mutates_btn = False
        for idx, pname in enumerate(params):
            if idx == 0:
                continue
            low = pname.lower()
            if any(k in low for k in ("btn", "button", "trigger")):
                btn_idx = idx
                if re.search(r"\b" + re.escape(pname) + r"\.textContent\s*=", body) or re.search(
                    r"\bsetText\(\s*" + re.escape(pname) + r"\b", body
                ):
                    mutates_btn = True
            elif any(k in low for k in ("el", "status", "out", "msg", "sink", "feedback")) and status_idx is None:
                status_idx = idx
        helpers[fn_name] = _CopyHelperInfo(
            name=fn_name,
            status_param_idx=status_idx,
            btn_param_idx=btn_idx,
            has_catch=bool(_CATCH_RE.search(body)),
            mutates_btn=mutates_btn,
        )
    # Also recognize imported copy helpers by conventional naming (e.g. import { copyTextReliable } from ...)
    for im in re.finditer(r"""\bimport\s*\{([^}]+)\}\s*from\s*["'][^"']+["']""", jtxt):
        for tok in im.group(1).split(","):
            nm = tok.strip().split(" as ")[-1].strip()
            if nm and re.search(r"copy", nm, re.I) and nm not in helpers:
                helpers[nm] = _CopyHelperInfo(
                    name=nm, status_param_idx=1, btn_param_idx=3, has_catch=True, mutates_btn=True
                )
    return helpers


def _resolve_expr_to_sink(
    expr: str,
    lookup_maps: Dict[str, Dict[str, str]],
    aliases: Dict[str, str],
) -> Tuple[Optional[str], Optional[str]]:
    """Resolve one JS sink expression to (elem_id, phantom_error_or_None)."""
    e = expr.strip()
    if not e or e in ("null", "undefined", "false", "true"):
        return None, None
    dm = _DIRECT_ID_RE.search(e)
    if dm:
        return dm.group(1), None
    mm = _MEMBER_EXPR_RE.match(e)
    if mm:
        obj_name, prop = mm.group(1), mm.group(2)
        if obj_name in lookup_maps:
            if prop not in lookup_maps[obj_name]:
                return None, f"phantom lookup '{obj_name}.{prop}' is missing from {obj_name} element map (always undefined)"
            return lookup_maps[obj_name][prop], None
        return prop, None
    if _IDENT_ONLY_RE.match(e) and e in aliases:
        return aliases[e], None
    return None, None


def _split_or_chain(expr: str) -> List[str]:
    return [part.strip() for part in re.split(r"\|\||\?\?", expr) if part.strip()]


def _extract_call_args(body: str, fn_name: str) -> List[List[str]]:
    out: List[List[str]] = []
    pat = re.compile(r"\b" + re.escape(fn_name) + r"\s*\(")
    for m in pat.finditer(body):
        start = m.end()
        depth = 1
        in_str: Optional[str] = None
        esc = False
        i = start
        n = len(body)
        while i < n and depth > 0:
            ch = body[i]
            if in_str is not None:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == in_str:
                    in_str = None
            else:
                if ch in ("'", '"', "`"):
                    in_str = ch
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
            i += 1
        if depth == 0:
            out.append(_split_top_args(body[start:i - 1]))
    return out


def check_maat_28e_actions(
    html: str,
    ui_path: str,
    js_files: Sequence[Tuple[str, str]],
    spec: Optional[MaatContractSpec] = None,
) -> List[Dict[str, str]]:
    """MAAT-28e: ActionFeedbackAndSinkClosureLaw over HTML DOM scope graph & JS handlers."""
    graph = parse_dom_scope_graph(html, ui_path)
    findings: List[Dict[str, str]] = []
    wired_buttons: Set[str] = set()

    # 1) Audit every JS click handler performing clipboard writes (zero spec required).
    for jp, jtxt in js_files:
        lookup_maps, aliases = _extract_lookup_maps(jtxt)
        helpers = _extract_copy_helpers(jtxt)
        matches: List[Tuple[str, int, int]] = []
        for pat in (_CLICK_LISTENER_RE, _CLICK_TUPLE_RE):
            for m in pat.finditer(jtxt):
                matches.append((m.group(1), m.start(), m.end() - 1))

        for target_expr, start_pos, brace_idx in matches:
            body, _ = _extract_brace_block(jtxt, brace_idx)
            line = jtxt.count("\n", 0, start_pos) + 1
            btn_id, _ = _resolve_expr_to_sink(target_expr, lookup_maps, aliases)
            if btn_id:
                wired_buttons.add(btn_id)

            direct_clip = bool(_CLIP_CALL_RE.search(body))
            used_helpers: List[Tuple[_CopyHelperInfo, List[str]]] = []
            for hname, hinfo in helpers.items():
                for arg_list in _extract_call_args(body, hname):
                    used_helpers.append((hinfo, arg_list))
            if not direct_clip and not used_helpers:
                continue

            # Check self-feedback on trigger button itself
            self_feedback = False
            if re.search(re.escape(target_expr) + r"\.textContent\s*=", body):
                self_feedback = True
            for hinfo, args in used_helpers:
                if hinfo.mutates_btn and hinfo.btn_param_idx is not None and len(args) > hinfo.btn_param_idx:
                    if args[hinfo.btn_param_idx].strip() not in ("null", "undefined", ""):
                        self_feedback = True

            # Check clipboard rejection handling on direct writeText calls
            if direct_clip and "navigator.clipboard" in body and not _CATCH_RE.search(body):
                findings.append(make_finding(
                    "MAAT-28",
                    "MAAT-28e",
                    f"Copy handler for #{btn_id or target_expr} calls navigator.clipboard.writeText without catch/fallback.",
                    "Wrap clipboard writes in try/catch or .catch(...) with a DOM fallback and visible feedback.",
                    jp,
                    str(line),
                ))

            # Collect feedback sink expressions from copy helpers, setText(...), and .textContent =
            sink_exprs: List[str] = []
            for hinfo, args in used_helpers:
                if hinfo.status_param_idx is not None and len(args) > hinfo.status_param_idx:
                    sink_exprs.append(args[hinfo.status_param_idx])
            for sm in _SET_TEXT_CALL_RE.finditer(body):
                sink_exprs.append(sm.group(1).strip())
            for tm in _TEXT_ASSIGN_RE.finditer(body):
                lhs = tm.group(1).strip()
                if lhs != target_expr:
                    sink_exprs.append(lhs)

            if not sink_exprs:
                continue

            visible_sinks = 0
            phantom_msgs: List[str] = []
            invis_msgs: List[str] = []
            if btn_id and btn_id not in graph.nodes:
                continue
            for expr in sink_exprs:
                for cand in _split_or_chain(expr):
                    sid, phantom = _resolve_expr_to_sink(cand, lookup_maps, aliases)
                    if phantom:
                        phantom_msgs.append(phantom)
                        continue
                    if sid is None:
                        continue
                    if btn_id and btn_id in graph.nodes:
                        vis, why = check_sink_visibility(graph, btn_id, sid)
                        if vis:
                            visible_sinks += 1
                        else:
                            invis_msgs.append(why)
                    elif sid in graph.nodes:
                        visible_sinks += 1
                    else:
                        invis_msgs.append(f"feedback sink #{sid} does not exist in DOM")

            for pmsg in phantom_msgs:
                findings.append(make_finding(
                    "MAAT-28",
                    "MAAT-28e",
                    f"Copy handler for #{btn_id or target_expr} references {pmsg}.",
                    "Add the missing element ID to the DOM lookup table and ensure it lives in the active visible scope.",
                    jp,
                    str(line),
                ))

            if not self_feedback and visible_sinks == 0 and (invis_msgs or phantom_msgs):
                reason = invis_msgs[0] if invis_msgs else phantom_msgs[0]
                findings.append(make_finding(
                    "MAAT-28",
                    "MAAT-28e",
                    f"Copy action #{btn_id or target_expr} has zero visible feedback in its active scope ({reason}).",
                    "Write feedback to a visible element inside the same active scope and flash the button label (e.g. 'Copied!').",
                    jp,
                    str(line),
                ))

    # 2) Audit declared actions from page data-maat-action or client spec.
    if spec is not None:
        for act in spec.actions:
            bid = act.get("button_id", "")
            kind = act.get("kind", "")
            src_id = act.get("source_id", "")
            fb_id = act.get("feedback_id", "")
            if bid and bid not in graph.nodes:
                findings.append(make_finding(
                    "MAAT-28",
                    "MAAT-28e",
                    f"Declared {kind} action references missing button #{bid}.",
                    f"Ensure element id='{bid}' exists in the HTML page.",
                    act.get("source") or ui_path,
                    "1",
                ))
                continue
            if src_id and src_id not in graph.nodes:
                findings.append(make_finding(
                    "MAAT-28",
                    "MAAT-28e",
                    f"Declared {kind} action #{bid} references missing source element #{src_id}.",
                    f"Ensure element id='{src_id}' exists in the HTML page.",
                    act.get("source") or ui_path,
                    str(graph.nodes[bid].line),
                ))
            if fb_id:
                vis, why = check_sink_visibility(graph, bid, fb_id)
                if not vis:
                    findings.append(make_finding(
                        "MAAT-28",
                        "MAAT-28e",
                        f"Declared {kind} action #{bid} feedback is unreachable: {why}.",
                        f"Place #{fb_id} inside the same visible container as #{bid} (outside closed <details> and hidden sibling steps).",
                        act.get("source") or ui_path,
                        str(graph.nodes[bid].line),
                    ))
            if kind == "copy" and js_files and bid not in wired_buttons:
                # Check if any JS mentions the button ID at all (e.g. delegation)
                if not any(bid in jtxt for _jp, jtxt in js_files):
                    findings.append(make_finding(
                        "MAAT-28",
                        "MAAT-28e",
                        f"Declared copy button #{bid} has no click handler wired in page scripts.",
                        f"Bind a click listener on #{bid} with clipboard fallback and visible feedback.",
                        ui_path,
                        str(graph.nodes[bid].line),
                    ))

    return findings


def validate_dom_action_step(raw: Dict[str, Any], label: str) -> Dict[str, Any]:
    """Validate a declarative kind='dom_action_check' Wizard live DOM probe step."""
    sid = raw.get("id", "")
    if not isinstance(sid, str) or not sid or not re.match(r"^[A-Za-z0-9_.-]+$", sid):
        raise ValueError(f"{label}.id must match [A-Za-z0-9_.-]+")
    for req_key in ("html_file", "button_id", "module_file", "mount_fn"):
        val = raw.get(req_key)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"{label}.{req_key} must be a non-empty string")
    out: Dict[str, Any] = {
        "id": sid,
        "kind": "dom_action_check",
        "method": "DOM_ACTION",
        "path": f"{str(raw['html_file']).strip()}#{str(raw['button_id']).strip().lstrip('#')}",
        "mutating": False,
        "idempotent_check": False,
        "html_file": str(raw["html_file"]).strip(),
        "button_id": str(raw["button_id"]).strip().lstrip("#"),
        "module_file": str(raw["module_file"]).strip(),
        "mount_fn": str(raw["mount_fn"]).strip(),
        "action": str(raw.get("action") or "copy").strip().lower(),
        "seed_text": dict(raw.get("seed_text") or {}) if isinstance(raw.get("seed_text"), dict) else {},
        "unhide_ids": list(raw.get("unhide_ids") or []) if isinstance(raw.get("unhide_ids"), list) else [],
        "expect_clipboard": str(raw.get("expect_clipboard") or ""),
        "expect_prefix": str(raw.get("expect_prefix") or ""),
        "forbid_clipboard_regex": str(raw.get("forbid_clipboard_regex") or r"^(?:-|\*{3,}.*)$"),
        "assert_visible_feedback": bool(raw.get("assert_visible_feedback", True)),
        "assert_fallback_on_reject": bool(raw.get("assert_fallback_on_reject", True)),
    }
    return out


def run_dom_action_probe(
    step: Dict[str, Any],
    spec_dir: Path,
    rendered_seed: Optional[Dict[str, str]] = None,
    rendered_expect: str = "",
) -> Tuple[bool, str]:
    """Wizard-style live shadow DOM probe: click real button, verify clipboard + visible feedback + reject fallback."""
    hp = Path(str(step["html_file"]))
    if not hp.is_absolute():
        hp = (spec_dir / hp).resolve()
    if not hp.is_file():
        return False, f"dom_action_check html_file not found: {hp}"
    mp = Path(str(step["module_file"]))
    if not mp.is_absolute():
        mp = (spec_dir / mp).resolve()
    if not mp.is_file():
        return False, f"dom_action_check module_file not found: {mp}"
    node_bin = shutil.which("node")
    if not node_bin:
        return False, "node binary unavailable for dom_action_check probe"

    graph = parse_dom_scope_graph(hp.read_text("utf-8", errors="replace"), str(hp))
    btn_id = str(step["button_id"]).lstrip("#")
    if btn_id not in graph.nodes:
        return False, f"button #{btn_id} not found in {hp.name}"

    dom_meta = {
        eid: {
            "tag": info.tag,
            "text": info.text,
            "hidden": "hidden" in info.attrs,
            "open": "open" in info.attrs,
            "hiddenAncestors": list(info.hidden_ancestors),
            "closedDetails": list(info.closed_details),
        }
        for eid, info in graph.nodes.items()
    }
    seed_map = dict(rendered_seed if rendered_seed is not None else (step.get("seed_text") or {}))
    unhide_ids = [str(x).lstrip("#") for x in (step.get("unhide_ids") or [])]
    exp_clip = rendered_expect or str(step.get("expect_clipboard") or "")
    exp_pfx = str(step.get("expect_prefix") or "")
    forbid_re = str(step.get("forbid_clipboard_regex") or r"^(?:-|\*{3,}.*)$")

    probe_js = (
        "const DOM_META = " + json.dumps(dom_meta) + ";\n"
        "const SEED = " + json.dumps(seed_map) + ";\n"
        "const UNHIDE = new Set(" + json.dumps(unhide_ids) + ");\n"
        "const nodes = new Map();\n"
        "function mkNode(id, m) {\n"
        "  const ls = {};\n"
        "  const attrs = {};\n"
        "  const cls = new Set();\n"
        "  const n = {\n"
        "    id, tagName: (m.tag || 'div').toUpperCase(), value: '', textContent: m.text || '',\n"
        "    hidden: UNHIDE.has(id) ? false : Boolean(m.hidden), open: Boolean(m.open),\n"
        "    disabled: false, dataset: {}, style: { setProperty(){}, removeProperty(){} },\n"
        "    classList: { add(c){cls.add(c);}, remove(c){cls.delete(c);}, toggle(c,f){ if(f===undefined){if(cls.has(c))cls.delete(c);else cls.add(c);} else if(f)cls.add(c); else cls.delete(c); }, contains(c){return cls.has(c);} },\n"
        "    addEventListener(ev, fn){ (ls[ev] = ls[ev] || []).push(fn); },\n"
        "    removeEventListener(){},\n"
        "    setAttribute(k, v){ attrs[k] = String(v); if(k === 'hidden') n.hidden = true; },\n"
        "    getAttribute(k){ return attrs[k] ?? null; },\n"
        "    removeAttribute(k){ delete attrs[k]; if(k === 'hidden') n.hidden = false; },\n"
        "    focus(){}, select(){}, setSelectionRange(){}, appendChild(c){ return c; }, remove(){},\n"
        "    querySelectorAll(){ return []; }, querySelector(){ return null; },\n"
        "    async click(){ for (const fn of (ls.click || [])) await fn({ target: n, preventDefault(){} }); }\n"
        "  };\n"
        "  return n;\n"
        "}\n"
        "for (const [id, m] of Object.entries(DOM_META)) nodes.set(id, mkNode(id, m));\n"
        "for (const [id, txt] of Object.entries(SEED)) { if (nodes.has(id)) nodes.get(id).textContent = String(txt); }\n"
        "function isVisible(id) {\n"
        "  const m = DOM_META[id]; const n = nodes.get(id);\n"
        "  if (!m || !n || n.hidden) return false;\n"
        "  for (const h of m.hiddenAncestors) { const hn = nodes.get(h); if (!UNHIDE.has(h) && (!hn || hn.hidden)) return false; }\n"
        "  for (const d of m.closedDetails) { const dn = nodes.get(d); if (!UNHIDE.has(d) && (!dn || !dn.open)) return false; }\n"
        "  return true;\n"
        "}\n"
        "let execCopied = ''; let lastTA = null;\n"
        "const bodyEl = { appendChild(el){ lastTA = el; return el; }, removeChild(){}, contains(){ return true; } };\n"
        "globalThis.document = {\n"
        "  body: bodyEl,\n"
        "  getElementById(id){ return nodes.get(id) || null; },\n"
        "  querySelectorAll(){ return []; }, querySelector(){ return null; },\n"
        "  addEventListener(){}, removeEventListener(){},\n"
        "  createElement(t){ const e = mkNode('', { tag: t, text: '', hidden: false, open: false }); return e; },\n"
        "  execCommand(cmd){ if (cmd === 'copy' && lastTA && lastTA.value) { execCopied = String(lastTA.value); return true; } return false; }\n"
        "};\n"
        "let clipVal = ''; let rejectClip = false;\n"
        "const navObj = { clipboard: { writeText(t){ if (rejectClip) return Promise.reject(new Error('clipboard_denied')); clipVal = String(t); return Promise.resolve(); } } };\n"
        "Object.defineProperty(globalThis, 'navigator', { value: navObj, configurable: true });\n"
        "globalThis.window = { navigator: navObj, location: { pathname: '/', search: '', hash: '', hostname: 'example.test' }, matchMedia: () => ({ matches: true }) };\n"
        "const mod = await import(" + json.dumps(mp.as_uri()) + ");\n"
        "const mount = mod[" + json.dumps(str(step["mount_fn"])) + "];\n"
        "if (typeof mount !== 'function') { console.error('missing_mount_fn'); process.exit(2); }\n"
        "mount({});\n"
        "const btn = nodes.get(" + json.dumps(btn_id) + ");\n"
        "const snap = () => Object.fromEntries([...nodes.entries()].map(([k, v]) => [k, v.textContent]));\n"
        "const before1 = snap();\n"
        "await btn.click();\n"
        "await new Promise((r) => setTimeout(r, 15));\n"
        "const after1 = snap();\n"
        "const visChanged1 = Object.keys(after1).filter((k) => after1[k] !== before1[k] && isVisible(k));\n"
        "const invisChanged1 = Object.keys(after1).filter((k) => after1[k] !== before1[k] && !isVisible(k));\n"
        "const clip1 = clipVal || execCopied;\n"
        "clipVal = ''; execCopied = ''; rejectClip = true;\n"
        "const before2 = snap();\n"
        "await btn.click();\n"
        "await new Promise((r) => setTimeout(r, 15));\n"
        "const after2 = snap();\n"
        "const visChanged2 = Object.keys(after2).filter((k) => after2[k] !== before2[k] && isVisible(k));\n"
        "console.log(JSON.stringify({ clip1, visChanged1, invisChanged1, execFallback: execCopied, visChanged2 }));\n"
    )

    proc = subprocess.run(
        [node_bin, "--input-type=module", "-e", probe_js],
        capture_output=True,
        text=True,
        timeout=8,
        check=False,
    )
    if proc.returncode != 0:
        return False, f"dom_action_check failed ({proc.returncode}): {proc.stderr.strip()[:200]}"
    lines = [ln for ln in proc.stdout.strip().splitlines() if ln.strip()]
    if not lines:
        return False, "dom_action_check produced empty output"
    res = json.loads(lines[-1])
    clip1 = str(res.get("clip1") or "")
    vis1 = res.get("visChanged1") or []
    invis1 = res.get("invisChanged1") or []
    exec_fb = str(res.get("execFallback") or "")
    vis2 = res.get("visChanged2") or []

    if not clip1:
        return False, f"clicking #{btn_id} wrote empty payload to clipboard"
    if forbid_re and re.search(forbid_re, clip1):
        return False, f"clicking #{btn_id} copied forbidden/masked placeholder {clip1!r}"
    if exp_clip and clip1 != exp_clip:
        return False, f"clicking #{btn_id} copied {clip1!r}, expected {exp_clip!r}"
    if exp_pfx and not clip1.startswith(exp_pfx):
        return False, f"clicking #{btn_id} copied {clip1!r}, expected prefix {exp_pfx!r}"
    if step.get("assert_visible_feedback", True) and not vis1:
        extra = f" (mutated hidden elements {invis1} only!)" if invis1 else ""
        return False, f"clicking #{btn_id} produced ZERO visible feedback{extra}"
    if step.get("assert_fallback_on_reject", True):
        if not exec_fb and not vis2:
            return False, f"counterfactual clipboard rejection on #{btn_id} failed silently (no execCommand fallback and no visible error feedback)"
        if exp_clip and exec_fb and exec_fb != exp_clip:
            return False, f"counterfactual execCommand fallback copied {exec_fb!r}, expected {exp_clip!r}"
    return True, "ok"


__all__ = [
    "DomNodeInfo",
    "DomScopeGraph",
    "check_maat_28e_actions",
    "check_sink_visibility",
    "parse_dom_scope_graph",
    "run_dom_action_probe",
    "validate_dom_action_step",
]
