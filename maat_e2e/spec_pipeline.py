"""
Maat Composable Spec Pipeline & Self-Generating Spec Sheet Engine (MAAT-29).

Single zero-dependency Python 3 module providing:
  1. Single-pass HTML + CSS + Server AST lifter -> recursive `SpecNode` tree.
  2. Exact canonical S-expression spec codec: `parse_spec_expr(emit_spec_expr(S)) == S`.
  3. Auto-generated executable E2E spec derivation directly from source structure.
  4. Composable `.use(middleware)` verification pipeline + `--ext module:fn` extensions:
     - MAAT-29a (`mw_grid_cell_overflow`): catches wide single controls trapped
       inside multi-column CSS grids without `grid-column: 1 / -1`.
     - MAAT-29b (`mw_flex_button_crush`): catches buttons sharing a horizontal flex row
       with a `width: 100%` input without `flex-shrink: 0` / `flex: 0 0 auto`.
     - MAAT-29c (`mw_visual_hierarchy_budget`): enforces non-competing primary CTAs
       across shell chrome (`<= 1`) and bounded header action density (`<= 7`).
     - MAAT-29d: proves canonical spec sheet roundtrip closure.
     - MAAT-29e (`mw_chrome_live_geometry`, optional `--chrome-url`): headless Chrome
       live DOM probe catching `scrollWidth > clientWidth + 1` text clip and viewport overflow.
"""

from __future__ import annotations

import hashlib
import importlib
import re
from dataclasses import dataclass, field, replace
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple


_CSS_RULE_RE = re.compile(r"([^{}@]+?)\{([^{}]+)\}", re.DOTALL)
_CSS_MEDIA_RE = re.compile(r"@media\b[^{]*\{(?:[^{}]*\{[^{}]*\})*[^{}]*\}", re.DOTALL)
_CSS_COMMENT_RE = re.compile(r"/\*[\s\S]*?\*/")
_LINK_CSS_RE = re.compile(r'<link\b[^>]*rel=["\']stylesheet["\'][^>]*href=["\']([^"\']+)["\']', re.IGNORECASE)
_LINK_CSS_ALT_RE = re.compile(r'<link\b[^>]*href=["\']([^"\']+)["\'][^>]*rel=["\']stylesheet["\']', re.IGNORECASE)
_SERVER_GET_RE = re.compile(r'path\s*==\s*["\'](/[^"\']+)["\']')
_VOID_TAGS = frozenset({
    "area", "base", "br", "col", "embed", "hr", "img", "input",
    "link", "meta", "param", "source", "track", "wbr",
})


@dataclass(frozen=True, slots=True)
class CssStyle:
    display: str = ""
    grid_cols: str = ""
    grid_col: str = ""
    flex_val: str = ""
    flex_shrink: str = ""
    flex_wrap: str = ""
    flex_direction: str = ""
    width: str = ""
    white_space: str = ""
    overflow: str = ""

    def col_count(self) -> int:
        raw = self.grid_cols.strip().lower()
        if not raw:
            return 0
        m_rep = re.match(r"repeat\(\s*(\d+)\s*,", raw)
        if m_rep:
            return int(m_rep.group(1))
        depth = 0
        toks: List[str] = []
        cur: List[str] = []
        for ch in raw:
            if ch == "(":
                depth += 1
                cur.append(ch)
            elif ch == ")":
                depth = max(0, depth - 1)
                cur.append(ch)
            elif ch.isspace() and depth == 0:
                if cur:
                    toks.append("".join(cur))
                    cur = []
            else:
                cur.append(ch)
        if cur:
            toks.append("".join(cur))
        return len(toks)

    def spans_all_cols(self) -> bool:
        gc = re.sub(r"\s+", "", self.grid_col)
        return gc in ("1/-1", "span2", "1/span2", "1/3")

    def has_no_shrink(self) -> bool:
        if self.flex_shrink.strip() == "0":
            return True
        fv = self.flex_val.strip().lower()
        if fv == "none":
            return True
        parts = fv.split()
        if len(parts) >= 2 and parts[1] == "0":
            return True
        return False


@dataclass(frozen=True, slots=True)
class SpecNode:
    tag: str
    node_id: str = ""
    classes: Tuple[str, ...] = ()
    text: str = ""
    line: int = 1
    role: str = ""
    attrs: Tuple[Tuple[str, str], ...] = ()
    style: CssStyle = field(default_factory=CssStyle)
    children: Tuple["SpecNode", ...] = ()

    def has_class_like(self, needles: Sequence[str]) -> bool:
        joined = " ".join(self.classes).lower() + " " + self.node_id.lower()
        return any(n in joined for n in needles)

    def attr(self, key: str) -> str:
        for k, v in self.attrs:
            if k == key:
                return v
        return ""

    def iter_tree(self) -> List["SpecNode"]:
        out: List[SpecNode] = [self]
        for ch in self.children:
            out.extend(ch.iter_tree())
        return out


@dataclass(frozen=True, slots=True)
class SpecFinding:
    rule: str
    subrule: str
    detail: str
    suggested_fix: str
    file: str
    line: str
    shape_axis: str = "CARRIER"

    def as_dict(self) -> Dict[str, str]:
        return {
            "rule": self.rule,
            "subrule": self.subrule,
            "detail": self.detail,
            "suggested_fix": self.suggested_fix,
            "file": self.file,
            "line": self.line,
            "shape_axis": self.shape_axis,
        }


@dataclass(frozen=True, slots=True)
class SpecEnv:
    ui_path: str
    surface: str
    css_map: Dict[str, CssStyle]
    css_files: Tuple[str, ...]
    server_routes: Tuple[str, ...]
    chrome_url: str = ""
    chrome_rtc_url: str = ""
    has_shell_css: bool = False


MiddlewareFn = Callable[[SpecNode, SpecEnv], Tuple[SpecNode, List[SpecFinding]]]


def _parse_css_decls(block: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for stmt in block.split(";"):
        if ":" not in stmt:
            continue
        k, v = stmt.split(":", 1)
        kk = k.strip().lower()
        vv = re.sub(r"\s*!important\s*$", "", v.strip(), flags=re.IGNORECASE)
        if kk and vv:
            out[kk] = vv
    return out


def _merge_style(base: CssStyle, decls: Dict[str, str]) -> CssStyle:
    return CssStyle(
        display=decls.get("display", base.display),
        grid_cols=decls.get("grid-template-columns", base.grid_cols),
        grid_col=decls.get("grid-column", base.grid_col),
        flex_val=decls.get("flex", base.flex_val),
        flex_shrink=decls.get("flex-shrink", base.flex_shrink),
        flex_wrap=decls.get("flex-wrap", base.flex_wrap),
        flex_direction=decls.get("flex-direction", base.flex_direction),
        width=decls.get("width", base.width),
        white_space=decls.get("white-space", base.white_space),
        overflow=decls.get("overflow", base.overflow),
    )


def parse_desktop_css(css_texts: Sequence[str]) -> Dict[str, CssStyle]:
    """Parse base desktop CSS selectors (stripping @media blocks) into selector -> CssStyle."""
    table: Dict[str, CssStyle] = {}
    for raw in css_texts:
        cleaned = _CSS_COMMENT_RE.sub("", raw)
        desktop = _CSS_MEDIA_RE.sub("", cleaned)
        for m in _CSS_RULE_RE.finditer(desktop):
            sel_group = m.group(1).strip()
            decls = _parse_css_decls(m.group(2))
            if not decls:
                continue
            for sel in sel_group.split(","):
                s = " ".join(sel.strip().split())
                if not s or ":" in s:
                    continue
                table[s] = _merge_style(table.get(s, CssStyle()), decls)
    return table


def _resolve_node_style(
    tag: str,
    node_id: str,
    classes: Sequence[str],
    parent_classes: Sequence[str],
    css_map: Dict[str, CssStyle],
) -> CssStyle:
    style = CssStyle()
    keys: List[str] = [tag]
    for c in classes:
        keys.append(f".{c}")
    for pc in parent_classes:
        keys.append(f".{pc} {tag}")
        for c in classes:
            keys.append(f".{pc} .{c}")
    if node_id:
        keys.append(f"#{node_id}")
    for k in keys:
        hit = css_map.get(k)
        if hit is not None:
            style = CssStyle(
                display=hit.display or style.display,
                grid_cols=hit.grid_cols or style.grid_cols,
                grid_col=hit.grid_col or style.grid_col,
                flex_val=hit.flex_val or style.flex_val,
                flex_shrink=hit.flex_shrink or style.flex_shrink,
                flex_wrap=hit.flex_wrap or style.flex_wrap,
                flex_direction=hit.flex_direction or style.flex_direction,
                width=hit.width or style.width,
                white_space=hit.white_space or style.white_space,
                overflow=hit.overflow or style.overflow,
            )
    return style


class _DomTreeBuilder(HTMLParser):
    def __init__(self, css_map: Dict[str, CssStyle]) -> None:
        super().__init__(convert_charrefs=True)
        self._css = css_map
        self._stack: List[Dict[str, Any]] = [
            {"tag": "document", "id": "", "classes": (), "text": [], "line": 1, "attrs": (), "children": []}
        ]

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tl = tag.lower()
        attr_pairs = tuple((k.lower(), str(v or "")) for k, v in attrs)
        attr_map = dict(attr_pairs)
        nid = attr_map.get("id", "").strip()
        cls = tuple(c for c in attr_map.get("class", "").split() if c)
        line = self.getpos()[0]
        rec = {
            "tag": tl,
            "id": nid,
            "classes": cls,
            "text": [],
            "line": line,
            "attrs": attr_pairs,
            "children": [],
        }
        self._stack[-1]["children"].append(rec)
        if tl not in _VOID_TAGS:
            self._stack.append(rec)

    def handle_data(self, data: str) -> None:
        txt = " ".join(data.split())
        if txt and self._stack:
            self._stack[-1]["text"].append(txt)

    def handle_endtag(self, tag: str) -> None:
        tl = tag.lower()
        for idx in range(len(self._stack) - 1, 0, -1):
            if self._stack[idx]["tag"] == tl:
                del self._stack[idx:]
                break

    def _freeze(self, rec: Dict[str, Any], parent_classes: Tuple[str, ...]) -> SpecNode:
        cls = rec["classes"]
        style = _resolve_node_style(rec["tag"], rec["id"], cls, parent_classes, self._css)
        kids = tuple(self._freeze(c, cls) for c in rec["children"])
        joined_txt = " ".join(rec["text"]).strip()
        role = dict(rec["attrs"]).get("role", "")
        return SpecNode(
            tag=rec["tag"],
            node_id=rec["id"],
            classes=cls,
            text=joined_txt,
            line=int(rec["line"]),
            role=role,
            attrs=rec["attrs"],
            style=style,
            children=kids,
        )

    def build(self) -> SpecNode:
        return self._freeze(self._stack[0], ())


def _escape_expr_str(s: str) -> str:
    out: List[str] = ['"']
    for ch in s:
        o = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif o < 32 or o >= 127:
            out.append(f"\\u{o:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def emit_spec_expr(obj: Any, indent: int = 0) -> str:
    """Serialize nested spec records into canonical 7-bit ASCII parenthesized spec syntax."""
    if isinstance(obj, bool):
        return "#t" if obj else "#f"
    if isinstance(obj, int):
        return str(obj)
    if isinstance(obj, str):
        if obj.startswith(":") and re.match(r"^:[A-Za-z0-9_-]+$", obj):
            return obj
        return _escape_expr_str(obj)
    if isinstance(obj, (list, tuple)):
        if not obj:
            return "()"
        all_atoms = all(not isinstance(x, (list, tuple)) for x in obj)
        if all_atoms and len(obj) <= 10:
            head = obj[0] if isinstance(obj[0], str) and not obj[0].startswith(":") else None
            if head and re.match(r"^[a-z][a-z0-9_-]*$", head):
                rest = [emit_spec_expr(x, indent) for x in obj[1:]]
                return "(" + " ".join([head] + rest) + ")"
            return "(" + " ".join(emit_spec_expr(x, indent) for x in obj) + ")"
        pad = "  " * (indent + 1)
        head = obj[0] if isinstance(obj[0], str) and re.match(r"^[a-z][a-z0-9_-]*$", obj[0]) else None
        if head:
            parts = [head]
            for x in obj[1:]:
                if isinstance(x, (list, tuple)):
                    parts.append("\n" + pad + emit_spec_expr(x, indent + 1))
                else:
                    parts.append(" " + emit_spec_expr(x, indent + 1))
            return "(" + "".join(parts) + ")"
        inner = ("\n" + pad).join(emit_spec_expr(x, indent + 1) for x in obj)
        return "(" + inner + ")"
    return _escape_expr_str(str(obj))


def _tokenize_spec_expr(src: str) -> List[str]:
    toks: List[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        if ch.isspace():
            i += 1
            continue
        if ch == ";":
            while i < n and src[i] != "\n":
                i += 1
            continue
        if ch in ("(", ")"):
            toks.append(ch)
            i += 1
            continue
        if ch == '"':
            j = i + 1
            buf: List[str] = ['"']
            while j < n:
                c = src[j]
                if c == "\\" and j + 1 < n:
                    buf.append(c)
                    buf.append(src[j + 1])
                    j += 2
                    continue
                buf.append(c)
                j += 1
                if c == '"':
                    break
            toks.append("".join(buf))
            i = j
            continue
        j = i
        while j < n and not src[j].isspace() and src[j] not in ("(", ")"):
            j += 1
        toks.append(src[i:j])
        i = j
    return toks


def _read_spec_form(toks: Sequence[str], pos: List[int]) -> Any:
    if pos[0] >= len(toks):
        raise ValueError("unexpected_eof_in_spec")
    tok = toks[pos[0]]
    pos[0] += 1
    if tok == "(":
        items: List[Any] = []
        while pos[0] < len(toks) and toks[pos[0]] != ")":
            items.append(_read_spec_form(toks, pos))
        if pos[0] >= len(toks):
            raise ValueError("unclosed_spec_list")
        pos[0] += 1
        return items
    if tok == ")":
        raise ValueError("unexpected_close_paren")
    if tok == "#t":
        return True
    if tok == "#f":
        return False
    if tok.startswith('"') and tok.endswith('"') and len(tok) >= 2:
        raw = tok[1:-1]
        out: List[str] = []
        k = 0
        while k < len(raw):
            if raw[k] == "\\" and k + 1 < len(raw):
                nxt = raw[k + 1]
                if nxt == "u" and k + 6 <= len(raw):
                    out.append(chr(int(raw[k + 2 : k + 6], 16)))
                    k += 6
                    continue
                out.append("\n" if nxt == "n" else nxt)
                k += 2
            else:
                out.append(raw[k])
                k += 1
        return "".join(out)
    if re.match(r"^-?\d+$", tok):
        return int(tok)
    return tok


def parse_spec_expr(src: str) -> Any:
    """Parse canonical Maat spec text back into exact Python lists/atoms."""
    toks = _tokenize_spec_expr(src)
    pos = [0]
    form = _read_spec_form(toks, pos)
    if pos[0] != len(toks):
        raise ValueError("trailing_tokens_in_spec")
    return form


def node_to_spec_ast(node: SpecNode) -> List[Any]:
    form: List[Any] = ["node", ":tag", node.tag]
    if node.node_id:
        form.extend([":id", node.node_id])
    if node.classes:
        form.extend([":class", " ".join(node.classes)])
    if node.style.display:
        form.extend([":display", node.style.display])
    if node.style.grid_cols:
        form.extend([":grid-cols", node.style.grid_cols])
    if node.text and len(node.children) == 0:
        form.extend([":text", node.text[:64]])
    kept_kids = [
        node_to_spec_ast(c)
        for c in node.children
        if c.tag in ("html", "body", "header", "aside", "main", "nav", "form", "section", "footer", "div", "button", "a", "input", "select")
        and (c.node_id or c.classes or c.tag in ("html", "body", "header", "aside", "main", "form", "button", "input", "select"))
    ]
    if kept_kids:
        form.append(["children"] + kept_kids)
    return form


def mw_grid_cell_overflow(node: SpecNode, env: SpecEnv) -> Tuple[SpecNode, List[SpecFinding]]:
    """MAAT-29a: Catch a single wide control trapped inside a multi-col CSS grid without grid-column span."""
    findings: List[SpecFinding] = []
    if node.style.display == "grid":
        cols = node.style.col_count()
        visible_kids = [c for c in node.children if "hidden" not in c.classes]
        if cols >= 2 and len(visible_kids) == 1:
            child = visible_kids[0]
            if child.tag in ("button", "a") and not child.style.spans_all_cols():
                lbl = child.text or child.node_id or child.tag
                if len(lbl) >= 12 or child.style.width == "100%":
                    findings.append(
                        SpecFinding(
                            rule="MAAT-29",
                            subrule="MAAT-29a",
                            detail=(
                                f"Single control '{lbl}' (#{child.node_id or child.tag}) sits inside "
                                f"{cols}-column grid '.{' '.join(node.classes)}' without 'grid-column: 1 / -1'; "
                                f"text overflows half-width cell."
                            ),
                            suggested_fix=(
                                "Add 'grid-column: 1 / -1' to the full-width control or place it in a 1-column container."
                            ),
                            file=env.ui_path,
                            line=str(child.line),
                            shape_axis="CARRIER",
                        )
                    )
    return node, findings


def mw_flex_button_crush(node: SpecNode, env: SpecEnv) -> Tuple[SpecNode, List[SpecFinding]]:
    """MAAT-29b: Catch nowrap buttons sharing a horizontal flex row with a width:100% input lacking flex-shrink:0."""
    findings: List[SpecFinding] = []
    if (
        node.style.display in ("flex", "inline-flex")
        and node.style.flex_wrap != "wrap"
        and not node.style.flex_direction.lower().startswith("column")
    ):
        visible_kids = [c for c in node.children if "hidden" not in c.classes]
        has_full_input = any(
            c.tag in ("input", "textarea")
            and c.attr("type").lower() not in ("hidden", "checkbox", "radio", "file")
            and c.style.width == "100%"
            for c in visible_kids
        )
        if has_full_input:
            for c in visible_kids:
                if c.tag in ("button", "a") and not c.style.has_no_shrink():
                    lbl = c.text or c.node_id or c.tag
                    if len(lbl) >= 6:
                        findings.append(
                            SpecFinding(
                                rule="MAAT-29",
                                subrule="MAAT-29b",
                                detail=(
                                    f"Flex row '.{' '.join(node.classes)}' combines a width:100% input with "
                                    f"shrinkable button '{lbl}' (#{c.node_id or c.tag}) lacking 'flex: 0 0 auto' "
                                    f"or 'flex-shrink: 0'; button text clips under flex squeeze."
                                ),
                                suggested_fix=(
                                    "Add 'flex: 0 0 auto' (or 'flex-shrink: 0') to sibling buttons and "
                                    "'flex: 1 1 auto; min-width: 0' to the flex input."
                                ),
                                file=env.ui_path,
                                line=str(c.line),
                                shape_axis="CARRIER",
                            )
                        )
    return node, findings


def mw_visual_hierarchy_budget(node: SpecNode, env: SpecEnv) -> Tuple[SpecNode, List[SpecFinding]]:
    """MAAT-29c: Enforce bounded header action density (<= 7 controls) and non-competing chrome primary CTAs."""
    findings: List[SpecFinding] = []
    if node.tag in ("div", "nav") and node.has_class_like(("head-right", "header-actions", "toolbar-right")):
        btns = [c for c in node.children if c.tag in ("button", "a") and "hidden" not in c.classes]
        if len(btns) > 7:
            findings.append(
                SpecFinding(
                    rule="MAAT-29",
                    subrule="MAAT-29c",
                    detail=(
                        f"Header action bar '.{' '.join(node.classes)}' crowds {len(btns)} top-level controls "
                        f"(budget <= 7); visually clutters primary workflow."
                    ),
                    suggested_fix=(
                        "Keep <= 7 controls in the header bar; move secondary utilities into a drawer or menu."
                    ),
                    file=env.ui_path,
                    line=str(node.line),
                    shape_axis="FLOW",
                )
            )

    if node.tag == "document":
        chrome_pri: List[SpecNode] = []
        for n in node.iter_tree():
            if n.tag in ("aside", "header"):
                for d in n.iter_tree():
                    if d.tag in ("button", "a") and any(c.endswith("-pri") or c == "btn-primary" for c in d.classes):
                        chrome_pri.append(d)
        if len(chrome_pri) > 1:
            names = ", ".join(f"#{b.node_id or b.tag}('{b.text}')" for b in chrome_pri)
            findings.append(
                SpecFinding(
                    rule="MAAT-29",
                    subrule="MAAT-29c",
                    detail=(
                        f"Multiple competing primary CTAs in shell chrome ({len(chrome_pri)} > 1): {names}."
                    ),
                    suggested_fix=(
                        "Promote at most 1 primary CTA in app chrome; demote duplicate triggers to subtle secondary buttons."
                    ),
                    file=env.ui_path,
                    line=str(chrome_pri[1].line),
                    shape_axis="FLOW",
                )
            )
    return node, findings


def mw_shell_chrome_css(node: SpecNode, env: SpecEnv) -> Tuple[SpecNode, List[SpecFinding]]:
    """MAAT-29c: Catch custom `*-topbar` shell elements missing shell stylesheet or SVG sizing rules."""
    if not node.tag.endswith("-topbar") or env.has_shell_css:
        return node, []
    return node, [
        SpecFinding(
            rule="MAAT-29",
            subrule="MAAT-29c",
            detail=f"Custom shell element <{node.tag}> has no imported shell stylesheet or topbar SVG sizing rule.",
            suggested_fix="Link or @import the shared shell stylesheet (or style `<topbar> svg` explicit width/height).",
            file=env.ui_path,
            line=str(node.line),
            shape_axis="CARRIER",
        )
    ]


def mw_chrome_live_geometry(node: SpecNode, env: SpecEnv) -> Tuple[SpecNode, List[SpecFinding]]:
    """MAAT-29e: Unified live Chrome spatial, asset, singleton, and auto-escalated 2-peer WebRTC probe."""
    target = env.chrome_url or env.chrome_rtc_url
    if node.tag != "document" or not target:
        return node, []
    from maat_e2e.live_probe import run_live_chrome_audit

    raw, _meta = run_live_chrome_audit(target, env.ui_path, force_rtc=bool(env.chrome_rtc_url))
    return node, [SpecFinding(**item) for item in raw]


def load_extension_middleware(spec: str) -> MiddlewareFn:
    """Dynamically load an optional user middleware `module.path:fn_name`."""
    if ":" not in spec:
        raise ValueError(f"invalid_ext_spec:{spec} (expected module:func)")
    mod_name, fn_name = spec.split(":", 1)
    mod = importlib.import_module(mod_name.strip())
    fn = getattr(mod, fn_name.strip())
    if not callable(fn):
        raise TypeError(f"extension_not_callable:{spec}")
    return fn


def _discover_local_css(ui_path: Path, html_text: str) -> Tuple[List[str], Tuple[str, ...]]:
    hrefs = _LINK_CSS_RE.findall(html_text) + _LINK_CSS_ALT_RE.findall(html_text)
    texts: List[str] = []
    paths: List[str] = []
    seen: Set[str] = set()
    for href in hrefs:
        clean = href.split("?", 1)[0].split("#", 1)[0]
        fname = Path(clean).name
        if not fname or fname in seen:
            continue
        cand = ui_path.parent / fname
        if cand.is_file():
            seen.add(fname)
            texts.append(cand.read_text(encoding="utf-8", errors="replace"))
            paths.append(str(cand))
    return texts, tuple(paths)


def _discover_server_get_routes(server_path: Optional[Path]) -> Tuple[str, ...]:
    if not server_path or not server_path.is_file():
        return ()
    txt = server_path.read_text(encoding="utf-8", errors="replace")
    routes = sorted({m.group(1) for m in _SERVER_GET_RE.finditer(txt) if "/api/" in m.group(1) or m.group(1).endswith("/health")})
    return tuple(routes[:32])


@dataclass(frozen=True, slots=True)
class MaatSpecPipeline:
    """Chainable composable UI/API verification pipeline and auto-spec generator."""

    root: SpecNode
    env: SpecEnv
    middlewares: Tuple[MiddlewareFn, ...] = ()

    @classmethod
    def from_files(
        cls,
        ui_path: Path,
        *,
        server_path: Optional[Path] = None,
        surface: str = "app",
        chrome_url: str = "",
        chrome_rtc_url: str = "",
        html_override: Optional[str] = None,
    ) -> "MaatSpecPipeline":
        html_text = html_override if html_override is not None else ui_path.read_text(encoding="utf-8", errors="replace")
        css_texts, css_files = _discover_local_css(ui_path, html_text)
        joined_css = "\n".join(css_texts)
        has_shell_css = bool(
            re.search(r"mesh\.css|topbar\s+svg|topbar\s*\{", html_text + "\n" + joined_css, re.IGNORECASE)
        )
        css_map = parse_desktop_css(css_texts)
        builder = _DomTreeBuilder(css_map)
        builder.feed(html_text)
        root = builder.build()
        routes = _discover_server_get_routes(server_path)
        env = SpecEnv(
            ui_path=str(ui_path),
            surface=surface,
            css_map=css_map,
            css_files=css_files,
            server_routes=routes,
            chrome_url=chrome_url,
            chrome_rtc_url=chrome_rtc_url,
            has_shell_css=has_shell_css,
        )
        return cls(root=root, env=env, middlewares=())

    def use(self, mw: MiddlewareFn) -> "MaatSpecPipeline":
        """Compose an optional middleware onto the pipeline (immutable)."""
        return replace(self, middlewares=self.middlewares + (mw,))

    def with_default_laws(self) -> "MaatSpecPipeline":
        p = (
            self.use(mw_grid_cell_overflow)
            .use(mw_flex_button_crush)
            .use(mw_visual_hierarchy_budget)
            .use(mw_shell_chrome_css)
        )
        if self.env.chrome_url or self.env.chrome_rtc_url:
            p = p.use(mw_chrome_live_geometry)
        return p

    def build_spec_ast(self) -> List[Any]:
        """Auto-generate the complete canonical spec sheet AST."""
        dom_ast = node_to_spec_ast(self.root)
        routes_ast = ["routes"] + list(self.env.server_routes)
        e2e_ast = ["auto-e2e"] + [
            ["step", ":method", "GET", ":path", r, ":expect", 200]
            for r in self.env.server_routes
            if r.endswith("/health") or r.endswith("/bootstrap")
        ]
        core_body = [
            "maat-spec",
            ":version", 1,
            ":surface", self.env.surface,
            ":ui", Path(self.env.ui_path).name,
            routes_ast,
            e2e_ast,
            dom_ast,
        ]
        digest = hashlib.sha256(emit_spec_expr(core_body).encode("ascii")).hexdigest()[:16]
        return core_body[:3] + [":sha256", digest] + core_body[3:]

    def emit_spec_sheet(self) -> str:
        return emit_spec_expr(self.build_spec_ast()) + "\n"

    def derive_e2e_spec_dict(self) -> Dict[str, Any]:
        """Auto-derive a runnable maat.e2e.json spec directly from the UI/server structure."""
        steps: List[Dict[str, Any]] = []
        for idx, route in enumerate(self.env.server_routes):
            if route.endswith("/health") or route.endswith("/bootstrap"):
                steps.append({
                    "id": f"auto_get_{idx}",
                    "method": "GET",
                    "path": route,
                    "expect_status": [200],
                })
        return {
            "name": f"auto_{Path(self.env.ui_path).stem}_spec",
            "version": 1,
            "steps": steps,
            "knockouts": {},
        }

    def _eval_node(self, node: SpecNode) -> Tuple[SpecNode, List[SpecFinding]]:
        cur = node
        acc: List[SpecFinding] = []
        for mw in self.middlewares:
            cur, fs = mw(cur, self.env)
            if fs:
                acc.extend(fs)
        new_kids: List[SpecNode] = []
        for child in cur.children:
            nc, cfs = self._eval_node(child)
            new_kids.append(nc)
            if cfs:
                acc.extend(cfs)
        return replace(cur, children=tuple(new_kids)), acc

    def verify(self) -> Dict[str, Any]:
        """Evaluate the composed middleware pipeline over the full UI tree and verify spec roundtrip."""
        _, findings = self._eval_node(self.root)
        ast_orig = self.build_spec_ast()
        spec_text = emit_spec_expr(ast_orig)
        try:
            ast_back = parse_spec_expr(spec_text)
            if ast_back != ast_orig:
                findings.append(
                    SpecFinding(
                        rule="MAAT-29",
                        subrule="MAAT-29d",
                        detail="Spec sheet roundtrip mismatch: parse(emit(S)) != S.",
                        suggested_fix="Ensure all node text and attributes emit valid 7-bit ASCII specs.",
                        file=self.env.ui_path,
                        line="1",
                        shape_axis="CARRIER",
                    )
                )
        except ValueError as exc:
            findings.append(
                SpecFinding(
                    rule="MAAT-29",
                    subrule="MAAT-29d",
                    detail=f"Spec sheet parse error: {exc}",
                    suggested_fix="Fix non-canonical characters in UI markup.",
                    file=self.env.ui_path,
                    line="1",
                    shape_axis="CARRIER",
                )
            )
        spec_sha = hashlib.sha256(spec_text.encode("utf-8")).hexdigest()
        return {
            "ok": len(findings) == 0,
            "findings": [f.as_dict() for f in findings],
            "spec_sha256": spec_sha,
            "spec_text": spec_text,
            "middlewares_count": len(self.middlewares),
            "nodes_audited": len(self.root.iter_tree()),
            "auto_e2e_steps": len(self.derive_e2e_spec_dict()["steps"]),
        }
