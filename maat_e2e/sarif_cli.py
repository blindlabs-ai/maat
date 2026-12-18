"""
Maat SARIF 2.1.0 exporter, git --diff selector, safe --fix codemod, and
canonical SHA-256 receipt builder.

Zero external dependencies (Python 3 stdlib only, 100% 7-bit ASCII).
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
import subprocess
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

SARIF_SCHEMA_URL = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/"
    "Schemata/sarif-schema-2.1.0.json"
)

_RULE_DESCRIPTIONS: Dict[str, str] = {
    "MAAT-01": "Disallow unsafe DOM HTML sinks and raw injection attributes.",
    "MAAT-02": "Disallow duplicate hoisted top-level JS function names.",
    "MAAT-03": "Require valid ES2020 JS syntax across extracted script blocks.",
    "MAAT-04": "Require all interactive buttons and controls to be wired.",
    "MAAT-05": "Require frontend API calls to match server route handlers.",
    "MAAT-06": "Disallow raw cryptographic or internal protocol jargon in UI.",
    "MAAT-07": "Require 100% 7-bit ASCII sources and zero dot-clamp calls.",
    "MAAT-08": "Guard admin capability keys and privileged mail flows.",
    "MAAT-09": "Enforce Maat minified runtime bundle budgets and parity.",
    "MAAT-10": "Require baseline security headers and CSP integrity.",
    "MAAT-11": "Guard CSS flex-scroll shrink-clip and fixed overlap traps.",
    "MAAT-12": "Require synchronous frame-1 render without async boot traps.",
    "MAAT-13": "Disallow third-party vendor palette or path clones.",
    "MAAT-14": "Enforce strict CSP portability with zero external CDNs.",
    "MAAT-15": "Enforce mobile tactile row sizing and SVG text clearance.",
    "MAAT-16": "Self-immune audit across Maat source files and archetypes.",
    "MAAT-17": "Enforce native/loopback bridge capability hygiene.",
    "MAAT-18": "Enforce APCA perceptual legibility and reduced-motion guards.",
    "MAAT-19": "Enforce storefront offer, jargon, motion, and claim invariants.",
    "MAAT-20": "Enforce ops provisioning, ref-link, email, and partner sync parity.",
    "MAAT-21": "Cross-language polyglot wire-shape, phantom-field, and enum parity.",
    "MAAT-22": "Resource lifecycle completeness, armed destruction, and settlement.",
    "MAAT-23": "Zero-trust route auth, secret/PII sink taint, and error propagation.",
    "MAAT-25": "Double-submit locking, fetch error surfacing, and idempotency.",
    "MAAT-26": "Integer-only money arithmetic and zero-decimal currency safety.",
    "MAAT-27": "Deterministic WCAG 2.2 AA labels, dialogs, and button types.",
    "MAAT-28": "Typed token-length capacity, producer-consumer closure, DOM single-writer, and drop-in adapter contracts.",
    "MAAT-29": "Auto-generated spec sheets, always-on static layout/shell-CSS laws, and unified adaptive live Chrome spatial/asset/singleton/2-peer-WebRTC probe.",
    "MAAT-30": "Cross-service derivation-domain commutativity, synchronous timeout monotonicity, side-effect binding closure, and SplitMix64 sink-oracle fuzzing.",
    "MAAT-E2E": "Declarative HTTP E2E contract, DOM shadow probes, and 6-way counterfactual knockouts.",
}

_PUNCT_MAP: Tuple[Tuple[str, str], ...] = (
    ("\u2014", "--"),
    ("\u2013", "-"),
    ("\u2192", "->"),
    ("\u2190", "<-"),
    ("\u2018", "'"),
    ("\u2019", "'"),
    ("\u201c", '"'),
    ("\u201d", '"'),
    ("\u2026", "..."),
    ("\u00a0", " "),
)

_DETAIL_LINE_RE = re.compile(r"(?:@L|:)(\d+)\b")


def _normalize_uri(raw_path: str) -> str:
    cleaned = str(raw_path or "").strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned or "maat-report"


def _parse_start_line(finding: Dict[str, Any]) -> int:
    raw_line = str(finding.get("line", "") or "").strip()
    if raw_line.isdigit() and int(raw_line) >= 1:
        return int(raw_line)
    detail = str(finding.get("detail", "") or "")
    m = _DETAIL_LINE_RE.search(detail)
    if m:
        val = int(m.group(1))
        if val >= 1:
            return val
    return 1


def _finding_rule_id(finding: Dict[str, Any]) -> str:
    subrule = str(finding.get("subrule", "") or "").strip()
    if subrule:
        return subrule
    rule = str(finding.get("rule", "") or "").strip()
    return rule or "MAAT-00"


def _rule_short_description(rule_id: str) -> str:
    if rule_id in _RULE_DESCRIPTIONS:
        return _RULE_DESCRIPTIONS[rule_id]
    base = rule_id.rstrip("abcdefghijklmnopqrstuvwxyz")
    if base in _RULE_DESCRIPTIONS:
        return _RULE_DESCRIPTIONS[base]
    return f"Maat static or E2E verification rule {rule_id}."


def _collect_all_findings(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    raw_list = list(report.get("findings") or [])
    e2e_sub = report.get("e2e")
    if isinstance(e2e_sub, dict) and not raw_list:
        raw_list.extend(list(e2e_sub.get("findings") or []))
    return [f for f in raw_list if isinstance(f, dict)]


def findings_to_sarif(
    report: Dict[str, Any],
    tool_version: str = "2.0.0",
) -> Dict[str, Any]:
    """Convert a Maat validation or E2E report dict into valid SARIF 2.1.0."""
    fallback_uri = _normalize_uri(
        str(
            report.get("ui")
            or report.get("server")
            or report.get("spec_name")
            or "maat-report"
        )
    )
    findings = _collect_all_findings(report)
    rules_map: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for finding in findings:
        rule_id = _finding_rule_id(finding)
        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": _rule_short_description(rule_id)},
                "defaultConfiguration": {"level": "error"},
            }
        detail = str(finding.get("detail", "") or "").strip() or rule_id
        suggested_fix = str(finding.get("suggested_fix", "") or "").strip()
        msg_text = f"{detail} Fix: {suggested_fix}" if suggested_fix else detail

        raw_sev = str(finding.get("level") or finding.get("severity") or "error").lower()
        level = raw_sev if raw_sev in ("error", "warning", "note", "none") else "error"

        raw_file = str(finding.get("file", "") or "").strip()
        uri = _normalize_uri(raw_file) if raw_file else fallback_uri
        start_line = _parse_start_line(finding)

        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": msg_text},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": start_line},
                        }
                    }
                ],
            }
        )

    ordered_rules = [rules_map[k] for k in sorted(rules_map)]
    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Maat",
                        "version": str(tool_version),
                        "informationUri": "https://github.com/blindlabs-ai/maat",
                        "rules": ordered_rules,
                    }
                },
                "results": results,
            }
        ],
    }


def list_git_changed_files(
    repo_root: Path,
    base_ref: str = "HEAD",
) -> List[Path]:
    """Return sorted existing Paths changed relative to base_ref via git CLI."""
    ref = str(base_ref or "").strip()
    if not ref or ref.startswith("-"):
        raise ValueError(f"Unsafe git base_ref: {base_ref!r}")
    root = Path(repo_root).resolve()
    if not root.exists():
        return []

    rel_paths: List[str] = []
    diff_proc = subprocess.run(
        ["git", "-C", str(root), "diff", "--name-only", "--diff-filter=ACMRTUXB", ref],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    if diff_proc.returncode == 0:
        rel_paths.extend(line.strip() for line in diff_proc.stdout.splitlines() if line.strip())
    elif ref == "HEAD":
        staged_proc = subprocess.run(
            ["git", "-C", str(root), "diff", "--cached", "--name-only"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if staged_proc.returncode == 0:
            rel_paths.extend(
                line.strip() for line in staged_proc.stdout.splitlines() if line.strip()
            )

    if ref == "HEAD":
        untracked_proc = subprocess.run(
            ["git", "-C", str(root), "ls-files", "--others", "--exclude-standard"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if untracked_proc.returncode == 0:
            rel_paths.extend(
                line.strip() for line in untracked_proc.stdout.splitlines() if line.strip()
            )

    seen: set[Path] = set()
    out: List[Path] = []
    for rel in rel_paths:
        cand = (root / rel).resolve()
        if cand.is_file() and cand not in seen:
            seen.add(cand)
            out.append(cand)
    out.sort()
    return out


class _FormButtonFinder(HTMLParser):
    """Track <form> scope and record <button> start tags missing explicit type."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.form_depth = 0
        self.hits: List[Tuple[int, int, str]] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        if t == "form":
            self.form_depth += 1
            return
        if t == "button" and self.form_depth > 0:
            has_type = any((k or "").lower() == "type" for k, _ in attrs)
            if not has_type:
                lineno, col = self.getpos()
                raw = self.get_starttag_text() or ""
                self.hits.append((lineno, col, raw))

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form" and self.form_depth > 0:
            self.form_depth -= 1


def _line_offsets(text: str) -> List[int]:
    starts = [0]
    for idx, ch in enumerate(text):
        if ch == "\n":
            starts.append(idx + 1)
    return starts


def _apply_form_button_fix_html(
    html_text: str,
    attr_literal: str = 'type="button"',
) -> Tuple[str, List[Dict[str, Any]]]:
    finder = _FormButtonFinder()
    try:
        finder.feed(html_text)
        finder.close()
    except Exception:
        return html_text, []
    if not finder.hits:
        return html_text, []

    starts = _line_offsets(html_text)
    edits: List[Tuple[int, int, str, str, int]] = []
    for lineno, col, raw in finder.hits:
        if lineno < 1 or lineno > len(starts):
            continue
        pos = starts[lineno - 1] + col
        if not html_text.startswith(raw, pos):
            continue
        if not raw.lower().startswith("<button"):
            continue
        insert_pos = pos + len("<button")
        after_tag = raw[:7] + " " + attr_literal + raw[7:]
        edits.append((insert_pos, insert_pos, " " + attr_literal, raw, lineno))
        # keep after_tag only via replacement verification below
        _ = after_tag

    if not edits:
        return html_text, []

    out = html_text
    changes: List[Dict[str, Any]] = []
    for start_i, end_i, ins, raw, lineno in reversed(edits):
        out = out[:start_i] + ins + out[end_i:]
        changes.append(
            {
                "line": lineno,
                "kind": "add_button_type",
                "before": raw,
                "after": raw[:7] + ins + raw[7:],
            }
        )
    changes.reverse()
    return out, changes


def _apply_form_button_fix_python(src_text: str) -> Tuple[str, List[Dict[str, Any]]]:
    try:
        tree = ast.parse(src_text)
    except SyntaxError:
        return src_text, []

    starts = _line_offsets(src_text)
    pending_slices: List[Tuple[int, int, str, str, int]] = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Constant) and isinstance(node.value, str)):
            continue
        val_low = node.value.lower()
        if "<form" not in val_low or "<button" not in val_low:
            continue
        if node.lineno is None or node.end_lineno is None or node.col_offset is None or node.end_col_offset is None:
            continue
        if node.lineno < 1 or node.end_lineno > len(starts):
            continue
        s_idx = starts[node.lineno - 1] + node.col_offset
        e_idx = starts[node.end_lineno - 1] + node.end_col_offset
        seg = src_text[s_idx:e_idx]
        if "<button" not in seg.lower():
            continue
        attr_lit = "type='button'" if ('"' in seg and '"""' not in seg) else 'type="button"'
        fixed_seg, seg_changes = _apply_form_button_fix_html(seg, attr_literal=attr_lit)
        if seg_changes and fixed_seg != seg:
            pending_slices.append((s_idx, e_idx, fixed_seg, seg, node.lineno))

    if not pending_slices:
        return src_text, []

    # Sort descending and skip overlapping slices (e.g. parent vs child AST nodes).
    pending_slices.sort(key=lambda item: (item[0], item[1]), reverse=True)
    candidate = src_text
    last_start = len(src_text) + 1
    applied_changes: List[Dict[str, Any]] = []
    for s_idx, e_idx, fixed_seg, orig_seg, base_line in pending_slices:
        if e_idx > last_start:
            continue
        _, seg_changes = _apply_form_button_fix_html(orig_seg)
        candidate = candidate[:s_idx] + fixed_seg + candidate[e_idx:]
        last_start = s_idx
        for ch in reversed(seg_changes):
            applied_changes.append(
                {
                    "line": base_line + int(ch["line"]) - 1,
                    "kind": ch["kind"],
                    "before": ch["before"],
                    "after": ch["after"],
                }
            )

    try:
        ast.parse(candidate)
    except SyntaxError:
        return src_text, []

    applied_changes.reverse()
    return candidate, applied_changes


def _apply_ascii_punctuation_fix(text: str) -> Tuple[str, List[Dict[str, Any]]]:
    out_lines: List[str] = []
    changes: List[Dict[str, Any]] = []
    for idx, line in enumerate(text.splitlines(keepends=True), start=1):
        new_line = line
        for bad_ch, good_txt in _PUNCT_MAP:
            if bad_ch in new_line:
                new_line = new_line.replace(bad_ch, good_txt)
        if new_line != line:
            changes.append(
                {
                    "line": idx,
                    "kind": "normalize_ascii_punctuation",
                    "before": line.rstrip("\r\n"),
                    "after": new_line.rstrip("\r\n"),
                }
            )
        out_lines.append(new_line)
    return "".join(out_lines), changes


def apply_safe_fixes(
    paths: Sequence[Path],
    dry_run: bool = True,
    normalize_ascii: bool = False,
) -> Dict[str, Any]:
    """
    Apply deterministic safe codemods across target files:
    1) Add explicit type="button" to <button> elements inside <form> missing type.
    2) Optionally normalize non-ASCII punctuation (-- / -> / quotes) when requested.
    """
    all_changes: List[Dict[str, Any]] = []
    files_changed = 0
    files_scanned = 0

    for raw_p in paths:
        fp = Path(raw_p)
        if not fp.is_file():
            continue
        files_scanned += 1
        orig_text = fp.read_text("utf-8", errors="replace")
        cur_text = orig_text
        file_changes: List[Dict[str, Any]] = []

        suffix = fp.suffix.lower()
        if suffix in (".html", ".htm"):
            cur_text, btn_changes = _apply_form_button_fix_html(cur_text)
            file_changes.extend(btn_changes)
        elif suffix == ".py":
            cur_text, btn_changes = _apply_form_button_fix_python(cur_text)
            file_changes.extend(btn_changes)

        if normalize_ascii and suffix in (".md", ".txt", ".html", ".htm", ".py"):
            cand_text, ascii_changes = _apply_ascii_punctuation_fix(cur_text)
            if ascii_changes:
                if suffix == ".py":
                    try:
                        ast.parse(cand_text)
                    except SyntaxError:
                        cand_text = cur_text
                        ascii_changes = []
                if ascii_changes:
                    cur_text = cand_text
                    file_changes.extend(ascii_changes)

        if cur_text != orig_text and file_changes:
            files_changed += 1
            for ch in file_changes:
                all_changes.append({"file": str(fp), **ch})
            if not dry_run:
                fp.write_text(cur_text, encoding="utf-8")

    return {
        "ok": True,
        "dry_run": bool(dry_run),
        "files_scanned": files_scanned,
        "files_changed": files_changed,
        "changes_count": len(all_changes),
        "changes": all_changes,
    }


def _canonical_finding(finding: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "rule": str(finding.get("rule", "") or ""),
        "subrule": str(finding.get("subrule", "") or ""),
        "file": _normalize_uri(str(finding.get("file", "") or "")) if finding.get("file") else "",
        "line": _parse_start_line(finding) if finding.get("line") or finding.get("file") else 0,
        "detail": str(finding.get("detail", "") or ""),
    }


def _canonical_e2e_verdicts(report: Dict[str, Any]) -> Dict[str, Any]:
    e2e_src = report.get("e2e") if isinstance(report.get("e2e"), dict) else report
    steps_raw = list(e2e_src.get("step_verdicts") or [])
    knocks_raw = list(e2e_src.get("knockout_verdicts") or [])
    steps = [
        {
            "id": str(s.get("id", "")),
            "ok": bool(s["passed"]) if "passed" in s else bool(s.get("ok", False)),
            "status": int(s.get("status", 0)) if str(s.get("status", "")).isdigit() else 0,
        }
        for s in steps_raw
        if isinstance(s, dict)
    ]
    knocks = [
        {
            "kind": str(k.get("name") or k.get("kind") or k.get("knockout") or ""),
            "ok": bool(k["passed"]) if "passed" in k else bool(k.get("ok", False)),
            "detail": str(k.get("detail", "")),
        }
        for k in knocks_raw
        if isinstance(k, dict)
    ]
    out: Dict[str, Any] = {}
    if steps or knocks or e2e_src.get("receipt_sha256"):
        out["spec_name"] = str(e2e_src.get("spec_name", "") or "")
        out["step_verdicts"] = steps
        out["knockout_verdicts"] = knocks
        if e2e_src.get("receipt_sha256"):
            out["e2e_receipt_sha256"] = str(e2e_src["receipt_sha256"])
    return out


def build_receipt(report: Dict[str, Any]) -> Dict[str, Any]:
    """
    Build a deterministic canonical SHA-256 receipt over sorted verdicts.
    Excludes wall-clock timestamps, durations, and ephemeral ports.
    """
    findings = [_canonical_finding(f) for f in _collect_all_findings(report)]
    findings.sort(
        key=lambda x: (x["rule"], x["subrule"], x["file"], x["line"], x["detail"])
    )
    by_rule_raw = report.get("by_rule")
    if isinstance(by_rule_raw, dict):
        by_rule = {str(k): int(v) for k, v in sorted(by_rule_raw.items())}
    else:
        counts: Dict[str, int] = {}
        for f in findings:
            r = f["rule"] or "MAAT-00"
            counts[r] = counts.get(r, 0) + 1
        by_rule = {k: counts[k] for k in sorted(counts)}

    payload: Dict[str, Any] = {
        "schema": "maat.receipt/v1",
        "ok": bool(report.get("ok", len(findings) == 0)),
        "surface": str(report.get("surface", "") or ""),
        "findings_count": int(report.get("findings_count", len(findings))),
        "by_rule": by_rule,
        "findings": findings,
    }
    e2e_verdicts = _canonical_e2e_verdicts(report)
    if e2e_verdicts:
        payload["e2e"] = e2e_verdicts

    canonical_json = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    receipt_sha256 = hashlib.sha256(canonical_json.encode("ascii")).hexdigest()
    return {
        "schema": "maat.receipt/v1",
        "ok": payload["ok"],
        "receipt_sha256": receipt_sha256,
        "findings_count": payload["findings_count"],
        "by_rule": by_rule,
        "payload": payload,
    }


__all__ = [
    "SARIF_SCHEMA_URL",
    "apply_safe_fixes",
    "build_receipt",
    "findings_to_sarif",
    "list_git_changed_files",
]
