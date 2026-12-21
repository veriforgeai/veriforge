"""Deterministic multi-line secret-screening post-finder for Go sources.

The model can miss a guard that screens extracted diff/code text for
credentials one line at a time: a credential split across lines (key and
``=`` on one line, the literal value on the next) never matches a
single-line check, so the value can flow into stored or published text.

This post-finder checks that mechanism mechanically, guard-aware like
``auth_postfinder``:

* a Go predicate screens one string line for secrets (``contains...Secret``
  over a secret regexp pattern);
* a sibling function assembles multi-line text from a ``lines`` slice and
  calls that predicate on single lines only;
* when the assembly function carries a multi-line guard (for example a
  ``maskMultiline...`` or ``...Multiline...Context`` helper, or masked
  lines), the mechanism is considered handled and nothing is reported.

Evidence is the comment-stripped call site and is redacted, so no secret
value is ever emitted in findings or logs.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

from auth_postfinder import (
    _content_items,
    _finding_line,
    _go_functions,
    _is_go_path,
    _scan_go,
    _split_go_lines,
)
from secret_redaction import redact_comprehensive

_SECRET_PREDICATE_NAME_RE = re.compile(
    r"(?i)^(?:contains?|has|is|check|looks?_?like|screen|detect|matches?)"
    r"[A-Za-z0-9_]*(?:secret|credential|sensitive)"
)
_SECRET_PATTERN_IDENT_RE = re.compile(
    r"(?i)\b(?:[A-Za-z_][A-Za-z0-9_]*(?:secret|credential|token|password|passwd|api_?key)"
    r"[A-Za-z0-9_]*pattern[A-Za-z0-9_]*"
    r"|[A-Za-z_][A-Za-z0-9_]*pattern[A-Za-z0-9_]*"
    r"(?:secret|credential|token|password|passwd|api_?key)[A-Za-z0-9_]*)\b"
)
_MULTILINE_GUARD_RE = re.compile(
    r"(?i)\b([A-Za-z_][A-Za-z0-9_]*"
    r"(?:multiline|multi_line|maskedlines|masked_lines|continuationline|continuation_line)"
    r"[A-Za-z0-9_]*)\s*\("
)
_LOG_LIKE_RE = re.compile(
    r"(?i)(?:log|debug|print|trace|warn|info|error|dump|fmt|report|emit|sprintf|fprintf)"
)
_LOG_CALL_LINE_RE = re.compile(
    r"^\s*(?:[A-Za-z_][A-Za-z0-9_]*\s*\.\s*)*"
    r"(?:log|logger|slog|stdlog|klog|zap|fmt|print|println|printf|debug|trace|warn|info|dump|report|emit)\w*"
    r"\s*(?:\.\s*[A-Za-z_]\w*\s*)?\("
)
_SPLIT_RE = re.compile(r"\bstrings\.Split\s*\(")
_SPLIT_ASSIGN_RE = re.compile(r"(?m)^\s*([A-Za-z_][A-Za-z0-9_]*)\s*:?=[^\n]*\bstrings\.Split\s*\(")
_RANGE_VAR_RE = re.compile(r"\bfor\s+([^;\n]*?)\s*:?=\s*range\b")
_LOOP_LOOKBACK_RE = re.compile(r"\bfor\b[^\n]*(?:-=\s*1|\+\+|--|- 1\b)")
_JOIN_RE = re.compile(r"\bstrings\.Join\s*\(")

_SECRET_CLAIM_RE = re.compile(
    r"(?i)"
    r"(?=[^\n]*(?:secret|credential|sensitive|token|password))"
    r"(?=[^\n]*(?:multiline|multi-line|continuation|first line|anchor line|next line|previous line|preceding))"
    r"(?=[^\n]*\b(?:screen|check|detect|scan|mask|guard|filter|inspect|miss|bypass|skip|ignor|contain|catch|only|drop|leak)\w*)"
)

_TITLE = (
    "Multiline secret screening bypass: credential check runs only on the "
    "anchor line, so secrets on continuation lines pass"
)
_EVIDENCE_LIMIT = 200


def _is_secret_predicate(name: str, body_code: str) -> bool:
    if not _SECRET_PREDICATE_NAME_RE.search(name):
        return False
    return bool(_SECRET_PATTERN_IDENT_RE.search(body_code))


def _is_multiline_assembly(body_code: str) -> bool:
    if not _SPLIT_RE.search(body_code):
        return False
    if not _JOIN_RE.search(body_code):
        return False
    return bool(_LOOP_LOOKBACK_RE.search(body_code))


_STRING_LITERAL_RE = re.compile(r'"(?:\\.|[^"\\])*"|`[^`]*`' + r"|'(?:\\.|[^'\\])*'")
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_INDEX_BASE_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\[")
_GO_SCALARS = frozenset(
    {
        "true",
        "false",
        "nil",
        "len",
        "cap",
        "string",
        "int",
        "byte",
        "rune",
        "bool",
    }
)


_STRING_LITERAL_FULL_RE = re.compile(r'^(?:"(?:\\.|[^"\\])*"|`[^`]*`)$')
_GO_PACKAGES = frozenset(
    {
        "bytes",
        "context",
        "errors",
        "fmt",
        "http",
        "io",
        "json",
        "maps",
        "math",
        "net",
        "os",
        "path",
        "reflect",
        "regexp",
        "slices",
        "sort",
        "strconv",
        "strings",
        "sync",
        "time",
        "unicode",
        "url",
        "utf8",
    }
)


def _rhs_is_single_line(rhs: str, single_line: set[str], split_slices: set[str]) -> bool:
    stripped = rhs.strip()
    if _STRING_LITERAL_FULL_RE.match(stripped):
        return True
    if re.search(r"\bJoin\s*\(", stripped):
        return False
    indexed_bases = set(_INDEX_BASE_RE.findall(rhs))
    no_index = re.sub(r"\[[^\[\]]*\]", "", rhs)
    no_strings = _STRING_LITERAL_RE.sub('""', no_index)
    for match in _IDENT_RE.finditer(no_strings):
        name = match.group(0)
        start, end = match.span()
        after = no_strings[end:].lstrip()
        before = no_strings[:start].rstrip()
        if after.startswith("(") or before.endswith("."):
            continue
        if after.startswith(".") and name in _GO_PACKAGES:
            continue
        if name in indexed_bases:
            if name in split_slices or name in single_line:
                continue
            return False
        if name in single_line or name in _GO_SCALARS:
            continue
        return False
    return True


def _single_line_targets(body_code: str) -> tuple[set[str], set[str]]:
    single_line: set[str] = set()
    split_slices = set(_SPLIT_ASSIGN_RE.findall(body_code))
    for match in _RANGE_VAR_RE.finditer(body_code):
        for name in match.group(1).split(","):
            name = name.strip()
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) and name != "_":
                single_line.add(name)
    assigns = [
        (match.group(1), match.group(2).strip())
        for match in re.finditer(
            r"(?m)^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?::=|=)\s*(.+)$", body_code
        )
        if match.group(1) not in split_slices
    ]
    reassigned_multiline: set[str] = set()
    changed = True
    while changed:
        changed = False
        for lhs, rhs in assigns:
            if lhs == "_" or lhs in reassigned_multiline:
                continue
            if _rhs_is_single_line(rhs, single_line, split_slices):
                if lhs not in single_line:
                    single_line.add(lhs)
                    changed = True
            elif lhs in single_line:
                single_line.discard(lhs)
                reassigned_multiline.add(lhs)
                changed = True
    return single_line, split_slices


def _is_single_line_arg(arg: str, single_line: set[str], split_slices: set[str]) -> bool:
    if not arg or "," in arg or "\n" in arg:
        return False
    if _STRING_LITERAL_FULL_RE.match(arg):
        return True
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", arg):
        return arg in single_line
    indexed = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\s*\[[^\[\]]+\]", arg)
    if indexed:
        base = indexed.group(1)
        return base in split_slices or base in single_line
    return _rhs_is_single_line(arg, single_line, split_slices)


def _single_line_call_lines(predicate: str, body_rows: list[tuple[int, str]]) -> list[int]:
    body_code = "\n".join(code for _line_no, code in body_rows)
    single_line, split_slices = _single_line_targets(body_code)
    call_re = re.compile(rf"\b{re.escape(predicate)}\s*\(([^()\n]*)\)")
    lines: list[int] = []
    for line_no, code in body_rows:
        for match in call_re.finditer(code):
            if _is_single_line_arg(match.group(1).strip(), single_line, split_slices):
                lines.append(line_no)
    return lines


def _guarded(body_code: str) -> bool:
    lines = body_code.split("\n")
    for index, line in enumerate(lines):
        for match in _MULTILINE_GUARD_RE.finditer(line):
            name = match.group(1)
            if _LOG_LIKE_RE.search(name):
                continue
            before = line[: match.start()].strip()
            if not before:
                continue
            wrapped = re.search(r"([A-Za-z_][\w.]*)\s*\($", before)
            if wrapped and _LOG_LIKE_RE.search(wrapped.group(1).rsplit(".", 1)[-1]):
                continue
            if re.fullmatch(r"_\s*:?=", before):
                continue
            assigned = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*(?::=|=)", before)
            if assigned and assigned.group(1) != "_":
                target = assigned.group(1)
                discard = re.compile(rf"^\s*_\s*(?:,\s*_)*\s*:?=\s*{re.escape(target)}\s*$")
                used = any(
                    other_index != index
                    and re.search(rf"\b{re.escape(target)}\b", other)
                    and not _LOG_CALL_LINE_RE.match(other)
                    and not discard.match(other)
                    for other_index, other in enumerate(lines)
                )
                if not used:
                    continue
            return True
    return False


_REJECT_STMT_RE = re.compile(r"\b(?:return|continue|break)\b")


_STRING_NOISE_RE = re.compile(r'"(?:\\.|[^"\\])*"|`[^`]*`|\'(?:\\.|[^\'\\])*\'')
_SPLIT_SOURCE_RE = re.compile(r"\bSplit(?:N|After)?\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*,")


def _strip_go_strings(text: str) -> str:
    return _STRING_NOISE_RE.sub('""', text)


def _branch_rejects(
    body_rows: list[tuple[int, str]], row_index: int, match: re.Match[str]
) -> bool:
    tail = _strip_go_strings(body_rows[row_index][1][match.end() :])
    brace = tail.find("{")
    if brace < 0:
        return False
    depth = 1
    top: list[str] = []
    for offset in range(row_index, len(body_rows)):
        text = tail[brace + 1 :] if offset == row_index else _strip_go_strings(body_rows[offset][1])
        for ch in text:
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return bool(_REJECT_STMT_RE.search("".join(top)))
            elif depth == 1:
                top.append(ch)
        top.append("\n")
    return bool(_REJECT_STMT_RE.search("".join(top)))


def _whole_input_check(predicates: Iterable[str], body_rows: list[tuple[int, str]]) -> bool:
    body_code = "\n".join(code for _line_no, code in body_rows)
    single_line, _split_slices = _single_line_targets(body_code)
    sources = set(_SPLIT_SOURCE_RE.findall(body_code))
    for predicate in predicates:
        call_re = re.compile(rf"\b{re.escape(predicate)}\s*\(([^()\n]*)\)")
        for row_index, (_line_no, code) in enumerate(body_rows):
            stripped = code.lstrip()
            if re.match(r"^return\b", stripped):
                kind = "return"
            elif re.match(r"^(?:if|switch)\b", stripped):
                kind = "branch"
            else:
                continue
            for match in call_re.finditer(code):
                arg = match.group(1).strip()
                if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", arg):
                    continue
                if arg in single_line or arg not in sources:
                    continue
                if kind == "return":
                    return True
                if code[: match.start()].rstrip().endswith("!"):
                    continue
                if _branch_rejects(body_rows, row_index, match):
                    return True
    return False


def analyze_items(
    items: Iterable[tuple[str, str]],
) -> tuple[list[dict[str, Any]], dict[str, list[tuple[int, int]]]]:
    """Return deterministic secret-screening findings and guarded ranges.

    The second mapping records functions where the multi-line guard is
    present so speculative model claims about the same mechanism inside
    those functions can be dropped.
    """
    findings: list[dict[str, Any]] = []
    guarded: dict[str, list[tuple[int, int]]] = {}
    for path, content in items:
        if not isinstance(path, str) or not isinstance(content, str) or not content:
            continue
        if not _is_go_path(path):
            continue
        lines = _split_go_lines(content)
        code_lines, plain_lines, brace_deltas, brace_opens, _started = _scan_go(lines)
        functions = _go_functions(lines, brace_deltas, brace_opens)
        predicates: set[str] = set()
        for name, start, end in functions:
            body_code = "\n".join(code_lines[start - 1 : end])
            if _is_secret_predicate(name, body_code):
                predicates.add(name)
        if not predicates:
            continue
        for name, start, end in functions:
            if name in predicates:
                continue
            body_rows = [(line_no, code_lines[line_no - 1]) for line_no in range(start, end + 1)]
            body_code = "\n".join(code for _line_no, code in body_rows)
            if not _is_multiline_assembly(body_code):
                continue
            call_lines: list[int] = []
            for predicate in sorted(predicates):
                call_lines.extend(_single_line_call_lines(predicate, body_rows))
            if not call_lines:
                continue
            plain_code = "\n".join(plain_lines[start - 1 : end])
            if _guarded(plain_code) or _whole_input_check(predicates, body_rows):
                guarded.setdefault(path, []).append((start, end))
                continue
            line_no = min(call_lines)
            evidence = redact_comprehensive(code_lines[line_no - 1].strip())[:_EVIDENCE_LIMIT]
            findings.append(
                {
                    "severity": "high",
                    "file": path,
                    "line": line_no,
                    "title": _TITLE,
                    "evidence": evidence,
                    "validated": False,
                }
            )
    return findings, guarded


def _claim_title(finding: Mapping[str, Any]) -> str:
    title = finding.get("title")
    return title if isinstance(title, str) else ""


def merge_secret_findings(
    job: Mapping[str, Any], findings: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Merge deterministic findings and drop guarded multi-line secret claims."""
    items = _content_items(job)
    if not items:
        return findings
    deterministic, guarded = analyze_items(items)
    if not deterministic and not guarded:
        return findings
    if not isinstance(findings, list):
        return findings
    kept: list[dict[str, Any]] = []
    for finding in findings:
        if isinstance(finding, Mapping) and guarded:
            path = finding.get("file")
            line = _finding_line(finding)
            if isinstance(path, str) and line is not None:
                ranges = guarded.get(path)
                if ranges and _SECRET_CLAIM_RE.search(_claim_title(finding)):
                    if any(start <= line <= end for start, end in ranges):
                        continue
        kept.append(finding)
    merged = list(kept)
    for candidate in deterministic:
        duplicate = False
        for existing in merged:
            if not isinstance(existing, Mapping):
                continue
            if existing.get("file") != candidate["file"]:
                continue
            line = _finding_line(existing)
            if line is None or abs(line - candidate["line"]) > 3:
                continue
            if _SECRET_CLAIM_RE.search(_claim_title(existing)):
                duplicate = True
                break
        if not duplicate:
            merged.append(candidate)
    return merged
