"""Guard-aware deterministic postfinders for CSV reader robustness defects.

Two concrete defects are checked in Python files that consume CSV through the
standard ``csv`` module:

* a ``csv.reader``/``DictReader`` call without ``strict=True`` silently
  swallows unclosed-quote rows instead of raising;
* row iteration without ``except csv.Error`` (or a raised field-size limit)
  lets an oversized field abort with an uncaught exception.

The guarded variant of the same file (``strict=True`` in the reader call or
``csv.Error`` handling around the loop) suppresses the matching finding.
"""

from __future__ import annotations

import re
from typing import Any, Mapping

_PY_PATH = re.compile(r"\.py$", re.IGNORECASE)
_CSV_IMPORT = re.compile(r"^\s*(?:import\s+csv\b|from\s+csv\s+import\b)", re.MULTILINE)
_READER_CALL = re.compile(r"csv\.(?:reader|DictReader)\s*\(")
_STRICT = re.compile(r"strict\s*=\s*True")
_READER_ASSIGN = re.compile(r"(\w+)\s*=\s*csv\.(?:reader|DictReader)\s*\(")
_LOOP_IN_NAME = re.compile(r"for\s+[^:\n]+?\s+in\s+(\w+)\s*(?::|\))")
_LOOP_INLINE = re.compile(r"for\s+[^:\n]+?\s+in\s+csv\.(?:reader|DictReader)\s*\(")
_NEXT_NAME = re.compile(r"next\(\s*(\w+)\s*[,)]")
_ERROR_GUARD = re.compile(r"except\s*\(?[^:\n]*\bcsv\.Error\b")
_FIELD_LIMIT = re.compile(r"field_size_limit\s*\(")
_REGISTERED_DIALECT = re.compile(
    r"csv\.register_dialect\(\s*[\"']([\w.-]+)[\"']\s*,([^)\n]*)\)"
)
_DIALECT_ARG = re.compile(r"\bdialect\s*=\s*[\"']?([\w.-]+)[\"']?")
_SIBLING = {
    "strict": re.compile(r"strict|unclosed|unterminated|swallow", re.IGNORECASE),
    "error": re.compile(r"csv\.?error|field[- ]?size|oversized|field limit", re.IGNORECASE),
}
_TITLES = {
    "strict": "csv reader is opened without strict mode, so unclosed-quote rows are silently swallowed instead of raising csv.Error",
    "error": "CSV rows are iterated without catching csv.Error, so an oversized field over the default field size limit raises an uncaught exception",
}


def _line_of(content: str, offset: int) -> int:
    return content.count("\n", 0, offset) + 1


def _call_text(content: str, start: int) -> str:
    depth = 0
    for pos in range(start, min(len(content), start + 400)):
        char = content[pos]
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return content[start : pos + 1]
    return content[start : start + 400]


def _strip(line: str) -> str:
    return re.sub(r"\s+", " ", line.strip())


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def _try_has_csv_error_handler(lines: list[str], try_index: int) -> bool:
    try_indent = _indent(lines[try_index])
    for index in range(try_index + 1, len(lines)):
        line = lines[index]
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = _indent(line)
        if indent > try_indent:
            continue
        if indent < try_indent:
            return False
        stripped = line.strip()
        if stripped.startswith("except"):
            if _ERROR_GUARD.match(stripped):
                return True
            continue
        if stripped.startswith(("else:", "finally:")):
            continue
        return False
    return False


def _try_guard_protects(lines: list[str], index: int) -> bool:
    limit = _indent(lines[index])
    for back in range(index - 1, -1, -1):
        line = lines[back]
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = _indent(line)
        if indent >= limit:
            continue
        stripped = line.strip()
        if stripped == "try:":
            if _try_has_csv_error_handler(lines, back):
                return True
        elif stripped.startswith(("def ", "async def ", "class ")):
            return False
        limit = indent
    return False


def _field_limit_protects(lines: list[str], index: int) -> bool:
    indent = _indent(lines[index])
    fn_start, fn_indent = 0, -1
    for back in range(index - 1, -1, -1):
        line = lines[back]
        if not line.strip():
            continue
        bi = _indent(line)
        if bi < indent and line.lstrip().startswith(("def ", "async def ")):
            fn_start, fn_indent = back, bi
            break
    for k in range(fn_start, index):
        if not _FIELD_LIMIT.search(lines[k]):
            continue
        if fn_indent < 0 and _indent(lines[k]) != 0:
            continue
        return True
    return False


def _iteration_protected(lines: list[str], anchor: int) -> bool:
    index = anchor - 1
    if index < 0 or index >= len(lines):
        return False
    return _try_guard_protects(lines, index) or _field_limit_protects(lines, index)


def _duplicate(findings: list[Mapping[str, Any]], path: str, anchor: int, mech: str) -> bool:
    for existing in findings:
        if not isinstance(existing, Mapping):
            continue
        if str(existing.get("file") or "") != path:
            continue
        title = str(existing.get("title") or "")
        line = existing.get("line")
        if isinstance(line, int) and abs(line - anchor) <= 10 and _SIBLING[mech].search(title):
            return True
    return False


def _candidate(path: str, mech: str, anchor: int, line: str) -> dict[str, Any]:
    return {
        "title": _TITLES[mech],
        "file": path,
        "line": anchor,
        "severity": "medium",
        "evidence": _strip(line)[:240],
        "validated": False,
    }


def analyze_file(path: str, content: str) -> list[dict[str, Any]]:
    if not _PY_PATH.search(path):
        return []
    if not (_CSV_IMPORT.search(content) or _READER_CALL.search(content)):
        return []
    lines = content.split("\n")
    out: list[dict[str, Any]] = []
    strict_dialects = {
        name
        for name, options in _REGISTERED_DIALECT.findall(content)
        if _STRICT.search(options)
    }
    seen_reader_lines: set[int] = set()
    for match in _READER_CALL.finditer(content):
        text = _call_text(content, match.start())
        if _STRICT.search(text):
            continue
        dialect = _DIALECT_ARG.search(text)
        if dialect and dialect.group(1) in strict_dialects:
            continue
        anchor = _line_of(content, match.start())
        if anchor in seen_reader_lines:
            continue
        seen_reader_lines.add(anchor)
        if not _duplicate(out, path, anchor, "strict"):
            out.append(_candidate(path, "strict", anchor, lines[anchor - 1]))
    names = set(_READER_ASSIGN.findall(content))
    anchors: list[int] = []
    for k, line in enumerate(lines):
        if _LOOP_INLINE.search(line):
            anchors.append(k + 1)
            continue
        for name in _LOOP_IN_NAME.findall(line):
            if name in names:
                anchors.append(k + 1)
    for match in _NEXT_NAME.finditer(content):
        if match.group(1) in names:
            anchors.append(_line_of(content, match.start()))
    unguarded = [anchor for anchor in anchors if not _iteration_protected(lines, anchor)]
    if unguarded:
        anchor = max(unguarded)
        if not _duplicate(out, path, anchor, "error"):
            out.append(_candidate(path, "error", anchor, lines[anchor - 1]))
    return out


def merge_csv_findings(
    job: Mapping[str, Any], findings: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    if not isinstance(findings, list):
        return findings
    merged = list(findings)
    for item in job.get("contents") or []:
        if not (
            isinstance(item, Mapping)
            and isinstance(item.get("path"), str)
            and isinstance(item.get("content"), str)
        ):
            continue
        for candidate in analyze_file(item["path"], item["content"]):
            mech = "strict" if "strict" in candidate["title"] else "error"
            if _duplicate(merged, candidate["file"], candidate["line"], mech):
                continue
            merged.append(candidate)
    return merged
