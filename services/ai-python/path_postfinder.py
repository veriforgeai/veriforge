"""Guard-aware deterministic postfinders for CLI output-path traversal defects.

A file that accepts an output path from a CLI argument or flag and then opens
it for writing without a containment check allows ``..`` segments or absolute
paths to escape the working directory.  The checks cover Python ``argparse``
``--output`` handlers and Go ``flag`` ``output`` handlers, and stay quiet when
the file already normalizes and rejects absolute or parent-relative paths.
"""

from __future__ import annotations

import re
from typing import Any, Mapping

_PY_PATH = re.compile(r"\.py$", re.IGNORECASE)
_GO_PATH = re.compile(r"\.go$", re.IGNORECASE)
_PY_OUTPUT_ARG = re.compile(r'add_argument\(\s*["\'](?:--output|-o)["\']')
_PY_OUTPUT_WRITE = re.compile(
    r'open\(\s*(?:args\.)?output\b[^)\n]*["\'][wa]b?["\']|open\(\s*(?:args\.)?output\b'
    r"|Path\(\s*(?:args\.)?output\s*\)\.write_text"
)
_PY_CONTAINMENT = re.compile(
    r"os\.path\.normpath|os\.path\.realpath|\.resolve\(\)|commonpath|commonprefix"
    r"|os\.path\.isabs|isabs\(|startswith\(\s*[\"']\.\.|relative_to|Path\([^)]*\)\.resolve"
)
_GO_OUTPUT_FLAG = re.compile(r'(?:fs|flag)\.String\(\s*"output"')
_GO_OUTPUT_WRITE = re.compile(
    r"(?:writeLines|os\.Create|os\.WriteFile|os\.OpenFile|filepath\.Join)\(\s*\*output\b"
)
_GO_OUTPUT_TEST = re.compile(r'if\s+\*output\s*!=\s*""')
_GO_CONTAINMENT = re.compile(
    r'strings\.Contains\(\s*\*output\s*,\s*"\.\."|strings\.HasPrefix\(\s*\*output'
    r"|filepath\.IsAbs\(\s*\*output|filepath\.Rel\(|filepath\.Clean\(\s*\*output\s*\)\s*[!=]|\.\.`?\)"
)
_TITLES = {
    "py": "Output path from the --output argument is written without containment validation, allowing path traversal outside the working directory via .. segments or absolute paths",
    "go": "Output path from the --output flag is written without traversal validation, allowing parent-directory or absolute paths outside the working directory",
}
_SIBLING = re.compile(r"traversal|output path|containment|\.\.|absolute path", re.IGNORECASE)


def _strip(line: str) -> str:
    return re.sub(r"\s+", " ", line.strip())


def _duplicate(findings: list[Mapping[str, Any]], path: str, anchor: int) -> bool:
    for existing in findings:
        if not isinstance(existing, Mapping):
            continue
        if str(existing.get("file") or "") != path:
            continue
        line = existing.get("line")
        if isinstance(line, int) and abs(line - anchor) <= 4 and _SIBLING.search(str(existing.get("title") or "")):
            return True
        if _SIBLING.search(str(existing.get("title") or "")) and "traversal" in str(existing.get("title") or "").lower():
            return True
    return False


def _candidate(path: str, lang: str, anchor: int, line: str) -> dict[str, Any]:
    return {
        "title": _TITLES[lang],
        "file": path,
        "line": anchor,
        "severity": "medium",
        "evidence": _strip(line)[:240],
        "validated": False,
    }


def _analyze_python(path: str, content: str, lines: list[str]) -> list[dict[str, Any]]:
    if not _PY_OUTPUT_ARG.search(content) or not _PY_OUTPUT_WRITE.search(content):
        return []
    if _PY_CONTAINMENT.search(content):
        return []
    anchor = next(
        (k + 1 for k, line in enumerate(lines) if _PY_OUTPUT_WRITE.search(line)),
        None,
    )
    if anchor is None:
        return []
    return [_candidate(path, "py", anchor, lines[anchor - 1])]


def _analyze_go(path: str, content: str, lines: list[str]) -> list[dict[str, Any]]:
    if not _GO_OUTPUT_FLAG.search(content) or not _GO_OUTPUT_WRITE.search(content):
        return []
    if _GO_CONTAINMENT.search(content):
        return []
    anchor = next(
        (k + 1 for k, line in enumerate(lines) if _GO_OUTPUT_WRITE.search(line)),
        None,
    ) or next(
        (k + 1 for k, line in enumerate(lines) if _GO_OUTPUT_TEST.search(line)),
        None,
    )
    if anchor is None:
        return []
    return [_candidate(path, "go", anchor, lines[anchor - 1])]


def analyze_file(path: str, content: str) -> list[dict[str, Any]]:
    lines = content.split("\n")
    if _PY_PATH.search(path):
        return _analyze_python(path, content, lines)
    if _GO_PATH.search(path):
        return _analyze_go(path, content, lines)
    return []


def merge_path_findings(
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
            if _duplicate(merged, candidate["file"], candidate["line"]):
                continue
            merged.append(candidate)
    return merged
