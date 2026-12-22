"""Guard-aware deterministic postfinders for inline Markdown parser defects.

Bank hints often return topically related Markdown classes that silence the
model on delimiter-level defects.  These checks re-examine the reviewed
TypeScript/JavaScript file for four concrete defects.  Like the other
postfinders, they only fire on the unguarded parser: each mechanism is
silenced only by its own hardened variant (code-span aware delimiter scan,
fence run-length check, nested-bold adjustment, bracket-depth label scan),
scoped to the function that implements it, and the fence check additionally
requires evidence of the defective ``startsWith("```")`` predicate rather
than falling back to the ``isFence`` declaration:

* the closing-delimiter scan does not skip backtick code spans;
* the fence predicate ignores fence run length and closing-fence shape;
* the italic closer search is not adjusted for nested ``**`` markers;
* the link-label scan stops at the first ``]`` instead of balancing brackets.

Only ``contents`` given in the job are inspected; a mechanism already reported
by the model is never re-reported.
"""

from __future__ import annotations

import re
from typing import Any, Mapping

_TS_PATH = re.compile(r"\.(?:[cm]?[jt]sx?)$", re.IGNORECASE)
_MD_SIGNAL = re.compile(r"```|markdownToHtml|parseInline|parseLink|findClosingDelimiter")
_FN = {
    "closing": re.compile(r"function\s+findClosingDelimiter\s*\("),
    "fence": re.compile(r"function\s+isFence\s*\("),
    "link": re.compile(r"function\s+parseLink\s*\("),
}
_BRACE_OPEN = re.compile(r"[{]")
_BRACE_CLOSE = re.compile(r"[}]")
_CODE_SPAN_USE = re.compile(r'indexOf\(\s*"`"|===\s*"`"|match\(/\s*`|includes\(\s*"`"')
_FENCE_LENGTH_GUARD = re.compile(r"fenceRun|isClosingFence|open(?:ing)?(?:Fence)?Length|openLen\b|run\.length")
_FENCE_STARTS = re.compile(r'startsWith\(\s*(?:"```"|\'```\'|`{3})')
_NESTED_CALL = re.compile(r'findClosingDelimiter\(\s*text\s*,\s*i\s*\+\s*1\s*,\s*"\*"\s*\)')
_NESTED_GUARD = re.compile(
    r'while\s*\([^)]*(?:end|idx)\b[^)]*(?:\*\*|"\*"|\'\*\')'
    r"|findClosingDelimiter\(\s*text\s*,\s*(?:end|idx)\s*\+\s*\d+"
)
_LABEL_BRACKET_GUARD = re.compile(r'===\s*"\["|==\s*"\["')
_LABEL_SCAN = re.compile(r"""indexOf\(\s*["'`]\]\s*["'`]\s*,""")
_LABEL_DEPTH_GUARD = re.compile(r"\bdepth\s*(?:\+\+|--|\+=|-=)")
_LABEL_CLOSE_GUARD = re.compile(r'===\s*"\]"|==\s*"\]"')
_LABEL_CLOSE_DEPTH_GUARD = re.compile(r'\]"[\s\S]{0,80}depth\s*===?\s*0[\s\S]{0,120}depth\s*--')
_LABEL_ESCAPE_GUARD = re.compile(r'===\s*"\\\\"')
_CALL_NAME = re.compile(r"\b([A-Za-z_$][\w$]*)\s*\(")
_SIBLING = {
    "closing": re.compile(r"code[- ]?span|inline code", re.IGNORECASE),
    "fence": re.compile(r"\bfence\w*\b", re.IGNORECASE),
    "nested": re.compile(r"nested|\*\*|\bbold\b", re.IGNORECASE),
    "link": re.compile(r"\blink\b|\blabel\b|\bbracket", re.IGNORECASE),
}
_TITLES = {
    "closing": "Inline code spans are not skipped when scanning for emphasis closing delimiters, so a delimiter inside a backtick code span ends the run early",
    "fence": "Fence detection treats any line starting with three backticks as a fence edge, ignoring fence run length and trailing info text on closing fences",
    "nested": "Italic emphasis closer search ignores nested ** bold markers, so single-asterisk emphasis can close inside or beside bold text",
    "link": "parseLink stops the link label at the first ] bracket, so nested or escaped brackets truncate the label and the URL",
}


def _function_span(lines: list[str], pattern: re.Pattern[str]) -> tuple[int, int] | None:
    for i, line in enumerate(lines):
        if not pattern.search(line):
            continue
        depth = 0
        seen = False
        for j in range(i, len(lines)):
            depth += len(_BRACE_OPEN.findall(lines[j])) - len(_BRACE_CLOSE.findall(lines[j]))
            if "{" in lines[j]:
                seen = True
            if seen and depth <= 0:
                return (i, j)
        return (i, len(lines) - 1)
    return None


def _label_helper_result_used(name: str, link_body: str) -> bool:
    call = re.escape(name)
    call_ref = rf"(?<![.\w$]){call}\s*\("
    for match in re.finditer(
        rf"(?:\b(?:const|let|var)\s+)?(?<![.\w$])([A-Za-z_$][\w$]*)\s*=\s*[^;\n]*{call_ref}",
        link_body,
    ):
        var = re.escape(match.group(1))
        for statement in re.split(r"[;\n]", link_body[match.end():]):
            if not re.search(rf"\b{var}\b", statement):
                continue
            if re.search(rf"\breturn\b[^;\n]*\b{var}\b", statement):
                return True
            if re.search(rf"\.(?:slice|substring|substr)\s*\([^;\n]*\b{var}\b", statement):
                return True
            if re.search(rf"\b{var}\b[^;\n]*\.(?:slice|substring|substr)\s*\(", statement):
                return True
    return (
        re.search(
            rf"(?:\breturn\b|\bif\b|\bwhile\b|\bswitch\b|\bcase\b|=>|[!?&|<>+\-*/])\s*[^;\n]*{call_ref}",
            link_body,
        )
        is not None
    )


def _balanced_label_helper(lines: list[str], link_body: str) -> bool:
    if _LABEL_SCAN.search(link_body):
        return False
    for name in set(_CALL_NAME.findall(link_body)):
        if not _label_helper_result_used(name, link_body):
            continue
        span = _function_span(lines, re.compile(rf"function\s+{re.escape(name)}\s*\("))
        if span is None:
            continue
        body = "\n".join(lines[span[0] : span[1] + 1])
        if (
            not _LABEL_SCAN.search(body)
            and _LABEL_BRACKET_GUARD.search(body)
            and _LABEL_DEPTH_GUARD.search(body)
            and _LABEL_CLOSE_GUARD.search(body)
            and _LABEL_CLOSE_DEPTH_GUARD.search(body)
            and _LABEL_ESCAPE_GUARD.search(body)
        ):
            return True
    return False


def _strip(line: str) -> str:
    return re.sub(r"\s+", " ", line.strip())


def _mech_of(candidate: Mapping[str, Any]) -> str:
    title = str(candidate.get("title") or "")
    if "code span" in title:
        return "closing"
    if "Fence" in title:
        return "fence"
    if "Italic" in title:
        return "nested"
    return "link"


def _same_file(a: str, b: str) -> bool:
    a = a.strip().lstrip("./")
    b = b.strip().lstrip("./")
    return a == b or a.endswith("/" + b) or b.endswith("/" + a)


def _duplicate(findings: list[Mapping[str, Any]], path: str, anchor: int, mech: str) -> bool:
    for existing in findings:
        if not isinstance(existing, Mapping):
            continue
        if not _same_file(str(existing.get("file") or ""), path):
            continue
        line = existing.get("line")
        if not isinstance(line, int) or abs(line - anchor) > 6:
            continue
        title = str(existing.get("title") or "")
        if _SIBLING[mech].search(title):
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
    if not _TS_PATH.search(path) or not _MD_SIGNAL.search(content):
        return []
    lines = content.split("\n")
    closing = _function_span(lines, _FN["closing"])
    closing_body = "\n".join(lines[closing[0] : closing[1] + 1]) if closing else ""
    fence = _function_span(lines, _FN["fence"])
    fence_body = "\n".join(lines[fence[0] : fence[1] + 1]) if fence else ""
    nested_at = next((k for k, line in enumerate(lines) if _NESTED_CALL.search(line)), None)
    link = _function_span(lines, _FN["link"])
    link_body = "\n".join(lines[link[0] : link[1] + 1]) if link else ""
    # Each mechanism is silenced only by its own hardened variant, scoped to
    # the function that implements it.
    closing_guarded = bool(closing) and "`" in closing_body
    fence_guarded = bool(fence) and bool(_FENCE_LENGTH_GUARD.search(fence_body))
    nested_guarded = (
        nested_at is not None
        and bool(_NESTED_GUARD.search("\n".join(lines[nested_at : nested_at + 7])))
    )
    link_guarded = bool(link) and (
        (bool(_LABEL_BRACKET_GUARD.search(link_body)) and not _LABEL_SCAN.search(link_body))
        or _balanced_label_helper(lines, link_body)
    )
    out: list[dict[str, Any]] = []
    if closing and not closing_guarded and _CODE_SPAN_USE.search(content):
        anchor = next(
            (k + 1 for k in range(closing[0], closing[1] + 1) if "indexOf(delimiter" in lines[k]),
            closing[0] + 1,
        )
        if not _duplicate(out, path, anchor, "closing"):
            out.append(_candidate(path, "closing", anchor, lines[anchor - 1]))
    if fence and not fence_guarded:
        anchor = next(
            (k + 1 for k in range(fence[0], fence[1] + 1) if _FENCE_STARTS.search(lines[k])),
            None,
        )
        if anchor is not None and not _duplicate(out, path, anchor, "fence"):
            out.append(_candidate(path, "fence", anchor, lines[anchor - 1]))
    if nested_at is not None and not nested_guarded:
        if not _duplicate(out, path, nested_at + 1, "nested"):
            out.append(_candidate(path, "nested", nested_at + 1, lines[nested_at]))
    if link and not link_guarded:
        anchor = next(
            (k + 1 for k in range(link[0], link[1] + 1) if _LABEL_SCAN.search(lines[k])),
            link[0] + 1,
        )
        if not _duplicate(out, path, anchor, "link"):
            out.append(_candidate(path, "link", anchor, lines[anchor - 1]))
    return out


def merge_markdown_findings(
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
            if _duplicate(merged, candidate["file"], candidate["line"], _mech_of(candidate)):
                continue
            merged.append(candidate)
    return merged
