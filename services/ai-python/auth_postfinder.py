"""Deterministic authorization post-finder.

Two high-precision authorization mechanisms are checked mechanically in Go
sources so their findings do not depend on model sampling variance:

* Admin allowlists that authorize a profile by ``profile.Email`` without a
  trusted-provider or verified-email guard (unverified-email spoof).
* OAuth login scope constants that request repository, org, or write/admin
  access beyond identity-only scopes (least-privilege violation).

When an allowlist function already carries a blocking provider or
verified-email guard before its email comparison, model findings claiming the
spoof mechanism for that function are dropped instead of emitted again.
"""

from __future__ import annotations

import re
from typing import Any, Iterable, Mapping

_FUNC_RE = re.compile(r"^func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\b")
_TOP_DECL_RE = re.compile(r"^(?:var|const|type|import|package)\b")
_ADMIN_FUNC_RE = re.compile(r"(?i)admin|allowlist|allow_list|authoriz|is_?allowed")
_EMAIL_VAR_RE = re.compile(r"(?i)\b([A-Za-z_][A-Za-z0-9_]*)\s*:=\s*[^\n]*\bprofile\.Email\b")
_PROVIDER_RE = re.compile(r"(?i)\b(?:auth_?provider|oauth_?provider|identity_?provider|provider)\b")
_VERIFIED_RE = re.compile(r"(?i)\b(?:email_?verified|verified_?email|email_?confirmed|is_?verified|verified_?address|ownership_?verified|verified)\b")
_BANG_RE = re.compile(r"!(?!=)")
_FALSE_OR_NIL_EQUALS_RE = re.compile(
    r"(?i)(?:==\s*false\b|\bfalse\s*==|!=\s*true\b|\btrue\s*!=|==\s*nil\b|\bnil\s*==)"
)
_POSITIVE_NEQ_RE = re.compile(r"(?i)!=\s*(?:false\b|nil\b)|\b(?:false|nil)\s*!=")
_RETURN_PASS_RE = re.compile(r"(?i)^return\s+(?:true\b|nil\b)")
_SCOPE_ASSIGN_RE = re.compile(
    r'^\s*(?:const\s+|var\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?::?=|(?:string\s*)?=)\s*"((?:[^"\\]|\\.)*)"\s*$'
)
_SCOPE_NAME_RE = re.compile(r"(?i)scope")
_SCOPE_CONTEXT_RE = re.compile(r"(?i)oauth|auth|login|github|sso|oidc|identity")
_BROAD_SCOPE_TOKENS = frozenset(
    {
        "repo",
        "public_repo",
        "repo_deployment",
        "repo:status",
        "repo:invite",
        "delete_repo",
        "security_events",
        "workflow",
        "write:discussion",
        "read:org",
        "write:org",
        "admin:org",
        "gist",
        "read:packages",
        "write:packages",
        "delete:packages",
    }
)
_BROAD_SCOPE_PREFIXES = ("repo:", "write:", "admin:", "delete:", "manage:")

_PROVENANCE_CLAIM_RE = re.compile(
    r"(?i)"
    r"(?:unverified|spoof|impersonat|without verifying|not verified|no verified|without proof|no proof|not proof)"
    r".*(?:email|allowlist|allow-list|login|admin)"
    r"|(?:email|allowlist|allow-list)"
    r".*(?:unverified|spoof|impersonat|without verifying|not verified|no verified|without proof|no proof|not proof|verified|ownership)"
)
_SCOPE_CLAIM_RE = re.compile(r"(?i)(scope|repo|least.?privilege|over.?broad|broad|write access|read:org|read.?write)")


def _scan_go(lines: list[str]) -> tuple[list[str], list[str], list[int], list[bool], list[bool]]:
    """Scan Go lines with carried block-comment and raw-string state.

    Returns per-line comment-free code (strings kept), code with string/rune
    literal contents removed, brace deltas outside strings/comments, whether
    an opening brace appeared outside strings/comments, and whether each line
    began inside a raw string or block comment.
    """
    code_lines: list[str] = []
    plain_lines: list[str] = []
    brace_deltas: list[int] = []
    brace_opens: list[bool] = []
    started_in_literal: list[bool] = []
    in_block = False
    in_raw = False
    for raw_line in lines:
        started_in_literal.append(in_raw or in_block)
        code_chars: list[str] = []
        plain_chars: list[str] = []
        delta = 0
        opened = False
        quote: str | None = None
        escaped = False
        i = 0
        length = len(raw_line)
        while i < length:
            ch = raw_line[i]
            if in_block:
                if ch == "*" and i + 1 < length and raw_line[i + 1] == "/":
                    in_block = False
                    i += 2
                    continue
                i += 1
                continue
            if in_raw:
                code_chars.append(ch)
                if ch == "`":
                    in_raw = False
                i += 1
                continue
            if quote is not None:
                code_chars.append(ch)
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == quote:
                    quote = None
                i += 1
                continue
            if ch == "/" and i + 1 < length and raw_line[i + 1] == "/":
                break
            if ch == "/" and i + 1 < length and raw_line[i + 1] == "*":
                in_block = True
                i += 2
                continue
            if ch == "`":
                in_raw = True
                code_chars.append(ch)
                i += 1
                continue
            if ch in ('"', "'"):
                quote = ch
                code_chars.append(ch)
                i += 1
                continue
            if ch == "{":
                delta += 1
                opened = True
            elif ch == "}":
                delta -= 1
            code_chars.append(ch)
            plain_chars.append(ch)
            i += 1
        code_lines.append("".join(code_chars))
        plain_lines.append("".join(plain_chars))
        brace_deltas.append(delta)
        brace_opens.append(opened)
    return code_lines, plain_lines, brace_deltas, brace_opens, started_in_literal


def _go_functions(lines: list[str], brace_deltas: list[int], brace_opens: list[bool]) -> list[tuple[str, int, int]]:
    """Return ``(name, start, end)`` 1-based inclusive ranges for top-level Go funcs."""
    functions: list[tuple[str, int, int]] = []
    idx = 0
    total = len(lines)
    while idx < total:
        match = _FUNC_RE.match(lines[idx])
        if not match:
            idx += 1
            continue
        name = match.group(1)
        start = idx + 1
        depth = 0
        seen_open = False
        end_idx = idx
        j = idx
        closed = False
        while j < total:
            if not seen_open and j > idx and (_FUNC_RE.match(lines[j]) or _TOP_DECL_RE.match(lines[j])):
                end_idx = idx
                closed = True
                break
            depth += brace_deltas[j]
            if brace_opens[j]:
                seen_open = True
            if seen_open and depth <= 0:
                end_idx = j
                closed = True
                break
            j += 1
        if not closed:
            end_idx = total - 1 if seen_open else idx
        functions.append((name, start, end_idx + 1))
        idx = max(end_idx + 1, idx + 1)
    return functions


def _is_broad_scope(literal: str) -> bool:
    for raw in re.split(r"[\s,]+", literal.strip()):
        token = raw.strip().lower()
        if not token:
            continue
        if token in _BROAD_SCOPE_TOKENS or token.startswith(_BROAD_SCOPE_PREFIXES):
            return True
    return False


def _guard_kinds(text: str) -> set[str]:
    kinds: set[str] = set()
    if _VERIFIED_RE.search(text):
        kinds.add("verified")
    if _PROVIDER_RE.search(text):
        kinds.add("provider")
    return kinds


def _term_is_negated(term: str) -> bool:
    if _BANG_RE.search(term):
        return True
    if _FALSE_OR_NIL_EQUALS_RE.search(term):
        return True
    stripped = _POSITIVE_NEQ_RE.sub(" ", term)
    return "!=" in stripped


def _condition_chains(plain: str) -> list[list[str]] | None:
    """Split an ``if`` condition into ``||`` chains of ``&&`` terms."""
    match = re.search(r"(?i)\bif\b", plain)
    if not match:
        return None
    condition = plain[match.end():]
    brace = condition.find("{")
    if brace >= 0:
        condition = condition[:brace]
    chains: list[list[str]] = [[]]
    depth = 0
    start = 0
    i = 0
    length = len(condition)
    while i < length:
        ch = condition[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            if depth > 0:
                depth -= 1
        elif depth == 0 and (condition.startswith("&&", i) or condition.startswith("||", i)):
            chains[-1].append(condition[start:i])
            if condition.startswith("||", i):
                chains.append([])
            i += 2
            start = i
            continue
        i += 1
    chains[-1].append(condition[start:])
    return chains


def _compare_line_is_guarded(plain: str) -> bool:
    """A guard counts only when a positive guard gates the comparison in its ``&&`` chain."""
    chains = _condition_chains(plain)
    if chains is None:
        return False
    for chain in chains:
        compare_index = next(
            (idx for idx, term in enumerate(chain) if "equalfold(" in term.lower()),
            None,
        )
        if compare_index is None:
            continue
        for idx, term in enumerate(chain):
            if idx == compare_index:
                continue
            if _guard_kinds(term) and not _term_is_negated(term):
                return True
    return False


def _condition_text_around(code_lines: list[tuple[int, str, str]], index: int) -> str:
    """Join the ``if`` condition spanning the line at *index* with continuation lines."""
    parts = [code_lines[index][2]]
    back = index - 1
    while back >= 0:
        previous = code_lines[back][2].strip()
        if not previous:
            back -= 1
            continue
        if previous.endswith(("&&", "||", "(", ",")):
            parts.insert(0, code_lines[back][2])
            back -= 1
            continue
        break
    forward = index + 1
    while forward < len(code_lines):
        current = parts[-1].rstrip()
        if not current.endswith(("&&", "||", "(", ",")):
            break
        following = code_lines[forward][2]
        parts.append(following)
        if "{" in following:
            break
        forward += 1
    return " ".join(parts)


def _if_statement_text(
    code_lines: list[tuple[int, str, str]],
    index: int,
    compare_line: int,
) -> str:
    parts = [code_lines[index][2]]
    if "{" in parts[0]:
        return parts[0]
    for block_line_no, _block_code, block_plain in code_lines[index + 1:]:
        if block_line_no > compare_line:
            break
        parts.append(block_plain)
        if "{" in block_plain:
            break
    return " ".join(parts)


def _is_email_compare_line(plain: str) -> bool:
    return "equalfold(" in plain.lower() and bool(re.search(r"(?i)\bemail\b|\.email\b", plain))


def _return_within_guard_block(
    code_lines: list[tuple[int, str, str]],
    index: int,
    compare_line: int,
) -> bool:
    depth = 0
    seen_open = False
    for block_line_no, _block_code, block_plain in code_lines[index:]:
        if block_line_no > compare_line:
            break
        length = len(block_plain)
        i = 0
        while i < length:
            ch = block_plain[i]
            if ch == "{":
                depth += 1
                seen_open = True
                i += 1
                continue
            if ch == "}":
                depth -= 1
                if seen_open and depth <= 0:
                    return False
                i += 1
                continue
            if (
                block_plain.startswith("return", i)
                and (i == 0 or not (block_plain[i - 1].isalnum() or block_plain[i - 1] == "_"))
                and (i + 6 >= length or not (block_plain[i + 6].isalnum() or block_plain[i + 6] == "_"))
            ):
                if seen_open and depth == 1 and not _RETURN_PASS_RE.match(block_plain[i:]):
                    return True
            i += 1
    return False


def _blocking_guard_condition(plain: str) -> bool:
    """Only a negated guard term on its own (or as an ``||`` branch) blocks every untrusted signup.

    A negated guard combined with other ``&&`` terms rejects only when the other
    terms also hold, so it does not guard the allowlist for all unverified users.
    """
    chains = _condition_chains(plain)
    if chains is None:
        return False
    for chain in chains:
        if len(chain) != 1:
            continue
        term = chain[0].strip()
        if not term:
            continue
        if _guard_kinds(term) and _term_is_negated(term):
            return True
    return False


def _blocking_guard_before(code_lines: list[tuple[int, str, str]], compare_line: int) -> bool:
    for index, (line_no, _code, plain) in enumerate(code_lines):
        if line_no >= compare_line:
            break
        if not re.search(r"(?i)\bif\b", plain):
            continue
        if _is_email_compare_line(plain):
            continue
        statement = _if_statement_text(code_lines, index, compare_line)
        if not _guard_kinds(statement):
            continue
        if not _blocking_guard_condition(statement):
            continue
        if _return_within_guard_block(code_lines, index, compare_line):
            return True
    return False


def _allowlist_function_result(
    func_name: str,
    body: list[tuple[int, str, str]],
    first_line: int,
    last_line: int,
) -> tuple[dict[str, Any] | None, tuple[int, int] | None]:
    """Inspect one Go function body for the allowlist email mechanism.

    Returns ``(finding, guarded_range)``. At most one of the two is non-None.
    """
    if not _ADMIN_FUNC_RE.search(func_name):
        return None, None
    email_vars: set[str] = set()
    code_lines: list[tuple[int, str, str]] = []
    for line_no, code, plain in body:
        if not plain.strip():
            continue
        code_lines.append((line_no, code, plain))
        var_match = _EMAIL_VAR_RE.search(plain)
        if var_match:
            email_vars.add(var_match.group(1).lower())

    compare: tuple[int, str] | None = None
    guarded_compare = False
    for index, (line_no, code, plain) in enumerate(code_lines):
        if "equalfold(" not in plain.lower():
            continue
        if not re.search(r"(?i)\bemail\b|\.email\b", plain):
            continue
        if email_vars and not any(re.search(rf"(?i)\b{re.escape(var)}\b", plain) for var in email_vars):
            continue
        if _compare_line_is_guarded(_condition_text_around(code_lines, index)):
            guarded_compare = True
            continue
        compare = (line_no, code)
        break
    if compare is None:
        if guarded_compare:
            return None, (first_line, last_line)
        return None, None
    compare_line, _ = compare

    if _blocking_guard_before(code_lines, compare_line):
        return None, (first_line, last_line)
    return {"line": compare_line, "code": compare[1]}, None


def _is_go_path(path: str) -> bool:
    base = path.split("#", 1)[0].strip().lower()
    return base.endswith(".go")


def _split_go_lines(content: str) -> list[str]:
    """Split like Go's bufio.ScanLines: only on ``\\n``, dropping a trailing ``\\r``."""
    lines = content.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return [line[:-1] if line.endswith("\r") else line for line in lines]


def analyze_items(items: Iterable[tuple[str, str]]) -> tuple[list[dict[str, Any]], dict[str, list[tuple[int, int]]]]:
    """Return deterministic auth findings and guarded allowlist function ranges."""
    findings: list[dict[str, Any]] = []
    guarded_ranges: dict[str, list[tuple[int, int]]] = {}
    for path, content in items:
        if not isinstance(path, str) or not isinstance(content, str) or not content:
            continue
        if not _is_go_path(path):
            continue
        lines = _split_go_lines(content)
        code_lines, plain_lines, brace_deltas, brace_opens, started_in_literal = _scan_go(lines)
        for name, start, end in _go_functions(lines, brace_deltas, brace_opens):
            body = [
                (line_no, code_lines[line_no - 1], plain_lines[line_no - 1])
                for line_no in range(start, end + 1)
                if line_no <= len(lines)
            ]
            found, guarded = _allowlist_function_result(name, body, start, end)
            if guarded is not None:
                guarded_ranges.setdefault(path, []).append(guarded)
            if found is not None:
                raw_line = lines[found["line"] - 1].strip()
                findings.append(
                    {
                        "severity": "high",
                        "file": path,
                        "line": found["line"],
                        "title": (
                            "Unverified-email spoof: admin email allowlist grants admin "
                            "to unverified password signups"
                        ),
                        "evidence": raw_line,
                        "validated": False,
                    }
                )
        for line_no, code in enumerate(code_lines, start=1):
            if started_in_literal[line_no - 1]:
                continue
            match = _SCOPE_ASSIGN_RE.match(code)
            if not match:
                continue
            ident, literal = match.group(1), match.group(2)
            if not _SCOPE_NAME_RE.search(ident) or not _SCOPE_CONTEXT_RE.search(ident):
                continue
            if not _is_broad_scope(literal):
                continue
            findings.append(
                {
                    "severity": "medium",
                    "file": path,
                    "line": line_no,
                    "title": (
                        "Over-broad GitHub OAuth login scope requests repo/org/write access "
                        "beyond identity (least privilege)"
                    ),
                    "evidence": lines[line_no - 1].strip(),
                    "validated": False,
                }
            )
    return findings, guarded_ranges


def _content_items(job: Mapping[str, Any]) -> list[tuple[str, str]]:
    raw = job.get("contents")
    items: list[tuple[str, str]] = []
    if not isinstance(raw, (list, tuple)):
        return items
    for item in raw:
        if not isinstance(item, Mapping):
            continue
        path = item.get("path")
        content = item.get("content")
        if isinstance(path, str) and isinstance(content, str):
            items.append((path, content))
    return items


def _combined_text(finding: Mapping[str, Any]) -> str:
    title = finding.get("title")
    evidence = finding.get("evidence")
    parts = [part for part in (title, evidence) if isinstance(part, str)]
    return " ".join(parts)


def _finding_line(finding: Mapping[str, Any]) -> int | None:
    line = finding.get("line")
    if isinstance(line, bool) or not isinstance(line, int):
        return None
    return line


def merge_auth_findings(job: Mapping[str, Any], findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Merge deterministic auth findings into *findings* and drop guarded spoof claims."""
    items = _content_items(job)
    if not items:
        return findings
    deterministic, guarded_ranges = analyze_items(items)
    if not deterministic and not guarded_ranges:
        return findings
    if not isinstance(findings, list):
        return findings

    kept: list[dict[str, Any]] = []
    for finding in findings:
        if isinstance(finding, Mapping) and guarded_ranges:
            path = finding.get("file")
            line = _finding_line(finding)
            if isinstance(path, str) and line is not None:
                ranges = guarded_ranges.get(path)
                if ranges and _PROVENANCE_CLAIM_RE.search(_combined_text(finding)):
                    if any(start <= line <= end for start, end in ranges):
                        continue
        kept.append(finding)

    merged = list(kept)
    for candidate in deterministic:
        mechanism_re = _PROVENANCE_CLAIM_RE if "allowlist" in candidate["title"].lower() else _SCOPE_CLAIM_RE
        duplicate = False
        for existing in merged:
            if not isinstance(existing, Mapping):
                continue
            if existing.get("file") != candidate["file"]:
                continue
            line = _finding_line(existing)
            if line is None or abs(line - candidate["line"]) > 3:
                continue
            if mechanism_re.search(_combined_text(existing)):
                duplicate = True
                break
        if not duplicate:
            merged.append(candidate)
    return merged
