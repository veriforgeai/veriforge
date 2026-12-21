"""Deterministic cross-file guard-omission check for Go eviction paths.

Sibling context can show an orchestrator callback guard (for example
``openArchiveAcked func(jobID string, admissionID uint64) bool``) that the
package consults before treating terminal records as removable. A reviewed
eviction path that never references that guard can drop records before the
protected condition holds. The check only runs when context was supplied,
only for Go files with prune/evict functions that loop and remove records,
and emits one finding per reviewed file for each guard that the eviction
function does not enforce (directly or through a context-defined or
same-file helper).
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from auth_postfinder import (
    _go_functions as _accurate_go_functions,
    _scan_go,
    _split_go_lines,
)

_FUNC_BOOL_FIELD_RE = re.compile(r"^\s*(\w+)\s+func\([^)]*\)\s*bool\b", re.MULTILINE)
_GUARD_WORD_STEMS = (
    "archive",
    "archived",
    "archives",
    "ack",
    "acknowledge",
    "acknowledged",
    "durability",
    "durable",
    "retain",
    "retention",
    "persist",
    "persisted",
    "persistence",
    "evict",
    "evictable",
    "prune",
    "protect",
    "protected",
    "terminal",
)
_IDENT_WORD_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z]|\b)|[A-Z]?[a-z]+|\d+")
_EVICT_FUNC_RE = re.compile(r"(?i)(prune|evict|reap|trim|purge)")
_REMOVAL_RE = re.compile(r"\b(?:delete\s*\(|remove\w*Locked\s*\()")
_LOOP_RE = re.compile(r"\bfor\b.*\brange\b")
_SELECTION_RE = re.compile(r"(?i)\b(?:durabilityPending|evictable\w+|isTerminal\w*|terminal)\b")
_MECHANISM_RE = re.compile(
    r"(?i)(?:archive|ack\w*).*(?:evict|prune|terminal|record)|(?:evict|prune).*(?:terminal|record|public)"
)
_TITLE = (
    "Prune/eviction deletes terminal records without the archive-acknowledgement "
    "guard ({guard}) enforced elsewhere in the package"
)


def _is_guard_name(name: str) -> bool:
    for chunk in re.split(r"[_\W]+", name):
        for word in _IDENT_WORD_RE.findall(chunk):
            low = word.lower()
            if any(low.startswith(stem) for stem in _GUARD_WORD_STEMS):
                return True
    return False


def _directory(path: str) -> str:
    return path.rsplit("/", 1)[0] if "/" in path else ""


def _context_guards(context_files: Any) -> dict[tuple[str, str], str]:
    declared: dict[tuple[str, str], str] = {}
    texts: dict[str, list[str]] = {}
    if not isinstance(context_files, (list, tuple)):
        return {}
    for item in context_files:
        if not isinstance(item, Mapping):
            continue
        path = item.get("path")
        content = item.get("content")
        if not isinstance(path, str) or not path.endswith(".go") or not isinstance(content, str):
            continue
        raw_lines = _split_go_lines(content)
        _code_lines, plain_lines, _brace_deltas, _brace_opens, _started = _scan_go(raw_lines)
        plain = "\n".join(plain_lines)
        directory = _directory(path)
        texts.setdefault(directory, []).append(plain)
        for name in _FUNC_BOOL_FIELD_RE.findall(plain):
            if _is_guard_name(name):
                declared.setdefault((directory, name), path)
    if not declared:
        return {}
    joined = {directory: "\n".join(parts) for directory, parts in texts.items()}
    return {
        key: path
        for key, path in declared.items()
        if re.search(r"\." + re.escape(key[1]) + r"\s*\(", joined.get(key[0], ""))
    }


def _enforces(
    text: str, guards: Mapping[str, str], delegated: Mapping[str, set[str]] | None
) -> bool:
    for guard in guards:
        if re.search(r"\b" + re.escape(guard) + r"\b", text):
            return True
        for helper in (delegated or {}).get(guard, ()):
            if re.search(r"\b" + re.escape(helper) + r"\s*\(", text):
                return True
    return False


def _helpers_referencing_guards(
    functions: list[tuple[str, int, int]],
    plain_lines: list[str],
    guard_patterns: Mapping[str, re.Pattern[str]],
) -> dict[str, set[str]]:
    helpers: dict[str, set[str]] = {}
    for name, start, end in functions:
        body = "\n".join(plain_lines[start - 1 : end])
        for guard, pattern in guard_patterns.items():
            if pattern.search(body):
                helpers.setdefault(guard, set()).add(name)
    return helpers


def _expand_helper_chains(
    helpers: Mapping[str, set[str]], bodies: Mapping[str, str]
) -> dict[str, set[str]]:
    expanded = {guard: set(names) for guard, names in helpers.items()}
    changed = True
    while changed:
        changed = False
        for names in expanded.values():
            for name, body in bodies.items():
                if name in names:
                    continue
                if any(
                    re.search(r"\b" + re.escape(helper) + r"\s*\(", body)
                    for helper in names
                ):
                    names.add(name)
                    changed = True
    return expanded


def _delegated_helpers(
    guards: Mapping[str, str], context_files: Any, directory: str
) -> dict[str, set[str]]:
    helpers: dict[str, set[str]] = {}
    if not guards or not isinstance(context_files, (list, tuple)):
        return helpers
    guard_patterns = {
        guard: re.compile(r"\b" + re.escape(guard) + r"\b") for guard in guards
    }
    bodies: dict[str, str] = {}
    for item in context_files:
        if not isinstance(item, Mapping):
            continue
        path = item.get("path")
        content = item.get("content")
        if (
            not isinstance(path, str)
            or not path.endswith(".go")
            or not isinstance(content, str)
            or _directory(path) != directory
        ):
            continue
        raw_lines = _split_go_lines(content)
        _code_lines, plain_lines, brace_deltas, brace_opens, _started = _scan_go(raw_lines)
        functions = _accurate_go_functions(raw_lines, brace_deltas, brace_opens)
        for name, start, end in functions:
            bodies.setdefault(name, "\n".join(plain_lines[start - 1 : end]))
        for guard, names in _helpers_referencing_guards(
            functions, plain_lines, guard_patterns
        ).items():
            helpers.setdefault(guard, set()).update(names)
    return _expand_helper_chains(helpers, bodies)


def analyze_file(
    path: str,
    content: str,
    guards: Mapping[str, str],
    delegated: Mapping[str, set[str]] | None = None,
) -> list[tuple[dict[str, Any], int, int]]:
    if not guards or not path.endswith(".go"):
        return []
    raw_lines = _split_go_lines(content)
    code_lines, plain_lines, brace_deltas, brace_opens, _started = _scan_go(raw_lines)
    functions = _accurate_go_functions(raw_lines, brace_deltas, brace_opens)
    guard_patterns = {
        guard: re.compile(r"\b" + re.escape(guard) + r"\b") for guard in guards
    }
    local_delegated: dict[str, set[str]] = {
        guard: set(names) for guard, names in (delegated or {}).items()
    }
    for guard, names in _helpers_referencing_guards(
        functions, plain_lines, guard_patterns
    ).items():
        local_delegated.setdefault(guard, set()).update(names)
    same_file_bodies = {
        name: "\n".join(plain_lines[start - 1 : end]) for name, start, end in functions
    }
    local_delegated = _expand_helper_chains(local_delegated, same_file_bodies)
    for name, start, end in functions:
        if not _EVICT_FUNC_RE.search(name):
            continue
        body = code_lines[start - 1 : end]
        if not any(_LOOP_RE.search(line) for line in body):
            continue
        if not any(_REMOVAL_RE.search(line) for line in body):
            continue
        body_text = "\n".join(plain_lines[start - 1 : end])
        missing = [
            guard
            for guard in sorted(guards)
            if not _enforces(body_text, {guard: guards[guard]}, local_delegated)
        ]
        if not missing:
            continue
        for offset, line in enumerate(body):
            stripped = line.strip()
            if not stripped.startswith("if ") or not _SELECTION_RE.search(stripped):
                continue
            guard = missing[0]
            return [
                (
                    {
                        "file": path,
                        "line": start + offset,
                        "severity": "high",
                        "title": _TITLE.format(guard=guard),
                        "evidence": " ".join(stripped.split())[:240],
                        "validated": False,
                    },
                    start,
                    end,
                )
            ]
    return []


def merge_guard_findings(
    job: Mapping[str, Any], findings: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Append cross-file guard-omission findings when context proves the guard."""
    if not isinstance(findings, list):
        return findings
    context_files = job.get("context_files")
    guards = _context_guards(context_files)
    if not guards:
        return findings
    contents = job.get("contents")
    if not isinstance(contents, (list, tuple)) or not contents:
        return findings
    merged = list(findings)
    for item in contents:
        if not isinstance(item, Mapping):
            continue
        path = item.get("path")
        content = item.get("content")
        if not isinstance(path, str) or not isinstance(content, str):
            continue
        directory = _directory(path)
        local = {
            name: where for (where_dir, name), where in guards.items() if where_dir == directory
        }
        delegated = _delegated_helpers(local, context_files, directory)
        for candidate, func_start, func_end in analyze_file(path, content, local, delegated):
            duplicate = False
            for existing in merged:
                if not isinstance(existing, Mapping) or existing.get("file") != candidate["file"]:
                    continue
                title = existing.get("title")
                line = existing.get("line")
                if (
                    isinstance(title, str)
                    and _MECHANISM_RE.search(title)
                    and isinstance(line, int)
                    and func_start <= line <= func_end
                ):
                    duplicate = True
                    break
            if not duplicate:
                merged.append(candidate)
    return merged
