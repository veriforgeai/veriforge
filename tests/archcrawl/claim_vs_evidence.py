"""Checker 4: claim vs evidence.

Public measured / precision / benchmark wording with numbers must
point at a real measurement artifact in the same paragraph (the /eval
page, a RESULT or eval doc, a dated snapshot, or a PR reference).
Results from planted-bug fixture sets must be labeled fixture and must
never be dressed up as measured precision or recall. Design terms
such as "precision-first rules" carry no numbers and are not claims.
Files that are themselves measurement artifacts are exempt.
"""

from __future__ import annotations

import re
from pathlib import Path

from archcrawl_common import (
    REPO_ROOT,
    paragraphs,
    public_surface_paths,
    read,
    rel,
)

_CLAIM_WORD = re.compile(r"\b(measured|precision|benchmark|recall)\b", re.I)
_NUMBER = re.compile(r"\d+(?:\.\d+)?\s*(?:%|/\d+|percent)|\b\d+\s+of\s+\d+\b")
_EVIDENCE = re.compile(
    r"(/eval\b|RESULT-[\w.-]+\.md|docs/eval-[\w.-]+\.md|eval-results\.json"
    r"|dated|snapshot|audit_date|PR #\d+|20\d\d-\d\d-\d\d)",
    re.I,
)
_FIXTURE_SOURCE = re.compile(
    r"\b(planted|synthetic|fixture|trap set|clean traps)\b", re.I
)
_MEASURED_QUALITY = re.compile(r"\bmeasured\s+(precision|recall)\b", re.I)


def check_text(name: str, text: str) -> list[str]:
    findings: list[str] = []
    for para in paragraphs(text):
        flat = " ".join(para.split())
        if not (_CLAIM_WORD.search(flat) and _NUMBER.search(flat)):
            # Planted/trap counts without a fixture label are still a
            # claim problem even when no quality word is used.
            fixture_counts = re.search(
                r"(planted|traps?)\b[^.]{0,60}\d+/\d+"
                r"|\d+/\d+[^.]{0,60}\b(planted|traps?)\b",
                flat,
                re.I,
            )
            if fixture_counts and "fixture" not in flat.lower():
                findings.append(
                    f"{name}: planted/trap results not labeled "
                    f"fixture: {flat[:120]}"
                )
            continue
        if _FIXTURE_SOURCE.search(flat) and _MEASURED_QUALITY.search(flat):
            findings.append(
                f"{name}: fixture results labeled as measured quality: "
                f"{flat[:120]}"
            )
            continue
        if not _EVIDENCE.search(flat) and "fixture" not in flat.lower():
            findings.append(
                f"{name}: measured/precision/benchmark claim without an "
                f"evidence pointer: {flat[:120]}"
            )
    return findings


def check_repo(root: Path = REPO_ROOT) -> list[str]:
    findings: list[str] = []
    for path in public_surface_paths(root):
        # Measurement artifacts themselves are the evidence.
        if path.name.startswith("eval-") or path.name.startswith("RESULT-"):
            continue
        findings.extend(check_text(rel(path, root), read(path)))
    return findings
