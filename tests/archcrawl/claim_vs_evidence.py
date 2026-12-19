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

_CLAIM_WORD = re.compile(
    r"\b(measured|measurements?|precision|benchmarks?|recall)\b", re.I
)
_NUMBER = re.compile(
    r"\d+(?:\.\d+)?\s*(?:%|percent|ms|milliseconds?|seconds?|s\b)"
    r"|\d+\s*/\s*\d+|\b\d+\s+(?:out\s+of|of)\s+\d+\b|\b0\.\d+\b"
)
_ARTIFACT = re.compile(
    r"(RESULT-[\w.-]+\.md|docs/eval-[\w.-]+\.md|eval-results\.json)", re.I
)
_EVIDENCE = re.compile(r"(/eval\b|PR #\d+)", re.I)
_FIXTURE_SOURCE = re.compile(
    r"\b(planted|synthetic|fixture|trap set|clean traps)\b", re.I
)
_MEASURED_QUALITY = re.compile(
    r"\bmeasured\b[^.]{0,40}\b(precision|recall)\b"
    r"|\b(precision|recall)\b[^.]{0,40}\bmeasured\b",
    re.I,
)


def _has_evidence(flat: str, root: Path) -> bool:
    if _EVIDENCE.search(flat):
        return True
    for artifact in _ARTIFACT.findall(flat):
        candidates = [root / artifact, root / "docs" / artifact,
                      root / "apps/dashboard/src" / artifact]
        if any(c.is_file() for c in candidates):
            return True
    return False


def _segments(flat: str) -> list[str]:
    # Bullet items and sentences are separate claims; a precision
    # design term in one bullet must not marry numbers in another.
    parts = re.split(r"(?<=\.)\s+|\s+-\s+(?=\*\*)", flat)
    return [part for part in parts if part.strip()]


def check_text(name: str, text: str, root: Path = REPO_ROOT) -> list[str]:
    findings: list[str] = []
    for para in paragraphs(text):
        flat = " ".join(para.split())
        for segment in _segments(flat):
            fixture_labeled = "fixture results" in segment.lower() or bool(
                re.search(r"\bfixture\b[^.]{0,40}\d+\s*/\s*\d+", segment, re.I)
            )
            negated = bool(
                re.search(r"\b(never|not|no)\b[^.]{0,50}\bmeasured\b", segment, re.I)
            ) or ('"measured' in segment.lower() and "caught" in segment.lower())
            # Fixture rules run independently of the numeric evidence
            # check: an evidence pointer never substitutes for a
            # fixture label, and the measured-quality prohibition
            # needs no number.
            if (
                not negated
                and _FIXTURE_SOURCE.search(segment)
                and _MEASURED_QUALITY.search(segment)
            ):
                findings.append(
                    f"{name}: fixture results labeled as measured quality: "
                    f"{segment[:120]}"
                )
                continue
            fixture_counts = re.search(
                r"(planted|traps?)\b[^.]{0,60}\d+\s*/\s*\d+"
                r"|\d+\s*/\s*\d+[^.]{0,60}\b(planted|traps?)\b",
                segment,
                re.I,
            )
            if fixture_counts and not fixture_labeled:
                findings.append(
                    f"{name}: planted/trap results not labeled "
                    f"fixture: {segment[:120]}"
                )
                continue
            if not (_CLAIM_WORD.search(segment) and _NUMBER.search(segment)):
                continue
            if fixture_labeled:
                continue
            if not _has_evidence(flat, root):
                findings.append(
                    f"{name}: measured/precision/benchmark claim without "
                    f"an evidence pointer: {segment[:120]}"
                )
    return list(dict.fromkeys(findings))


def check_repo(root: Path = REPO_ROOT) -> list[str]:
    findings: list[str] = []
    for path in public_surface_paths(root):
        # Measurement artifacts themselves are the evidence.
        if path.name.startswith("eval-") or path.name.startswith("RESULT-"):
            continue
        findings.extend(check_text(rel(path, root), read(path), root))
    return findings
