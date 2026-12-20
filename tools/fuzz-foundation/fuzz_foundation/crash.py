"""Crash detection, signature normalization, and deduplication.

A crash signature is a short normalized string identifying a failure mode:
``<ExceptionType>@<innermost function>`` when a Python traceback is present,
or a fallback based on the exit code or signal. Addresses, line numbers, and
other numeric noise are normalized away so that the same bug produces the
same signature regardless of memory layout or traceback details.
"""

import hashlib
import re
from dataclasses import dataclass
from typing import Iterable, List, Optional

from .results import RunResult, RunStatus

_STDERR_EXCERPT_MAX = 2000

# Exception-ish identifiers, e.g. "ValueError: ...". Used only to classify a
# nonzero exit as a crash; signature extraction parses the exception record.
_EXC_TYPE_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*(?:Error|Exception|Interrupt|Exit))\b")
# The exception record line that ends a Python traceback: a (possibly dotted)
# exception class name, optionally followed by ": message". Message text is
# never part of the type, so "ValueError: expected TypeError" is ValueError.
_EXC_RECORD_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)(?::.*)?$")
_EXC_SUFFIXES = ("Error", "Exception", "Interrupt", "Exit")
_CHAIN_SEPARATORS = (
    "The above exception was the direct cause of the following exception:",
    "During handling of the above exception, another exception occurred:",
)
# Innermost-ish frame extractor, e.g. File "x.py", line 12, in parse_header
_FRAME_RE = re.compile(r'File "[^"]*", line \d+, in (\S+)')
# Numeric noise that must never leak into a signature.
_HEX_ADDR_RE = re.compile(r"\b0x[0-9a-fA-F]+\b")
_INT_RE = re.compile(r"\b\d+\b")

_CRASH_MARKERS = (
    "Traceback (most recent call last)",
    "Segmentation fault",
    "Aborted",
    "Bus error",
    "core dumped",
    "Fatal error",
    "Panic",
)


def stderr_excerpt(stderr: str, max_chars: int = _STDERR_EXCERPT_MAX) -> str:
    """Return the tail of stderr, bounded to keep results compact.

    The tail is kept (not the head) because tracebacks end with the actual
    exception line, which is what signature extraction needs.
    """
    if not stderr or max_chars <= 0:
        return ""
    normalized = stderr.replace("\r\n", "\n").replace("\r", "\n")
    if len(normalized) <= max_chars:
        return normalized
    return "..." + normalized[-max_chars:]


def normalize_stderr(stderr: str) -> str:
    """Normalize numeric noise (hex addresses, integers) out of stderr text."""
    text = _HEX_ADDR_RE.sub("0xADDR", stderr)
    text = _INT_RE.sub("N", text)
    return text


def classify_outcome(exit_code: Optional[int], stderr: str, timed_out: bool) -> RunStatus:
    """Classify a raw execution outcome into a RunStatus.

    Rules:
    - explicit timeout flag -> TIMEOUT;
    - exit code 0 -> OK;
    - negative exit code (killed by signal) or nonzero exit with a crash
      marker in stderr -> CRASH;
    - any other nonzero exit -> ERROR.
    """
    if timed_out:
        return RunStatus.TIMEOUT
    if exit_code == 0:
        return RunStatus.OK
    if exit_code is None:
        return RunStatus.ERROR
    if exit_code < 0:
        return RunStatus.CRASH
    if any(marker in stderr for marker in _CRASH_MARKERS) or _EXC_TYPE_RE.search(stderr):
        return RunStatus.CRASH
    return RunStatus.ERROR


def crash_signature(result: RunResult) -> Optional[str]:
    """Return the normalized crash signature for a crashing run, else None.

    The signature is ``<ExceptionType>@<function>`` when the stderr contains a
    Python traceback, ``signal@<n>`` for signal kills, and ``exit@<n>`` as a
    last resort. Line numbers and addresses never appear in the signature.
    """
    if result.status is not RunStatus.CRASH:
        return None
    if result.signature:
        return result.signature
    stderr = result.stderr_excerpt
    return signature_from_stderr(stderr, result.exit_code)


def signature_from_stderr(stderr: str, exit_code: Optional[int]) -> str:
    """Extract a crash signature from full (untruncated) stderr text.

    The exception type comes from the traceback's exception record (the first
    line after the last frame), so custom exception names are supported and
    words inside
    the exception message never leak into the type. Without a traceback
    header, only conventionally suffixed names (``*Error`` etc.) are trusted.
    """
    lines = stderr.splitlines()
    frames = _FRAME_RE.findall(stderr)
    has_traceback = "Traceback (most recent call last)" in stderr
    # For chained exceptions, only the final exception in the chain counts:
    # restrict record selection to the segment after the last chain
    # separator (the outer exception may have no frames of its own).
    segment = lines
    for idx, line in enumerate(lines):
        if line.strip() in _CHAIN_SEPARATORS:
            segment = lines[idx + 1:]
    # The exception record is the first non-empty line after the last frame
    # line; anything after it is (possibly multi-line) message text or notes
    # and must never be mistaken for the exception type. Without frames,
    # fall back to the first record-like line of the segment, then to the
    # last non-empty line.
    record_line = None
    last_frame_idx = -1
    for idx, line in enumerate(segment):
        if _FRAME_RE.search(line):
            last_frame_idx = idx
    if last_frame_idx >= 0:
        for line in segment[last_frame_idx + 1:]:
            if line.strip() and not line.startswith((" ", "\t")):
                record_line = line.strip()
                break
    if record_line is None:
        for line in segment:
            stripped = line.strip()
            if (
                stripped
                and not line.startswith((" ", "\t"))
                and stripped != "Traceback (most recent call last):"
            ):
                record_line = stripped
                break
    if record_line is None:
        for line in reversed(lines):
            if line.strip():
                record_line = line.strip()
                break
    exc_type = None
    if record_line:
        match = _EXC_RECORD_RE.match(record_line)
        if match:
            name = match.group(1)
            leaf = name.rsplit(".", 1)[-1]
            if has_traceback or leaf.endswith(_EXC_SUFFIXES):
                exc_type = leaf
    if exc_type:
        func = frames[-1] if frames else "unknown"
        return f"{exc_type}@{func}"
    if exit_code is not None and exit_code < 0:
        return f"signal@{-exit_code}"
    if exit_code is not None:
        return f"exit@{exit_code}"
    return "crash@unknown"


def signature_hash(signature: str) -> str:
    """Stable short hash of a crash signature, used for grouping."""
    return hashlib.sha256(signature.encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class CrashRecord:
    """A crashing input paired with its run result."""

    payload: bytes
    result: RunResult


@dataclass(frozen=True)
class CrashGroup:
    """All crashes sharing one normalized signature.

    Attributes:
        signature: The normalized signature shared by all members.
        signature_hash: Stable hash of the signature.
        representative: The smallest member (ties broken by input id).
        members: All members, smallest first.
    """

    signature: str
    signature_hash: str
    representative: CrashRecord
    members: List[CrashRecord]

    @property
    def count(self) -> int:
        return len(self.members)


def dedupe_crashes(records: Iterable[CrashRecord]) -> List[CrashGroup]:
    """Group crash records by normalized signature hash.

    One group per distinct signature; each group keeps every member but
    designates the smallest payload as the representative. Groups are
    returned sorted by signature hash for deterministic output. Non-crashing
    records are ignored.
    """
    groups: dict = {}
    for record in records:
        if record.result.status is not RunStatus.CRASH:
            continue
        sig = crash_signature(record.result)
        if sig is None:
            continue
        key = signature_hash(sig)
        groups.setdefault(key, {"signature": sig, "members": []})
        groups[key]["members"].append(record)
    out: List[CrashGroup] = []
    for key in sorted(groups):
        info = groups[key]
        members = sorted(info["members"], key=lambda r: (len(r.payload), r.result.input_id))
        out.append(
            CrashGroup(
                signature=info["signature"],
                signature_hash=key,
                representative=members[0],
                members=members,
            )
        )
    return out
