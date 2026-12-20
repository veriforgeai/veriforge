"""Metering and provider-usage parsing.

Three input shapes are understood:

- platform metering JSONL (one line per admitted review; no tokens, no
  duration, therefore unpriced);
- provider usage log lines (``model usage: ...``; tokens but no kind
  and no duration);
- normalized usage JSONL (``kind``, token counts, ``duration_ms``),
  the format future instrumentation should emit.

Usage-JSONL records may carry an optional ``review_id`` string: records
sharing a ``review_id`` within a kind belong to one review and are
grouped into a single review unit by the report layer. Records without
a ``review_id`` (including every usage-log record) are single
model-call records.

Malformed lines are counted and skipped, never fatal. Invalid UTF-8
in a line counts the whole line as malformed (never a replacement
character that would silently change a record identity). Deeply nested
JSON in a line (a RecursionError in the decoder) counts as malformed
like any other bad line. Negative token counts are invalid records.
``cached_tokens > prompt_tokens`` is clamped and counted as a warning.

Hard caps, so hostile input can never exhaust memory or overflow float
math:

- a line longer than ``MAX_LINE_CHARS`` bytes is skipped and
  counted as malformed; the rest of the line is never buffered;
- reading stops after ``MAX_LINES`` lines;
- reading stops after ``MAX_TOTAL_CHARS`` bytes buffered from one
  file, and the reader reports the truncation so partial input is
  never silent;
- token counts, ``input_chars``, and ``duration_ms`` beyond
  ``MAX_MAGNITUDE`` count as malformed instead of overflowing float
  conversion later.
"""

import json
import math
import os
import re
from dataclasses import dataclass, field
from typing import Optional

from .pricing import Prices, compute_cost_usd, default_prices

DEFAULT_METERING_PATH = "/tmp/veriforge-metering.jsonl"
METERING_LOG_ENV_VAR = "VERIFORGE_METERING_LOG"

# Documented caps; see the module docstring.
MAX_LINE_CHARS = 1_000_000
MAX_LINES = 100_000
MAX_TOTAL_CHARS = 64 * 1024 * 1024
MAX_MAGNITUDE = 10**12
OVERSIZED_LINE_MARKER = "<over-long line skipped by the harness line cap>"
INVALID_UTF8_LINE_MARKER = "<invalid UTF-8 line skipped by the harness>"
UTF8_BOM = b"\xef\xbb\xbf"

USAGE_KINDS = ("pr_review", "audit", "poc")
REPORT_KINDS = ("pr_review", "audit", "poc", "unknown")

# Every digit run in the usage-log pattern is bounded to what can stay
# under MAX_MAGNITUDE, and both repetitions of the cost group are
# bounded too, so no nested-quantifier backtracking exists: matching is
# linear in the line length and a crafted line can never stall the
# parser. Longer runs cannot match, so int() conversion can never
# raise on a huge digit string.
_MAX_TOKEN_DIGITS = len(str(MAX_MAGNITUDE))
_MAX_COST_DIGITS = 10

_USAGE_LOG_RE = re.compile(
    r"model usage:\s*"
    rf"prompt_tokens=(\d{{1,{_MAX_TOKEN_DIGITS}}})\s+"
    rf"completion_tokens=(\d{{1,{_MAX_TOKEN_DIGITS}}})\s+"
    rf"total_tokens=(\d{{1,{_MAX_TOKEN_DIGITS}}})\s+"
    rf"cached_tokens=(\d{{1,{_MAX_TOKEN_DIGITS}}})\s+"
    rf"reasoning_tokens=(\d{{1,{_MAX_TOKEN_DIGITS}}})\s+"
    rf"cost_usd=([0-9]{{0,{_MAX_COST_DIGITS}}}\.?[0-9]{{1,{_MAX_COST_DIGITS}}})\s+"
    r"effort=\S+\s+"
    r"structured=\S+"
)


@dataclass
class MeteringRecord:
    """One platform metering line (unpriced: no tokens, no duration)."""

    plan: str
    input_chars: int


@dataclass
class UsageRecord:
    """One priced request record."""

    kind: str
    prompt_tokens: int
    cached_tokens: int
    completion_tokens: int
    duration_ms: Optional[float] = None
    cost_usd: float = field(default=0.0)
    review_id: Optional[str] = None


@dataclass
class ParseResult:
    """Parsed records plus skip/warning counters."""

    records: list = field(default_factory=list)
    malformed_count: int = 0
    clamped_count: int = 0


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def parse_metering_lines(lines, prices: Prices | None = None) -> ParseResult:
    """Parse platform metering JSONL lines.

    Each valid line is a JSON object with a non-empty string ``plan``
    and a non-negative integer ``input_chars``; other fields (``ts``,
    budget counters) are ignored. Lines are never priced.
    """
    result = ParseResult()
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        try:
            data = json.loads(stripped)
        except (ValueError, RecursionError):
            # JSONDecodeError, the plain ValueError raised for a JSON
            # integer beyond the interpreter digit limit, and the
            # RecursionError raised by deeply nested JSON all count as
            # one malformed line, never a crash.
            result.malformed_count += 1
            continue
        if not isinstance(data, dict):
            result.malformed_count += 1
            continue
        plan = data.get("plan")
        chars = data.get("input_chars")
        if (
            not isinstance(plan, str)
            or not plan
            or not _is_int(chars)
            or chars < 0
            or chars > MAX_MAGNITUDE
        ):
            result.malformed_count += 1
            continue
        result.records.append(MeteringRecord(plan=plan, input_chars=chars))
    return result


def parse_usage_log_lines(lines, prices: Prices | None = None) -> ParseResult:
    """Parse provider usage log lines.

    Only lines matching the full ``model usage:`` pattern produce
    records; anything else is counted as malformed and skipped. The
    logged ``cost_usd`` is ignored: cost is always recomputed from the
    pricing constants in force. Records carry no kind and no duration;
    the caller assigns a kind (default ``unknown``).
    """
    p = prices or default_prices()
    result = ParseResult()
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        match = _USAGE_LOG_RE.search(stripped)
        if match is None:
            result.malformed_count += 1
            continue
        prompt = int(match.group(1))
        completion = int(match.group(2))
        cached = int(match.group(4))
        if prompt > MAX_MAGNITUDE or completion > MAX_MAGNITUDE or cached > MAX_MAGNITUDE:
            result.malformed_count += 1
            continue
        if cached > prompt:
            cached = prompt
            result.clamped_count += 1
        cost = compute_cost_usd(prompt, cached, completion, p)
        result.records.append(
            UsageRecord(
                kind="unknown",
                prompt_tokens=prompt,
                cached_tokens=cached,
                completion_tokens=completion,
                duration_ms=None,
                cost_usd=cost,
            )
        )
    return result


def parse_usage_jsonl_lines(lines, prices: Prices | None = None) -> ParseResult:
    """Parse normalized usage JSONL lines.

    Required per record: ``kind`` in {pr_review, audit, poc},
    ``prompt_tokens``, ``cached_tokens``, ``completion_tokens``;
    optional ``duration_ms``, ``ts``, and ``review_id``. Negative token
    counts make the record invalid; token counts and ``duration_ms``
    beyond ``MAX_MAGNITUDE`` make the record invalid (malformed, never
    an overflow); ``cached_tokens > prompt_tokens`` is clamped with a
    warning count; a negative ``duration_ms`` makes the record invalid.
    When ``review_id`` is present it must be a non-empty string, else
    the record is malformed; records sharing a ``review_id`` within a
    kind are grouped into one review unit by the report layer.
    """
    p = prices or default_prices()
    result = ParseResult()
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        try:
            data = json.loads(stripped)
        except (ValueError, RecursionError):
            # JSONDecodeError, the plain ValueError raised for a JSON
            # integer beyond the interpreter digit limit, and the
            # RecursionError raised by deeply nested JSON all count as
            # one malformed line, never a crash.
            result.malformed_count += 1
            continue
        if not isinstance(data, dict):
            result.malformed_count += 1
            continue
        kind = data.get("kind")
        prompt = data.get("prompt_tokens")
        cached = data.get("cached_tokens")
        completion = data.get("completion_tokens")
        if kind not in USAGE_KINDS:
            result.malformed_count += 1
            continue
        if not (
            _is_int(prompt)
            and _is_int(cached)
            and _is_int(completion)
            and 0 <= prompt <= MAX_MAGNITUDE
            and 0 <= cached <= MAX_MAGNITUDE
            and 0 <= completion <= MAX_MAGNITUDE
        ):
            result.malformed_count += 1
            continue
        review_id = data.get("review_id")
        if review_id is not None and (not isinstance(review_id, str) or not review_id):
            result.malformed_count += 1
            continue
        duration = data.get("duration_ms")
        if duration is not None:
            if (
                isinstance(duration, bool)
                or not isinstance(duration, (int, float))
                or duration < 0
                or duration > MAX_MAGNITUDE
                or not math.isfinite(duration)
            ):
                result.malformed_count += 1
                continue
            duration = float(duration)
        if cached > prompt:
            cached = prompt
            result.clamped_count += 1
        cost = compute_cost_usd(prompt, cached, completion, p)
        result.records.append(
            UsageRecord(
                kind=kind,
                prompt_tokens=prompt,
                cached_tokens=cached,
                completion_tokens=completion,
                duration_ms=duration,
                cost_usd=cost,
                review_id=review_id,
            )
        )
    return result


def discover_metering_path() -> tuple[Optional[str], str]:
    """Find the platform metering log read-only.

    Returns (path, origin) where origin describes the discovery step.
    The file is never created, appended, or modified.
    """
    env_path = os.environ.get(METERING_LOG_ENV_VAR)
    if env_path and os.path.isfile(env_path):
        return env_path, f"environment variable {METERING_LOG_ENV_VAR}"
    if os.path.isfile(DEFAULT_METERING_PATH):
        return DEFAULT_METERING_PATH, "default path"
    return None, "no metering source found"


def _decode_line(raw: bytes, first: bool) -> str:
    """Decode one raw line strictly; an undecodable line is a marker.

    Reading with replacement characters would silently change record
    identities (a corrupted byte inside a ``review_id`` or ``plan``
    would become U+FFFD and the record would be accepted). Instead the
    whole line is counted as malformed by every parser, via the same
    marker pattern as the over-long-line cap.
    """
    if first and raw.startswith(UTF8_BOM):
        raw = raw[len(UTF8_BOM):]
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return INVALID_UTF8_LINE_MARKER


def read_lines(path: str) -> tuple[list[str], bool]:
    """Read a text file as lines (read-only), under hard caps.

    A leading UTF-8 BOM is accepted and stripped. The file is read as
    bytes and each line is decoded strictly: a line that is not valid
    UTF-8 becomes ``INVALID_UTF8_LINE_MARKER`` (which every parser
    counts as malformed), so bad bytes never silently change a record
    identity through replacement characters and reading never raises.

    Caps (measured in bytes on the wire, identical to characters for
    the ASCII these formats use): a line longer than ``MAX_LINE_CHARS``
    bytes is replaced by ``OVERSIZED_LINE_MARKER`` (which every parser
    counts as malformed); the remainder of that line is discarded
    without being buffered. At most ``MAX_LINES`` lines are returned.
    Reading also stops once ``MAX_TOTAL_CHARS`` bytes have been read
    from the file, buffering or not, bounding both total memory and
    read size regardless of line length and line count. Returns
    ``(lines, truncated)`` where ``truncated`` is True when a cap
    stopped reading before end of file; callers must surface that so
    partial input is never mistaken for complete input. Behaviour is
    identical for normal files.
    """
    lines: list[str] = []
    budget = MAX_TOTAL_CHARS
    truncated = False
    first = True
    with open(path, "rb") as handle:
        while len(lines) < MAX_LINES:
            chunk = handle.readline(MAX_LINE_CHARS + 1)
            if not chunk:
                break
            if len(chunk) > budget:
                truncated = True
                break
            budget -= len(chunk)
            if chunk.endswith(b"\n") or len(chunk) <= MAX_LINE_CHARS:
                lines.append(_decode_line(chunk, first))
                first = False
                continue
            # Over the per-line cap: discard the rest of the line
            # without buffering it, still inside the budget.
            while chunk and not chunk.endswith(b"\n"):
                chunk = handle.readline(MAX_LINE_CHARS + 1)
                if not chunk:
                    break
                if len(chunk) > budget:
                    truncated = True
                    break
                budget -= len(chunk)
            if truncated:
                break
            lines.append(OVERSIZED_LINE_MARKER)
            first = False
        if not truncated and len(lines) == MAX_LINES and handle.read(1):
            truncated = True
    return lines, truncated
