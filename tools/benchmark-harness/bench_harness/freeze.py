"""Freeze-point capture.

A freeze file is a JSON snapshot of everything a benchmark or cost
measurement needs to be reproducible: the git state, the model under
test (from an explicit CLI argument, never the environment), the
presence of configuration flags by NAME only, whitelisted aggregate
bank stats, and the pricing constants in force.

Safety rules:
- environment variables are recorded by name and presence only, never
  by value;
- bank stats are filtered through a strict whitelist so pattern contents
  or unknown payloads can never leak into a freeze file;
- git state records counts only, never file contents.
"""

import http.client
import json
import math
import os
import re
import subprocess
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin, urlsplit

from .manifest import parse_json_stream, render_control_placeholders
from .pricing import Prices, default_prices

# Aggregate-only keys allowed in each bank of the /v1/open/bank-stats
# payload. Every other key at every level is dropped.
_BANK_KEYS = (
    "total",
    "by_category",
    "by_author_kind",
    "by_source_type",
    "indexed",
    "index_total",
    "coverage",
    "wave_count",
    "waves",
    "available",
    "updated_at",
)
_OUTCOME_BANK_KEYS = (
    "decided_total",
    "acceptance_rate",
    "by_outcome",
    "by_language",
    "by_source",
    "weighted_patterns",
    "weights_enabled",
)
_TOP_LEVEL_KEYS = ("bug_bank", "security_bank", "outcome_bank", "generated_at")

# Numeric aggregate fields kept in each ``waves`` entry; every other
# field of an entry is dropped.
_WAVE_KEYS = ("wave", "count")

# Conservative identifier pattern for nested map keys: letters, digits,
# ``_``, ``-``, ``.``, ``/``; at most 64 characters. Free-form text in a
# map key never survives into a freeze file.
_MAP_KEY_RE = re.compile(r"^[A-Za-z0-9_./-]{1,64}$")

BANK_STATS_NOT_CAPTURED_NOTE = (
    "bank stats not captured: neither --bank-stats-file nor --bank-stats-url "
    "was provided"
)

# Hard cap on the bank-stats HTTP response body: one extra byte is read
# so an over-sized payload is detected, never fully downloaded. The cap
# applies to every response body read during the fetch — the final body
# and every intermediate redirect body alike.
BANK_STATS_MAX_BYTES = 1024 * 1024

# Hard cap on redirects followed while fetching bank stats: a longer
# chain (or any URL repeated within one) is refused with a clean error
# instead of followed.
BANK_STATS_MAX_REDIRECTS = 5

# Sane magnitude for integers kept in a freeze file. Larger integers are
# dropped during sanitization: ``math.isfinite`` itself raises
# OverflowError on huge ints, so the magnitude is checked first.
MAX_NUMBER_MAGNITUDE = 10**12

# Bounded retries when HEAD, the branch, or the worktree dirty state
# moves while the git observations run; a repository that keeps moving
# fails the capture cleanly instead of freezing a mixture of two
# states.
GIT_STATE_MAX_ATTEMPTS = 3


def _is_iso8601_timestamp(value: str) -> bool:
    """True when the string parses as an ISO-8601 timestamp.

    A trailing ``Z`` is accepted (converted to a UTC offset before
    parsing). Any other free-form string is rejected.
    """
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        datetime.fromisoformat(text)
    except ValueError:
        return False
    return True


def _is_finite_number(value: Any) -> bool:
    """True for booleans and finite numbers; NaN/Infinity are not kept.

    Non-finite values would make the rendered freeze file invalid
    strict JSON, so they are dropped during sanitization. Integers are
    magnitude-checked first: ``math.isfinite`` raises OverflowError on
    a huge int, so anything beyond ``MAX_NUMBER_MAGNITUDE`` is simply
    dropped instead of crashing the capture.
    """
    if isinstance(value, bool):
        return True
    if isinstance(value, int):
        return -MAX_NUMBER_MAGNITUDE <= value <= MAX_NUMBER_MAGNITUDE
    return isinstance(value, float) and math.isfinite(value)


def _counts_only(value: Any) -> Any:
    """Reduce a value to counts only.

    Booleans and finite numbers are kept; NaN and Infinity are dropped.
    Integers beyond ``MAX_NUMBER_MAGNITUDE`` are dropped, so a hostile
    huge integer can never crash the sanitizer. Dicts keep entries
    whose keys match the conservative identifier pattern
    ``_MAP_KEY_RE`` and whose values are finite numbers or booleans.
    Lists keep finite numeric items and sanitized dicts. Strings,
    None, and anything else are dropped, so payload content can never
    survive this filter.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value if _is_finite_number(value) else None
    if isinstance(value, dict):
        return {
            k: v
            for k, v in value.items()
            if isinstance(k, str) and _MAP_KEY_RE.fullmatch(k) and _is_finite_number(v)
        }
    if isinstance(value, list):
        cleaned = []
        for item in value:
            if _is_finite_number(item):
                cleaned.append(item)
            elif isinstance(item, dict):
                cleaned.append(_counts_only(item))
        return cleaned
    return None


def _sanitize_waves(value: Any) -> list:
    """Whitelist ``waves`` entries down to numeric aggregate fields.

    Each entry keeps only the ``_WAVE_KEYS`` fields with finite numeric
    values; free-form fields, hostile keys, and non-dict entries are
    dropped, never copied into the freeze file.
    """
    if not isinstance(value, list):
        return []
    cleaned: list[dict] = []
    for entry in value:
        if not isinstance(entry, dict):
            continue
        kept = {
            key: entry[key]
            for key in _WAVE_KEYS
            if _is_finite_number(entry.get(key))
        }
        if kept:
            cleaned.append(kept)
    return cleaned


def _sanitize_bank(bank: dict, is_outcome_bank: bool) -> dict:
    allowed = _BANK_KEYS + (_OUTCOME_BANK_KEYS if is_outcome_bank else ())
    out: dict[str, Any] = {}
    for key in allowed:
        if key not in bank:
            continue
        if key == "updated_at":
            value = bank[key]
            if isinstance(value, str) and _is_iso8601_timestamp(value):
                out["updated_at"] = value
            continue
        if key == "waves":
            out[key] = _sanitize_waves(bank[key])
            continue
        cleaned = _counts_only(bank[key])
        if cleaned is not None:
            out[key] = cleaned
    return out


def sanitize_bank_stats(payload: Any) -> dict:
    """Whitelist a bank-stats payload down to aggregate counts only.

    Raises ValueError if the payload is not a JSON object. Unknown keys
    at every level, non-finite numeric values (NaN/Infinity would make
    the freeze file invalid strict JSON), and any string value that is
    not a whitelisted ISO-8601 timestamp are dropped. Nested map keys
    must match a conservative identifier pattern (letters, digits,
    ``_``, ``-``, ``.``, ``/``; at most 64 characters) with finite
    numeric values; ``waves`` entries keep only whitelisted numeric
    fields. Retained free-form string fields are ``generated_at`` and
    ``updated_at``: a value is kept only if it parses as an ISO-8601
    timestamp. ``coverage`` is kept only as a number; string coverage
    values are dropped by the counts-only filter.
    """
    if not isinstance(payload, dict):
        raise ValueError("bank stats payload must be a JSON object")
    out: dict[str, Any] = {}
    generated_at = payload.get("generated_at")
    if isinstance(generated_at, str) and _is_iso8601_timestamp(generated_at):
        out["generated_at"] = generated_at
    for name in _TOP_LEVEL_KEYS[:3]:
        bank = payload.get(name)
        if isinstance(bank, dict):
            out[name] = _sanitize_bank(bank, name == "outcome_bank")
    return out


def load_bank_stats_file(path: str) -> dict:
    """Load and whitelist bank stats from a local JSON file.

    A leading UTF-8 BOM is accepted. Undecodable bytes and unparseable
    documents (including one nested too deeply to parse, or with an
    integer beyond the interpreter digit limit) produce a clean
    ValueError, never an uncaught traceback.
    """
    try:
        with open(path, "r", encoding="utf-8-sig") as handle:
            payload = parse_json_stream(handle, "bank stats file")
    except UnicodeDecodeError as exc:
        raise ValueError(f"bank stats file is not valid UTF-8: {exc}") from exc
    return sanitize_bank_stats(payload)


def _read_body_capped(response) -> bytes:
    """Read a bank-stats response body under the hard size cap.

    At most ``BANK_STATS_MAX_BYTES + 1`` bytes are ever requested, so
    an over-sized body is detected and refused without ever being
    fully downloaded — the final response body and every intermediate
    redirect body alike.
    """
    raw = response.read(BANK_STATS_MAX_BYTES + 1)
    if len(raw) > BANK_STATS_MAX_BYTES:
        raise ValueError(
            f"bank stats response exceeds the {BANK_STATS_MAX_BYTES} byte "
            "cap; refusing to read it"
        )
    return raw


class _BankStatsRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Redirect handler for the bank-stats fetch.

    Every redirect target must stay on ``http``/``https``: the fetch
    must never be steered at another handler (a ``file:`` target) or
    another protocol the default handler tolerates (``ftp:``). Every
    redirect in one request chain is counted here, regardless of
    target identity — urllib's own loop detection bounds per-URL
    repeats and the number of distinct visited URLs separately, so an
    alternating two-URL cycle would otherwise follow up to twice the
    cap — and the chain is rejected once the total exceeds
    ``BANK_STATS_MAX_REDIRECTS`` hops. The counter resets on the first
    hop of each chain (the request carries no redirect history yet),
    so an opener reused across fetches starts every chain from a
    clean count. Every redirect response body is drained under the
    same hard size cap as the final body: urllib reads each
    intermediate body in full right after this handler accepts the
    redirect, so the cap has to be applied here or that read would be
    unbounded.
    """

    max_redirections = BANK_STATS_MAX_REDIRECTS
    max_repeats = BANK_STATS_MAX_REDIRECTS

    _hops = 0

    def http_error_302(self, req, fp, code, msg, headers):
        # Total-hop limit for one request chain, independent of the
        # redirect targets: see the class docstring.
        if not hasattr(req, "redirect_dict"):
            self._hops = 0
        self._hops += 1
        if self._hops > BANK_STATS_MAX_REDIRECTS:
            raise ValueError(
                f"bank stats fetch failed: exceeded the limit of "
                f"{BANK_STATS_MAX_REDIRECTS} redirect hops per request "
                f"chain (last status {code})"
            )
        # The raw redirect target from the response headers, resolved
        # against the current URL so a relative target carries the
        # base scheme before the check; anything not http/https is
        # refused before the redirect is followed.
        target = headers.get("location") or headers.get("uri")
        if target is not None:
            _require_http_scheme(urljoin(req.full_url, target))
        return super().http_error_302(req, fp, code, msg, headers)

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Defense in depth: this is the fully munged target urllib is
        # about to fetch, so it is validated again.
        _require_http_scheme(newurl)
        # Drain the redirect response body before following, under the
        # same hard cap as the final body (the default handler reads
        # it in full right after this method returns).
        _read_body_capped(fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = (
        http_error_302
    )


def _require_http_scheme(url: str) -> None:
    """Refuse any bank-stats fetch target not on http/https."""
    scheme = urlsplit(url).scheme.lower()
    if scheme not in ("http", "https"):
        # The scheme comes from the server-supplied redirect target;
        # it is rendered single-line so a hostile value cannot forge
        # log lines.
        raise ValueError(
            "bank stats redirect target scheme must be http or https, got "
            f"'{render_control_placeholders(scheme)}'"
        )


def _bank_stats_opener() -> urllib.request.OpenerDirector:
    """Build the opener for the bank-stats fetch.

    The redirect handler installed here validates every redirect
    target, caps the redirect count, and keeps every response body
    read under the hard size cap.
    """
    return urllib.request.build_opener(_BankStatsRedirectHandler())


def load_bank_stats_url(url: str, timeout_seconds: float = 5.0) -> dict:
    """Fetch and whitelist bank stats from an HTTP GET (stdlib urllib).

    Only ``http`` and ``https`` URLs are accepted: any other scheme
    (``file:``, ``ftp:``, a scheme-less path, anything else) is
    rejected with a clean ValueError before any request is made, so
    the fetch can never be steered at a local file or another
    handler. The fetch goes through an opener whose redirect handler
    enforces the same rule on every hop — a redirect to any
    non-http/https target is a clean ValueError — caps the redirect
    count at ``BANK_STATS_MAX_REDIRECTS``, and drains every redirect
    response body under the hard cap. Every response body read,
    final or intermediate, is capped at ``BANK_STATS_MAX_BYTES``
    bytes; a larger body is a clean error and is never fully
    downloaded. The total redirect-hop count is capped at
    ``BANK_STATS_MAX_REDIRECTS`` regardless of the redirect targets'
    identity. A fetch failure of any kind — an HTTP-level failure
    (including a blocked or looping redirect), an HTTP protocol
    failure while opening or reading (an ``http.client`` exception
    such as ``IncompleteRead`` or ``BadStatusLine``), a ``URLError``
    (DNS failure, connection refused, a timeout reason), or a raw
    ``TimeoutError``/``OSError`` raised while opening or reading —
    is a clean ValueError.
    """
    scheme = urlsplit(url).scheme.lower()
    if scheme not in ("http", "https"):
        # The scheme comes from the caller-supplied URL; it is
        # rendered single-line so a hostile value cannot forge log
        # lines.
        raise ValueError(
            "bank stats URL scheme must be http or https, got "
            f"'{render_control_placeholders(scheme)}'"
        )
    if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
        raise ValueError(
            f"bank stats timeout must be a finite positive number of "
            f"seconds, got {timeout_seconds!r}"
        )
    opener = _bank_stats_opener()
    try:
        with opener.open(url, timeout=timeout_seconds) as response:
            raw = _read_body_capped(response)
    except urllib.error.HTTPError as exc:
        # A blocked or looping redirect, or any other HTTP-level
        # failure; the reason can carry server-controlled text, so it
        # is rendered single-line.
        raise ValueError(
            f"bank stats fetch failed: HTTP status {exc.code} "
            f"({render_control_placeholders(str(exc.reason))})"
        ) from exc
    except http.client.HTTPException as exc:
        # An HTTP protocol failure below the status layer (a broken or
        # truncated response: IncompleteRead, BadStatusLine, and the
        # like), raised while opening the request or reading the
        # response body; the message is rendered single-line like the
        # other fetch failures.
        raise ValueError(
            f"bank stats fetch failed: HTTP protocol error "
            f"({render_control_placeholders(str(exc))})"
        ) from exc
    except urllib.error.URLError as exc:
        # A URL-level failure: DNS resolution, connection refused, a
        # timeout reason, and the like. HTTPError is a URLError
        # subclass but is matched by the clause above first.
        raise ValueError(
            f"bank stats fetch failed: URL error "
            f"({render_control_placeholders(str(exc.reason))})"
        ) from exc
    except (TimeoutError, OSError) as exc:
        # A network-level failure that bypasses urllib's own wrapping
        # (a socket timeout raised while reading the body, for
        # example); TimeoutError is an OSError subclass, and both are
        # caught here so they surface as the same clean fetch error.
        raise ValueError(
            f"bank stats fetch failed: network error "
            f"({render_control_placeholders(str(exc))})"
        ) from exc
    if len(raw) > BANK_STATS_MAX_BYTES:
        raise ValueError(
            f"bank stats response exceeds the {BANK_STATS_MAX_BYTES} byte "
            "cap; refusing to read it"
        )
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError(f"bank stats response is not valid UTF-8: {exc}") from exc
    try:
        payload = json.loads(text)
    except ValueError as exc:
        # json.JSONDecodeError and the interpreter's digit-limit error.
        raise ValueError(f"bank stats response is not valid JSON: {exc}") from exc
    except RecursionError as exc:
        raise ValueError(
            "bank stats response is not valid JSON: nested too deeply to parse"
        ) from exc
    return sanitize_bank_stats(payload)


def _git(args: list[str], repo_path: str | None) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=repo_path,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        # git stderr can quote repository-controlled names (for
        # example a hostile branch name); it is rendered single-line so
        # it can never forge log lines.
        detail = proc.stderr.strip() or "no stderr"
        raise RuntimeError(
            f"git {' '.join(args)} failed: {render_control_placeholders(detail)}"
        )
    return proc.stdout.strip()


def _status_observation(status: str) -> tuple[bool, int]:
    """Reduce a ``git status --porcelain`` output to (dirty, count)."""
    changed = [line for line in status.splitlines() if line.strip()]
    return bool(changed), len(changed)


def capture_git_state(repo_path: str | None = None) -> dict:
    """Capture commit, branch, dirty flag, and changed-path count.

    Only counts are captured from ``git status --porcelain``; changed
    file names and contents are never embedded.

    Consistency guarantee: the commit and the branch name are read
    before and after the status observation, the dirty state is
    observed a second time after those closing reads, and the
    sequence closes with a final HEAD and branch read compared against
    the recorded values; the capture is retried (up to
    ``GIT_STATE_MAX_ATTEMPTS``) when the HEAD, the branch, or the
    dirty state moved in between — a concurrent commit, a checkout
    to another branch (even one pointing at the same commit), or a
    worktree edit (including one made and reverted between the two
    status reads) would otherwise yield a freeze mixing two
    repository states (for example a clean flag recorded over a
    worktree that ended the capture dirty, or a snapshot naming a
    commit that a landing commit already replaced). A repository
    that keeps moving fails the capture with a clean error instead
    of freezing a mixture.

    What the capture does not guarantee: it observes the worktree
    twice, it does not lock it — a change landing after the closing
    status read is detected only when it moves HEAD or the branch
    (a worktree-only change landing after the final reads is not),
    an edit made and fully reverted *between* the two status reads
    leaves both observations equal (but then the recorded state
    matches the state the capture ended on, which is the honest
    endpoint description), and only counts are compared, so two
    different single-file edits are indistinguishable.
    """
    for _ in range(GIT_STATE_MAX_ATTEMPTS):
        head_before = _git(["rev-parse", "HEAD"], repo_path)
        branch_before = _git(["rev-parse", "--abbrev-ref", "HEAD"], repo_path)
        status = _git(["status", "--porcelain"], repo_path)
        head_after = _git(["rev-parse", "HEAD"], repo_path)
        branch_after = _git(["rev-parse", "--abbrev-ref", "HEAD"], repo_path)
        if head_before == head_after and branch_before == branch_after:
            dirty, changed_count = _status_observation(status)
            # HEAD and the branch can be stable while the worktree
            # changed (or changed and changed back) around the status
            # observation: the dirty state is re-observed after the
            # closing reads and must match the recorded one, so the
            # returned snapshot always describes the state the
            # capture window ended on.
            closing = _git(["status", "--porcelain"], repo_path)
            if (dirty, changed_count) == _status_observation(closing):
                # A commit or checkout landing during that closing
                # status read would otherwise leave a snapshot of the
                # pre-landing state; the sequence closes with one
                # final HEAD and branch read, which must still match
                # the recorded values.
                head_final = _git(["rev-parse", "HEAD"], repo_path)
                branch_final = _git(["rev-parse", "--abbrev-ref", "HEAD"], repo_path)
                if head_final == head_after and branch_final == branch_after:
                    return {
                        "branch": branch_after,
                        "commit": head_after,
                        "dirty": dirty,
                        "changed_path_count": changed_count,
                    }
    raise RuntimeError(
        "git HEAD, branch, or worktree dirty state moved while "
        "capturing repository state; retry the freeze when the "
        "repository is stable"
    )


def capture_env_flags(extra_names: list[str] | None = None) -> dict:
    """Record flag presence by name only.

    Every present environment variable whose name starts with
    ``VERIFORGE_`` is recorded as ``"set"``. Names given in
    ``extra_names`` are recorded as ``"set"`` or ``"unset"`` depending
    on presence. Values are never recorded.
    """
    flags: dict[str, str] = {}
    for name in os.environ:
        if name.startswith("VERIFORGE_"):
            flags[name] = "set"
    for name in extra_names or []:
        flags[name] = "set" if name in os.environ else "unset"
    return flags


def build_freeze(
    model: str,
    *,
    repo_path: str | None = None,
    extra_flags: list[str] | None = None,
    bank_stats: dict | None = None,
    prices: Prices | None = None,
) -> dict:
    """Assemble the freeze-point document as a plain dict.

    ``model`` must come from an explicit CLI argument; it is never read
    from the environment. ``bank_stats`` must already be whitelisted
    (see :func:`load_bank_stats_file`).
    """
    if not model:
        raise ValueError("model must be provided explicitly via --model")
    git_state = capture_git_state(repo_path)
    freeze = {
        "bank_stats": bank_stats,
        "bank_stats_note": None if bank_stats is not None else BANK_STATS_NOT_CAPTURED_NOTE,
        "branch": git_state["branch"],
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "changed_path_count": git_state["changed_path_count"],
        "commit": git_state["commit"],
        "dirty": git_state["dirty"],
        "env_flags": capture_env_flags(extra_flags),
        "model": model,
        "pricing": (prices or default_prices()).validated().to_dict(),
    }
    return freeze


def render_freeze(freeze: dict) -> str:
    """Render a freeze document as JSON with sorted keys."""
    return json.dumps(freeze, sort_keys=True, indent=2) + "\n"
