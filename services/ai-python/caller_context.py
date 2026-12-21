"""Bounded caller/related-file context for standalone review jobs.

GitHub pull-request reviews already carry read-only sibling files in the
job's ``context_files`` (the Go caller fetches Go same-package files at the
reviewed head SHA). Standalone analyze jobs (``repository`` + ``commit_sha``
+ ``contents``) arrive without them, which hides cross-file contracts such
as a caller wiring a callback the reviewed file must consult.

This module fills that gap for Go files with strict bounds:

* public GitHub only (no credential is ever attached to a request);
* https only, redirects refused, per-call and overall timeouts;
* bounded listing, file and total sizes, bounded file count;
* fail-open: any error leaves the job untouched;
* an in-process cache keyed by (repository, commit, path) so repeated
  reviews at the same commit do not multiply network calls.

Set ``VERIFORGE_AI_CALLER_CONTEXT=0`` to disable retrieval.
"""

from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict
from collections.abc import Mapping
from typing import Any

LOGGER = logging.getLogger("veriforge.ai.context")

ENABLE_ENV = "VERIFORGE_AI_CALLER_CONTEXT"
TIMEOUT_ENV = "VERIFORGE_AI_CALLER_CONTEXT_TIMEOUT_SECONDS"

_API_HOST = "api.github.com"
_RAW_HOST = "raw.githubusercontent.com"
_DEFAULT_TIMEOUT_SECONDS = 6.0
_MAX_TIMEOUT_SECONDS = 15.0
_MIN_TIMEOUT_SECONDS = 0.5

_MAX_FILES = 2
_MAX_FILE_CHARS = 64_000
_MAX_TOTAL_CHARS = 100_000
_MAX_LISTING_BYTES = 1_500_000
_MAX_FILE_BYTES = 256_000

_MAX_CACHE_ENTRIES = 128
_READ_CHUNK_BYTES = 65_536

_REPOSITORY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}/[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
_IDENTIFIER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{2,}")
_CAMEL_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+")

_ENTRY_STEMS = frozenset({"main", "index", "app", "server", "cli", "init", "__init__"})
_IGNORED_DIRS = frozenset({"vendor", "node_modules", ".git", "testdata"})

_CACHE_LOCK = threading.Lock()
_LISTING_CACHE: "OrderedDict[tuple[str, str, str], list[dict[str, Any]]]" = OrderedDict()
_FILE_CACHE: "OrderedDict[tuple[str, str, str], str]" = OrderedDict()


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


def _cache_get(cache: OrderedDict, key: tuple[str, str, str]) -> Any:
    with _CACHE_LOCK:
        value = cache.get(key)
        if value is None:
            return None
        cache.move_to_end(key)
        return value


def _cache_put(cache: OrderedDict, key: tuple[str, str, str], value: Any) -> None:
    with _CACHE_LOCK:
        cache[key] = value
        cache.move_to_end(key)
        while len(cache) > _MAX_CACHE_ENTRIES:
            cache.popitem(last=False)


def _enabled(environ: Mapping[str, str] | None = None) -> bool:
    env = os.environ if environ is None else environ
    raw = str(env.get(ENABLE_ENV, "1")).strip().lower()
    return raw not in {"0", "false", "no", "off"}


def _timeout_seconds(environ: Mapping[str, str] | None = None) -> float:
    env = os.environ if environ is None else environ
    raw = str(env.get(TIMEOUT_ENV, "")).strip()
    if not raw:
        return _DEFAULT_TIMEOUT_SECONDS
    try:
        value = float(raw)
    except ValueError:
        return _DEFAULT_TIMEOUT_SECONDS
    if not value or value != value:
        return _DEFAULT_TIMEOUT_SECONDS
    return min(_MAX_TIMEOUT_SECONDS, max(_MIN_TIMEOUT_SECONDS, value))


def _safe_repo_split(repository: Any) -> tuple[str, str] | None:
    if not isinstance(repository, str) or not _REPOSITORY_RE.match(repository):
        return None
    owner, repo = repository.split("/", 1)
    if ".." in owner or ".." in repo or owner == "." or repo == ".":
        return None
    return owner, repo


def _safe_relative_path(path: Any) -> str | None:
    if not isinstance(path, str) or not path or len(path) > 512:
        return None
    if path.startswith("/") or "\\" in path or any(
        ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F or ch in "\u2028\u2029" for ch in path
    ):
        return None
    parts = path.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return None
    return path


def _is_go_test_file(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return name.endswith("_test.go") or name.startswith(".")


def _stem_tokens(name: str) -> set[str]:
    stem = name[:-3] if name.endswith(".go") else name
    tokens: set[str] = set()
    for part in stem.split("_"):
        for piece in _CAMEL_RE.findall(part) or [part]:
            token = piece.lower()
            if len(token) >= 3:
                tokens.add(token)
    if len(stem) >= 3:
        tokens.add(stem.lower())
    return tokens


def _reviewed_tokens(content: str) -> set[str]:
    tokens: set[str] = set()
    for identifier in _IDENTIFIER_RE.findall(content):
        tokens.add(identifier.lower())
        for piece in _CAMEL_RE.findall(identifier):
            piece = piece.lower()
            if len(piece) >= 3:
                tokens.add(piece)
    return tokens


def _rank_siblings(
    listing: list[dict[str, Any]],
    reviewed_path: str,
    reviewed_contents: list[str],
    exclude_paths: set[str] | None = None,
) -> list[str]:
    directory = reviewed_path.rsplit("/", 1)[0] if "/" in reviewed_path else ""
    reviewed_tokens: set[str] = set()
    for content in reviewed_contents:
        reviewed_tokens.update(_reviewed_tokens(content))
    excluded = set(exclude_paths or ())
    excluded.add(reviewed_path)
    scored: list[tuple[int, str]] = []
    for entry in listing:
        if not isinstance(entry, dict):
            continue
        path = _safe_relative_path(entry.get("path"))
        if path is None or entry.get("type") != "file":
            continue
        if path in excluded or not path.endswith(".go") or _is_go_test_file(path):
            continue
        parent = path.rsplit("/", 1)[0] if "/" in path else ""
        if parent != directory:
            continue
        if any(part in _IGNORED_DIRS for part in path.split("/")):
            continue
        size = entry.get("size")
        if isinstance(size, (int, float)) and (size <= 0 or size > _MAX_FILE_BYTES):
            continue
        name = path.rsplit("/", 1)[-1]
        tokens = _stem_tokens(name) - {"go"}
        score = 0
        stem = name[:-3] if name.endswith(".go") else name
        if stem.lower() in _ENTRY_STEMS:
            score += 3
        score += 2 * len(tokens & reviewed_tokens)
        if score <= 0:
            continue
        scored.append((score, path))
    scored.sort(key=lambda item: (-item[0], item[1]))
    return [path for _score, path in scored]


class GitHubPublicFetcher:
    """Fetch public repository files at a commit SHA with strict bounds.

    No Authorization header is ever sent: private repositories are expected
    to be covered by the Go caller's token-backed context fetch.
    """

    def __init__(self, *, timeout_seconds: float, deadline: float) -> None:
        self._timeout = timeout_seconds
        self._deadline = deadline
        self._opener = urllib.request.build_opener(_NoRedirectHandler())

    def _remaining(self) -> float:
        return self._deadline - time.monotonic()

    def _get(self, host: str, path: str, *, limit: int) -> bytes | None:
        remaining = self._remaining()
        if remaining <= 0.05:
            return None
        url = f"https://{host}{path}"
        request = urllib.request.Request(
            url,
            method="GET",
            headers={
                "Accept": "application/vnd.github+json",
                "User-Agent": "veriforge-ai-context",
            },
        )
        try:
            with self._opener.open(request, timeout=min(self._timeout, remaining)) as response:
                if not 200 <= response.status < 300:
                    return None
                data = self._read_bounded(response, limit + 1)
                if data is None:
                    return None
        except (urllib.error.URLError, OSError, ValueError):
            return None
        if len(data) > limit:
            return None
        return data

    def _apply_read_timeout(self, response: Any, remaining: float) -> None:
        try:
            sock = response.fp.raw._sock
            sock.settimeout(min(self._timeout, remaining))
        except (AttributeError, OSError, ValueError):
            return

    def _read_bounded(self, response: Any, max_bytes: int) -> bytes | None:
        read1 = getattr(response, "read1", None)
        if not callable(read1):
            return response.read(max_bytes)
        chunks: list[bytes] = []
        total = 0
        while total < max_bytes:
            remaining = self._remaining()
            if remaining <= 0.05:
                return None
            self._apply_read_timeout(response, remaining)
            chunk = read1(min(_READ_CHUNK_BYTES, max_bytes - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        return b"".join(chunks)

    def list_directory(self, repository: str, commit: str, directory: str) -> list[dict[str, Any]]:
        key = (repository, commit, directory)
        cached = _cache_get(_LISTING_CACHE, key)
        if cached is not None:
            return cached
        quoted_dir = urllib.parse.quote(directory, safe="/")
        suffix = f"/{quoted_dir}" if quoted_dir else ""
        query = urllib.parse.urlencode({"ref": commit})
        path = f"/repos/{repository}/contents{suffix}?{query}"
        data = self._get(_API_HOST, path, limit=_MAX_LISTING_BYTES)
        if data is None:
            return []
        try:
            parsed = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return []
        if not isinstance(parsed, list):
            return []
        entries = [entry for entry in parsed if isinstance(entry, dict)]
        _cache_put(_LISTING_CACHE, key, entries)
        return entries

    def fetch_file(self, repository: str, commit: str, path: str) -> str | None:
        key = (repository, commit, path)
        cached = _cache_get(_FILE_CACHE, key)
        if cached is not None:
            return cached
        quoted = urllib.parse.quote(path, safe="/")
        data = self._get(_RAW_HOST, f"/{repository}/{commit}/{quoted}", limit=_MAX_FILE_BYTES)
        if data is None:
            return None
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            return None
        if len(text) > _MAX_FILE_CHARS:
            text = text[:_MAX_FILE_CHARS]
        _cache_put(_FILE_CACHE, key, text)
        return text


def fetch_related_context(
    job: Mapping[str, Any],
    *,
    fetcher: Any = None,
    environ: Mapping[str, str] | None = None,
) -> list[dict[str, str]]:
    """Return bounded read-only sibling context for a standalone job."""
    if not _enabled(environ):
        return []
    repository = job.get("repository")
    split = _safe_repo_split(repository)
    commit = job.get("commit_sha")
    if split is None or not isinstance(commit, str) or not _COMMIT_RE.match(commit):
        return []
    contents = job.get("contents")
    if not isinstance(contents, list) or not contents:
        return []
    go_files: list[tuple[str, str]] = []
    reviewed_paths: set[str] = set()
    for item in contents:
        if not isinstance(item, Mapping):
            continue
        path = _safe_relative_path(item.get("path"))
        content = item.get("content")
        if path is None:
            continue
        reviewed_paths.add(path)
        if not isinstance(content, str) or not path.endswith(".go"):
            continue
        go_files.append((path, content))
    if not go_files:
        return []
    existing_paths = {
        path
        for item in (job.get("context_files") or [])
        if isinstance(item, Mapping) and isinstance(path := _safe_relative_path(item.get("path")), str)
    }
    timeout = _timeout_seconds(environ)
    if fetcher is None:
        deadline = time.monotonic() + timeout
        fetcher = GitHubPublicFetcher(timeout_seconds=timeout, deadline=deadline)
        owns_fetcher = True
    else:
        owns_fetcher = False

    selected: list[dict[str, str]] = []
    total_chars = 0
    listings: dict[str, list[dict[str, Any]]] = {}
    for reviewed_path, reviewed_content in go_files:
        if len(selected) >= _MAX_FILES:
            break
        directory = reviewed_path.rsplit("/", 1)[0] if "/" in reviewed_path else ""
        if any(part in _IGNORED_DIRS for part in directory.split("/") if part):
            continue
        if owns_fetcher and fetcher._remaining() <= 0.05:
            break
        if directory not in listings:
            listings[directory] = fetcher.list_directory(str(repository), commit, directory)
        siblings = _rank_siblings(listings[directory], reviewed_path, [reviewed_content], reviewed_paths)
        for sibling in siblings:
            if len(selected) >= _MAX_FILES or total_chars >= _MAX_TOTAL_CHARS:
                break
            if sibling in existing_paths or any(item["path"] == sibling for item in selected):
                continue
            if owns_fetcher and fetcher._remaining() <= 0.05:
                break
            content = fetcher.fetch_file(str(repository), commit, sibling)
            if not isinstance(content, str) or not content.strip():
                continue
            remaining_budget = _MAX_TOTAL_CHARS - total_chars
            if remaining_budget < 512:
                break
            if len(content) > remaining_budget:
                content = content[:remaining_budget]
            selected.append({"path": sibling, "content": content})
            total_chars += len(content)
    return selected


def attach_caller_context(
    job: Mapping[str, Any],
    *,
    fetcher: Any = None,
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Return a copy of *job* with bounded caller context when it is missing.

    Jobs that already carry ``context_files`` (for example GitHub PR reviews
    whose Go caller supplied sibling files) are returned unchanged.
    """
    prepared = dict(job)
    existing = prepared.get("context_files")
    if isinstance(existing, list) and existing:
        return prepared
    if existing not in (None, []):
        return prepared
    started = time.monotonic()
    try:
        context = fetch_related_context(prepared, fetcher=fetcher, environ=environ)
    except Exception:  # noqa: BLE001 - fail-open by contract
        LOGGER.warning("caller context retrieval failed; continuing without it")
        return prepared
    if context:
        prepared["context_files"] = context
        LOGGER.info(
            "caller context attached: files=%d chars=%d elapsed_ms=%d",
            len(context),
            sum(len(item["content"]) for item in context),
            int((time.monotonic() - started) * 1000),
        )
    return prepared
