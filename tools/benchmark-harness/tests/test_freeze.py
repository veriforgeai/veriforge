"""Tests for freeze-point capture: whitelist, env safety, git state, CLI."""

import email.message
import http.client
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from bench_harness import cli, freeze  # noqa: E402

FIXTURES = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "fixtures"))
SECRET_ENV_NAME = "VERIFORGE_TEST_SECRET"
SECRET_ENV_VALUE = "super-secret-fixture-value-never-to-appear"

# The interpreter's default int-to-str digit limit; the digit-limit
# documents in these tests exceed it by construction.
_INT_MAX_STR_DIGITS = 4300


@contextmanager
def _pinned_int_max_str_digits(limit: int = _INT_MAX_STR_DIGITS):
    """Pin the interpreter's int-max-str-digits limit around a test.

    The digit-limit refusals pinned here rely on the default limit; an
    environment that raises or disables it (for example via
    PYTHONINTMAXSTRDIGITS) would make the documents parse cleanly and
    the tests fail for no reason of the code under test. Pinning the
    limit makes the tests independent of the ambient setting;
    interpreters without the limit (before 3.11) skip cleanly, since
    the refusal they pin cannot happen there.
    """
    set_fn = getattr(sys, "set_int_max_str_digits", None)
    get_fn = getattr(sys, "get_int_max_str_digits", None)
    if set_fn is None or get_fn is None:
        raise unittest.SkipTest("interpreter has no int-max-str-digits limit")
    previous = get_fn()
    set_fn(limit)
    try:
        yield
    finally:
        set_fn(previous)


def _git_env() -> dict:
    env = dict(os.environ)
    env.update(
        {
            "GIT_AUTHOR_NAME": "fixture",
            "GIT_AUTHOR_EMAIL": "fixture@example.com",
            "GIT_COMMITTER_NAME": "fixture",
            "GIT_COMMITTER_EMAIL": "fixture@example.com",
        }
    )
    return env


def _make_git_repo() -> str:
    repo = tempfile.mkdtemp(prefix="freeze-git-")
    env = _git_env()
    subprocess.run(["git", "init", "-q"], cwd=repo, env=env, check=True)
    with open(os.path.join(repo, "README.txt"), "w", encoding="utf-8") as handle:
        handle.write("fixture\n")
    subprocess.run(["git", "add", "README.txt"], cwd=repo, env=env, check=True)
    # Signing is disabled explicitly so the fixture never depends on
    # the host's commit-signing configuration.
    subprocess.run(
        ["git", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "fixture commit"],
        cwd=repo,
        env=env,
        check=True,
    )
    return repo


class _HeadMovingGitRunner:
    """Stub ``subprocess.run`` for git that simulates a concurrent commit.

    Every ``status --porcelain`` call schedules one HEAD change that
    the next ``rev-parse HEAD`` observes (the concurrent commit lands
    between the status observation and the closing HEAD read), at
    most ``moves`` times in total; afterwards the repository is
    stable again. Branch is always ``main`` and the tree is clean.
    """

    FIRST_COMMIT = "1" * 40
    SECOND_COMMIT = "2" * 40

    def __init__(self, moves: int):
        self.moves = moves
        self.commit = self.FIRST_COMMIT
        self.pending = False
        self.head_reads = 0

    def __call__(self, args, **kwargs):
        argv = list(args)
        if argv[1:3] == ["rev-parse", "HEAD"]:
            self.head_reads += 1
            if self.pending:
                self.pending = False
                self.moves -= 1
                self.commit = (
                    self.SECOND_COMMIT
                    if self.commit == self.FIRST_COMMIT
                    else self.FIRST_COMMIT
                )
            stdout = self.commit
        elif argv[1:3] == ["rev-parse", "--abbrev-ref"]:
            stdout = "main"
        else:
            # status --porcelain: clean tree; a concurrent commit is
            # scheduled right after this observation.
            stdout = ""
            if self.moves > 0:
                self.pending = True
        return subprocess.CompletedProcess(
            args=argv, returncode=0, stdout=stdout, stderr=""
        )


class _BranchSwitchingGitRunner:
    """Stub ``subprocess.run`` for git that simulates a branch switch.

    HEAD never moves (both branch names point at the same commit), but
    every ``status --porcelain`` call schedules one branch-name change
    that the next ``rev-parse --abbrev-ref HEAD`` observes, at most
    ``switches`` times in total; afterwards the repository is stable
    again. The branch toggles between ``main`` and ``feature`` and
    the tree is clean.
    """

    COMMIT = "1" * 40

    def __init__(self, switches: int):
        self.switches = switches
        self.branch = "main"
        self.pending = False
        self.branch_reads = 0

    def __call__(self, args, **kwargs):
        argv = list(args)
        if argv[1:3] == ["rev-parse", "HEAD"]:
            stdout = self.COMMIT
        elif argv[1:3] == ["rev-parse", "--abbrev-ref"]:
            self.branch_reads += 1
            if self.pending:
                self.pending = False
                self.switches -= 1
                self.branch = "feature" if self.branch == "main" else "main"
            stdout = self.branch
        else:
            # status --porcelain: clean tree; a branch switch is
            # scheduled right after this observation.
            stdout = ""
            if self.switches > 0:
                self.pending = True
        return subprocess.CompletedProcess(
            args=argv, returncode=0, stdout=stdout, stderr=""
        )


class _WorktreeFlippingGitRunner:
    """Stub ``subprocess.run`` for git simulating a worktree-only change.

    HEAD and the branch never move; the first ``status --porcelain``
    call of a capture attempt reports a dirty tree and schedules one
    change that has been fully reverted by the time the closing
    status call runs (the worktree changed and changed back between
    the two observations), at most ``flips`` times in total;
    afterwards the tree is stable and clean.
    """

    COMMIT = "1" * 40

    def __init__(self, flips: int):
        self.flips = flips
        self.pending = False
        self.status_reads = 0

    def __call__(self, args, **kwargs):
        argv = list(args)
        if argv[1:3] == ["rev-parse", "HEAD"]:
            stdout = self.COMMIT
        elif argv[1:3] == ["rev-parse", "--abbrev-ref"]:
            stdout = "main"
        else:
            self.status_reads += 1
            if self.pending:
                # The scheduled change landed right after the
                # observation and was reverted before this read.
                self.pending = False
                self.flips -= 1
                stdout = ""
            elif self.flips > 0:
                self.pending = True
                stdout = " M reverted.txt"
            else:
                stdout = ""
        return subprocess.CompletedProcess(
            args=argv, returncode=0, stdout=stdout, stderr=""
        )


class _ClosingCommitGitRunner:
    """Stub ``subprocess.run`` for git simulating a commit landing
    during the closing status read.

    HEAD and the branch are stable through the whole first attempt —
    the opening reads, the status observation, and the closing
    HEAD/branch reads included — and the concurrent commit lands
    right after the closing ``status --porcelain`` observation of an
    attempt (its second status call), at most ``moves`` times in
    total; afterwards the repository is stable again. Branch is
    always ``main`` and the tree is clean.
    """

    FIRST_COMMIT = "1" * 40
    SECOND_COMMIT = "2" * 40

    def __init__(self, moves: int):
        self.moves = moves
        self.commit = self.FIRST_COMMIT
        self.status_reads = 0

    def __call__(self, args, **kwargs):
        argv = list(args)
        if argv[1:3] == ["rev-parse", "HEAD"]:
            stdout = self.commit
        elif argv[1:3] == ["rev-parse", "--abbrev-ref"]:
            stdout = "main"
        else:
            # status --porcelain: clean tree; the concurrent commit
            # lands during the closing status read of an attempt
            # (every second status call) and stays landed.
            stdout = ""
            self.status_reads += 1
            if self.status_reads % 2 == 0 and self.moves > 0:
                self.moves -= 1
                self.commit = (
                    self.SECOND_COMMIT
                    if self.commit == self.FIRST_COMMIT
                    else self.FIRST_COMMIT
                )
        return subprocess.CompletedProcess(
            args=argv, returncode=0, stdout=stdout, stderr=""
        )


class BankStatsWhitelistTests(unittest.TestCase):
    """Unknown or content-bearing keys are dropped at every level."""

    def test_fixture_payload_is_whitelisted(self):
        with open(os.path.join(FIXTURES, "bank-stats.json"), encoding="utf-8") as handle:
            payload = json.load(handle)
        cleaned = freeze.sanitize_bank_stats(payload)
        dumped = json.dumps(cleaned)
        self.assertNotIn("pattern_contents", dumped)
        self.assertNotIn("leaked_pattern", dumped)
        self.assertNotIn("unknown_debug_payload", dumped)
        self.assertNotIn("debug_extra", dumped)
        self.assertNotIn("FIXTURE-NEVER-INLINED-PATTERN", dumped)
        self.assertEqual(cleaned["generated_at"], "2024-01-01T00:00:00Z")
        self.assertEqual(cleaned["bug_bank"]["total"], 12)
        self.assertEqual(cleaned["bug_bank"]["by_category"], {"null_deref": 5, "off_by_one": 7})
        self.assertEqual(cleaned["outcome_bank"]["decided_total"], 10)
        self.assertTrue(cleaned["outcome_bank"]["weights_enabled"])

    def test_string_values_in_count_maps_are_dropped(self):
        cleaned = freeze.sanitize_bank_stats(
            {
                "bug_bank": {
                    "total": 3,
                    "by_category": {"fine": 1, "leak": "PATTERN-CONTENT"},
                    "waves": [{"wave": 1, "name": "leak"}],
                }
            }
        )
        self.assertEqual(cleaned["bug_bank"]["by_category"], {"fine": 1})
        self.assertEqual(cleaned["bug_bank"]["waves"], [{"wave": 1}])

    def test_non_object_payload_rejected(self):
        with self.assertRaises(ValueError):
            freeze.sanitize_bank_stats([1, 2, 3])

    def test_non_finite_numbers_dropped(self):
        cleaned = freeze.sanitize_bank_stats(
            {
                "bug_bank": {
                    "total": float("nan"),
                    "coverage": float("inf"),
                    "by_category": {"fine": 1, "bad": float("nan")},
                    "by_author_kind": {"human": float("-inf")},
                }
            }
        )
        self.assertNotIn("total", cleaned["bug_bank"])
        self.assertNotIn("coverage", cleaned["bug_bank"])
        self.assertEqual(cleaned["bug_bank"]["by_category"], {"fine": 1})
        self.assertEqual(cleaned["bug_bank"]["by_author_kind"], {})
        # Whatever survives must render as strict JSON.
        self.assertNotIn("NaN", json.dumps(cleaned))
        self.assertNotIn("Infinity", json.dumps(cleaned))

    def test_hostile_map_keys_dropped_normal_keys_kept(self):
        cleaned = freeze.sanitize_bank_stats(
            {
                "bug_bank": {
                    "by_category": {
                        "null_deref": 5,
                        "fine-key.1/x": 2,
                        "bad key!": 3,
                        "k" * 65: 4,
                        "evil\nkey": 5,
                        "": 6,
                        "evil|key": 7,
                    }
                }
            }
        )
        self.assertEqual(
            cleaned["bug_bank"]["by_category"], {"null_deref": 5, "fine-key.1/x": 2}
        )

    def test_waves_entries_keep_whitelisted_numeric_fields_only(self):
        cleaned = freeze.sanitize_bank_stats(
            {
                "bug_bank": {
                    "waves": [
                        {"wave": 1, "count": 6, "name": "leak"},
                        {"evil_free_text": "leak"},
                        "not-a-dict",
                        {"wave": float("nan")},
                    ]
                }
            }
        )
        self.assertEqual(cleaned["bug_bank"]["waves"], [{"wave": 1, "count": 6}])

    def test_fixture_nested_aggregates_survive_the_stricter_rules(self):
        with open(os.path.join(FIXTURES, "bank-stats.json"), encoding="utf-8") as handle:
            payload = json.load(handle)
        cleaned = freeze.sanitize_bank_stats(payload)
        self.assertEqual(
            cleaned["outcome_bank"]["by_language"], {"python": 8, "go": 5, "rust": 3}
        )
        self.assertEqual(
            cleaned["bug_bank"]["waves"],
            [{"wave": 1, "count": 6}, {"wave": 2, "count": 6}],
        )

    def test_huge_integers_dropped_not_crashing(self):
        # math.isfinite raises OverflowError on huge ints; the
        # magnitude check runs first, so a hostile huge integer is
        # dropped instead of crashing the sanitizer.
        cleaned = freeze.sanitize_bank_stats(
            {
                "bug_bank": {
                    "total": 10**400,
                    "coverage": -(10**400),
                    "by_category": {"fine": 1, "huge": 10**400},
                    "waves": [{"wave": 1, "count": 10**400}],
                }
            }
        )
        self.assertNotIn("total", cleaned["bug_bank"])
        self.assertNotIn("coverage", cleaned["bug_bank"])
        self.assertEqual(cleaned["bug_bank"]["by_category"], {"fine": 1})
        # The wave entry survives with its sane fields only.
        self.assertEqual(cleaned["bug_bank"]["waves"], [{"wave": 1}])
        # Integers within the sane bound still pass.
        cleaned = freeze.sanitize_bank_stats(
            {"bug_bank": {"total": freeze.MAX_NUMBER_MAGNITUDE}}
        )
        self.assertEqual(cleaned["bug_bank"]["total"], freeze.MAX_NUMBER_MAGNITUDE)

    def test_updated_at_kept_only_when_iso_timestamp(self):
        cleaned = freeze.sanitize_bank_stats(
            {"bug_bank": {"updated_at": "2024-01-01T00:00:00Z"}}
        )
        self.assertEqual(cleaned["bug_bank"]["updated_at"], "2024-01-01T00:00:00Z")
        cleaned = freeze.sanitize_bank_stats(
            {"outcome_bank": {"updated_at": "2024-01-01T00:00:00Z"}}
        )
        self.assertEqual(cleaned["outcome_bank"]["updated_at"], "2024-01-01T00:00:00Z")
        cleaned = freeze.sanitize_bank_stats(
            {"bug_bank": {"updated_at": "arbitrary text from the payload"}}
        )
        self.assertEqual(cleaned["bug_bank"], {})
        cleaned = freeze.sanitize_bank_stats({"bug_bank": {"updated_at": 12345}})
        self.assertEqual(cleaned["bug_bank"], {})


class BankStatsInputTests(unittest.TestCase):
    """BOM handling, invalid UTF-8, timestamp retention, bounded reads."""

    def _write_bytes(self, data: bytes, suffix: str = ".json") -> str:
        directory = tempfile.mkdtemp(prefix="bank-stats-")
        path = os.path.join(directory, "stats" + suffix)
        with open(path, "wb") as handle:
            handle.write(data)
        return path

    def test_bom_prefixed_bank_stats_file_parses(self):
        with open(os.path.join(FIXTURES, "bank-stats.json"), "rb") as handle:
            raw = handle.read()
        cleaned = freeze.load_bank_stats_file(self._write_bytes(b"\xef\xbb\xbf" + raw))
        self.assertEqual(cleaned["bug_bank"]["total"], 12)
        self.assertEqual(cleaned["generated_at"], "2024-01-01T00:00:00Z")

    def test_invalid_utf8_bank_stats_file_raises_clean_valueerror(self):
        path = self._write_bytes(b'\xff\xfe{"bug_bank": {"total": 1}}')
        with self.assertRaises(ValueError) as ctx:
            freeze.load_bank_stats_file(path)
        self.assertIn("not valid UTF-8", str(ctx.exception))

    def test_non_finite_numbers_via_file_dropped(self):
        # json.load parses NaN/Infinity literals; they must not survive
        # into the freeze file (that would be invalid strict JSON).
        path = self._write_bytes(b'{"bug_bank": {"total": NaN, "coverage": Infinity}}')
        cleaned = freeze.load_bank_stats_file(path)
        self.assertNotIn("total", cleaned["bug_bank"])
        self.assertNotIn("coverage", cleaned["bug_bank"])

    def test_deeply_nested_bank_stats_file_clean_valueerror(self):
        directory = tempfile.mkdtemp(prefix="freeze-deep-")
        path = os.path.join(directory, "bank-stats.json")
        body = ('{"a": ' * 30000) + "1" + ("}" * 30000)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(body)
        with self.assertRaises(ValueError) as ctx:
            freeze.load_bank_stats_file(path)
        self.assertIn("not valid JSON", str(ctx.exception))
        self.assertNotIsInstance(ctx.exception, RecursionError)

    def test_digit_limit_bank_stats_file_clean_valueerror(self):
        directory = tempfile.mkdtemp(prefix="freeze-digit-")
        path = os.path.join(directory, "bank-stats.json")
        body = '{"bug_bank": {"total": ' + ("1" * 5000) + "}}"
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(body)
        with _pinned_int_max_str_digits():
            with self.assertRaises(ValueError) as ctx:
                freeze.load_bank_stats_file(path)
        self.assertIn("not valid JSON", str(ctx.exception))

    def test_deeply_nested_bank_stats_url_body_clean_valueerror(self):
        deep = ('{"a": ' * 30000) + "1" + ("}" * 30000)
        with _patch_stub_opener(_StubResponse(deep.encode("utf-8"))):
            with self.assertRaises(ValueError) as ctx:
                freeze.load_bank_stats_url("http://fixtures.invalid/bank-stats")
        self.assertIn("not valid JSON", str(ctx.exception))

    def test_digit_limit_bank_stats_url_body_clean_valueerror(self):
        body = '{"bug_bank": {"total": ' + ("1" * 5000) + "}}"
        with _patch_stub_opener(_StubResponse(body.encode("utf-8"))):
            with _pinned_int_max_str_digits():
                with self.assertRaises(ValueError) as ctx:
                    freeze.load_bank_stats_url("http://fixtures.invalid/bank-stats")
        self.assertIn("not valid JSON", str(ctx.exception))

    def test_generated_at_kept_only_when_iso_timestamp(self):
        cleaned = freeze.sanitize_bank_stats(
            {"generated_at": "2024-01-01T00:00:00Z", "bug_bank": {"total": 1}}
        )
        self.assertEqual(cleaned["generated_at"], "2024-01-01T00:00:00Z")
        cleaned = freeze.sanitize_bank_stats(
            {"generated_at": "arbitrary text from the payload"}
        )
        self.assertNotIn("generated_at", cleaned)
        cleaned = freeze.sanitize_bank_stats({"generated_at": 12345})
        self.assertNotIn("generated_at", cleaned)

    def test_string_coverage_dropped_numeric_kept(self):
        cleaned = freeze.sanitize_bank_stats({"bug_bank": {"coverage": "92%"}})
        self.assertNotIn("coverage", cleaned["bug_bank"])
        cleaned = freeze.sanitize_bank_stats({"bug_bank": {"coverage": 0.92}})
        self.assertEqual(cleaned["bug_bank"]["coverage"], 0.92)

    def test_load_bank_stats_url_reads_and_sanitizes(self):
        body = json.dumps(
            {"generated_at": "2024-01-01T00:00:00Z", "bug_bank": {"total": 5}}
        ).encode("utf-8")
        with _patch_stub_opener(_StubResponse(body)):
            cleaned = freeze.load_bank_stats_url("http://fixture.test/bank-stats")
        self.assertEqual(cleaned["bug_bank"]["total"], 5)

    def test_load_bank_stats_url_accepts_bom_body(self):
        body = b"\xef\xbb\xbf" + json.dumps({"bug_bank": {"total": 7}}).encode("utf-8")
        with _patch_stub_opener(_StubResponse(body)):
            cleaned = freeze.load_bank_stats_url("http://fixture.test/bank-stats")
        self.assertEqual(cleaned["bug_bank"]["total"], 7)

    def test_load_bank_stats_url_caps_read_at_one_mib(self):
        stub = _StubResponse(b"x" * (freeze.BANK_STATS_MAX_BYTES + 1))
        with _patch_stub_opener(stub):
            with self.assertRaises(ValueError) as ctx:
                freeze.load_bank_stats_url("http://fixture.test/bank-stats")
        self.assertIn("cap", str(ctx.exception))
        # The stub proves at most cap + 1 bytes were ever requested.
        self.assertEqual(stub.max_requested, freeze.BANK_STATS_MAX_BYTES + 1)

    def test_http_protocol_error_while_reading_body_is_clean_valueerror(self):
        # http.client protocol failures raised while reading the
        # bank-stats response body (a truncated response, for example)
        # surface as the same clean single-line fetch ValueError as
        # every other fetch failure, never as a raw traceback.
        class _TruncatedResponse(_StubResponse):
            def read(self, size: int = -1) -> bytes:
                self.max_requested = max(self.max_requested, size)
                raise http.client.IncompleteRead(b"truncated body")

        with _patch_stub_opener(_TruncatedResponse(b"partial")):
            with self.assertRaises(ValueError) as ctx:
                freeze.load_bank_stats_url("http://fixture.test/bank-stats")
        message = str(ctx.exception)
        self.assertIn("bank stats fetch failed", message)
        self.assertIn("HTTP protocol error", message)
        self.assertIn("IncompleteRead", message)
        self.assertNotIn("\n", message)

    def test_http_protocol_error_while_opening_is_clean_valueerror(self):
        # The same translation covers protocol failures raised while
        # opening the request (a garbled status line, for example).
        opener = mock.Mock()
        opener.open.side_effect = http.client.BadStatusLine("garbled status")
        with mock.patch.object(freeze, "_bank_stats_opener", return_value=opener):
            with self.assertRaises(ValueError) as ctx:
                freeze.load_bank_stats_url("http://fixture.test/bank-stats")
        message = str(ctx.exception)
        self.assertIn("bank stats fetch failed", message)
        self.assertIn("HTTP protocol error", message)
        self.assertIn("garbled status", message)
        self.assertNotIn("\n", message)

    def test_url_error_while_opening_is_clean_valueerror(self):
        # A URL-level failure raised while opening (DNS failure,
        # connection refused) surfaces as the same clean single-line
        # fetch ValueError, never as a raw URLError traceback.
        opener = mock.Mock()
        opener.open.side_effect = urllib.error.URLError("name resolution failed")
        with mock.patch.object(freeze, "_bank_stats_opener", return_value=opener):
            with self.assertRaises(ValueError) as ctx:
                freeze.load_bank_stats_url("http://fixture.test/bank-stats")
        message = str(ctx.exception)
        self.assertIn("bank stats fetch failed", message)
        self.assertIn("URL error", message)
        self.assertIn("name resolution failed", message)
        self.assertNotIn("\n", message)

    def test_url_error_with_timeout_reason_is_clean_valueerror(self):
        # urllib wraps socket timeouts in a URLError whose reason is
        # the timeout itself; that transport-level timeout must be
        # translated just like every other URLError.
        opener = mock.Mock()
        opener.open.side_effect = urllib.error.URLError(socket.timeout("timed out"))
        with mock.patch.object(freeze, "_bank_stats_opener", return_value=opener):
            with self.assertRaises(ValueError) as ctx:
                freeze.load_bank_stats_url("http://fixture.test/bank-stats")
        message = str(ctx.exception)
        self.assertIn("bank stats fetch failed", message)
        self.assertIn("URL error", message)
        self.assertIn("timed out", message)
        self.assertNotIn("\n", message)

    def test_timeout_error_while_reading_body_is_clean_valueerror(self):
        # A raw TimeoutError raised while reading the bank-stats
        # response body (a socket timeout that bypasses urllib's own
        # wrapping) also surfaces as the clean fetch ValueError.
        class _TimingOutResponse(_StubResponse):
            def read(self, size: int = -1) -> bytes:
                self.max_requested = max(self.max_requested, size)
                raise TimeoutError("read timed out")

        with _patch_stub_opener(_TimingOutResponse(b"partial")):
            with self.assertRaises(ValueError) as ctx:
                freeze.load_bank_stats_url("http://fixture.test/bank-stats")
        message = str(ctx.exception)
        self.assertIn("bank stats fetch failed", message)
        self.assertIn("network error", message)
        self.assertIn("read timed out", message)
        self.assertNotIn("\n", message)

    def test_load_bank_stats_url_rejects_bad_timeout(self):
        for bad in (-1.0, 0.0, float("nan"), float("inf")):
            with self.assertRaises(ValueError):
                freeze.load_bank_stats_url("http://fixture.test/bank-stats", bad)

    def test_load_bank_stats_url_rejects_non_http_scheme(self):
        # Only http and https may be fetched: a ``file:`` URL (or any
        # other scheme, or a scheme-less path) must be rejected with a
        # clean error before any request is made.
        for url in (
            "file:///etc/passwd",
            "ftp://fixture.test/bank-stats",
            "gopher://fixture.test/x",
            "/local/path/bank-stats.json",
            "fixture.test/bank-stats",
            "",
        ):
            opener = mock.Mock()
            with mock.patch.object(freeze, "_bank_stats_opener", return_value=opener):
                with self.assertRaises(ValueError) as ctx:
                    freeze.load_bank_stats_url(url)
                message = str(ctx.exception)
                self.assertIn("http", message)
                self.assertIn("https", message)
                opener.open.assert_not_called()

    def test_load_bank_stats_url_accepts_http_and_https_only(self):
        body = json.dumps({"bug_bank": {"total": 3}}).encode("utf-8")
        for url in (
            "http://fixture.test/bank-stats",
            "https://fixture.test/bank-stats",
            "HTTP://fixture.test/bank-stats",
        ):
            with _patch_stub_opener(_StubResponse(body)):
                cleaned = freeze.load_bank_stats_url(url)
            self.assertEqual(cleaned["bug_bank"]["total"], 3)


class _StubResponse:
    """Minimal urllib response stub that records the largest read size."""

    def __init__(self, body: bytes):
        self._body = body
        self.max_requested = -1

    def read(self, size: int = -1) -> bytes:
        self.max_requested = max(self.max_requested, size)
        return self._body[:size] if size >= 0 else self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _StubOpener:
    """Minimal opener stub: open() returns one canned response."""

    def __init__(self, response):
        self.response = response
        self.opened = []

    def open(self, url, timeout=None):
        self.opened.append((url, timeout))
        return self.response


def _patch_stub_opener(response):
    """Patch the bank-stats opener factory with a canned response."""
    return mock.patch.object(
        freeze, "_bank_stats_opener", return_value=_StubOpener(response)
    )


class _FakeHTTPResponse:
    """Minimal HTTP response for opener-level redirect tests."""

    def __init__(self, status, headers, body):
        self.code = status
        self.msg = ""
        self.headers = email.message.Message()
        for key, value in headers:
            self.headers[key] = value
        self._body = body
        self.max_requested = -1

    def read(self, size: int = -1) -> bytes:
        self.max_requested = max(self.max_requested, size)
        return self._body[:size] if size >= 0 else self._body

    def info(self):
        return self.headers

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _StubTransportHandler(urllib.request.BaseHandler):
    """Serves canned responses per URL without any network access.

    Installed in the real opener ahead of the default HTTP handler, so
    the opener's redirect machinery — including the bank-stats
    redirect handler — runs exactly as in production, against stubbed
    responses.
    """

    handler_order = 400

    def __init__(self, responses):
        # url -> (status, [(header, value)], body)
        self.responses = responses
        self.requested = []
        self.served = []

    def http_open(self, req):
        self.requested.append(req.full_url)
        status, headers, body = self.responses[req.full_url]
        response = _FakeHTTPResponse(status, headers, body)
        self.served.append(response)
        return response

    https_open = http_open


class BankStatsRedirectTests(unittest.TestCase):
    """Redirects: http/https targets only, bounded count, capped bodies.

    The transport is stubbed at the opener level (see
    ``_StubTransportHandler``): the real opener drives the real
    redirect handler against canned responses, so the scheme
    validation, the redirect-count cap, and the body-size cap are all
    exercised exactly as in production, with no network access.
    """

    def _stubbed_fetch(self, responses):
        opener = freeze._bank_stats_opener()
        self.transport = _StubTransportHandler(responses)
        opener.add_handler(self.transport)
        return mock.patch.object(freeze, "_bank_stats_opener", return_value=opener)

    def test_follows_http_redirect_chain(self):
        body = json.dumps({"bug_bank": {"total": 9}}).encode("utf-8")
        responses = {
            "http://origin.test/bank-stats": (
                302,
                [("Location", "http://hop.test/next")],
                b"redirecting",
            ),
            "http://hop.test/next": (
                302,
                [("Location", "https://final.test/stats")],
                b"",
            ),
            "https://final.test/stats": (200, [], body),
        }
        with self._stubbed_fetch(responses):
            cleaned = freeze.load_bank_stats_url("http://origin.test/bank-stats")
        self.assertEqual(cleaned["bug_bank"]["total"], 9)
        self.assertEqual(
            self.transport.requested,
            [
                "http://origin.test/bank-stats",
                "http://hop.test/next",
                "https://final.test/stats",
            ],
        )
        # Every intermediate body was drained under the hard cap.
        for response in self.transport.served:
            self.assertLessEqual(
                response.max_requested, freeze.BANK_STATS_MAX_BYTES + 1
            )

    def test_rejects_redirect_to_file_scheme(self):
        # An https/http URL redirecting to file: must be refused, and
        # the file URL must never be fetched.
        responses = {
            "http://origin.test/bank-stats": (
                302,
                [("Location", "file:///etc/passwd")],
                b"",
            )
        }
        with self._stubbed_fetch(responses):
            with self.assertRaises(ValueError) as ctx:
                freeze.load_bank_stats_url("http://origin.test/bank-stats")
        message = str(ctx.exception)
        self.assertIn("http", message)
        self.assertIn("https", message)
        self.assertIn("redirect target scheme", message)
        self.assertEqual(self.transport.requested, ["http://origin.test/bank-stats"])

    def test_rejects_redirect_to_ftp_scheme(self):
        # The default urllib handler tolerates ftp: redirect targets;
        # the bank-stats handler must not.
        responses = {
            "http://origin.test/bank-stats": (
                302,
                [("Location", "ftp://fixture.test/bank-stats")],
                b"",
            )
        }
        with self._stubbed_fetch(responses):
            with self.assertRaises(ValueError) as ctx:
                freeze.load_bank_stats_url("http://origin.test/bank-stats")
        self.assertIn("http or https", str(ctx.exception))
        self.assertEqual(self.transport.requested, ["http://origin.test/bank-stats"])

    def test_redirect_body_read_under_cap(self):
        # An intermediate redirect body larger than the cap is a clean
        # error: at most cap + 1 bytes are ever requested from it, and
        # the redirect is never followed.
        responses = {
            "http://origin.test/bank-stats": (
                302,
                [("Location", "http://hop.test/next")],
                b"x" * (freeze.BANK_STATS_MAX_BYTES + 1),
            ),
            "http://hop.test/next": (200, [], b"{}"),
        }
        with self._stubbed_fetch(responses):
            with self.assertRaises(ValueError) as ctx:
                freeze.load_bank_stats_url("http://origin.test/bank-stats")
        self.assertIn("cap", str(ctx.exception))
        self.assertEqual(
            self.transport.served[0].max_requested, freeze.BANK_STATS_MAX_BYTES + 1
        )
        self.assertEqual(self.transport.requested, ["http://origin.test/bank-stats"])

    def test_redirect_chain_count_is_capped(self):
        # A redirect chain longer than BANK_STATS_MAX_REDIRECTS is a
        # clean error: the fetch stops at the cap instead of following
        # the whole chain.
        responses = {}
        current = "http://origin.test/bank-stats"
        for i in range(10):
            target = f"http://hop{i}.test/x"
            responses[current] = (302, [("Location", target)], b"")
            current = target
        responses[current] = (200, [], b"{}")
        with self._stubbed_fetch(responses):
            with self.assertRaises(ValueError) as ctx:
                freeze.load_bank_stats_url("http://origin.test/bank-stats")
        message = str(ctx.exception)
        self.assertIn("bank stats fetch failed", message)
        self.assertNotIn("\n", message)
        self.assertIn("302", message)
        self.assertLessEqual(
            len(self.transport.requested), freeze.BANK_STATS_MAX_REDIRECTS + 1
        )

    def test_redirect_chain_of_exactly_the_limit_succeeds(self):
        # The limit is on total hops: a chain of exactly
        # BANK_STATS_MAX_REDIRECTS hops is legitimate and must succeed.
        responses = {}
        current = "http://origin.test/bank-stats"
        for i in range(freeze.BANK_STATS_MAX_REDIRECTS):
            target = f"http://hop{i}.test/x"
            responses[current] = (302, [("Location", target)], b"")
            current = target
        body = json.dumps({"bug_bank": {"total": 9}}).encode("utf-8")
        responses[current] = (200, [], body)
        with self._stubbed_fetch(responses):
            cleaned = freeze.load_bank_stats_url("http://origin.test/bank-stats")
        self.assertEqual(cleaned["bug_bank"]["total"], 9)
        self.assertEqual(
            len(self.transport.requested), freeze.BANK_STATS_MAX_REDIRECTS + 1
        )

    def test_alternating_redirect_cycle_rejected_at_total_hop_limit(self):
        # urllib's loop detection bounds per-URL repeats and the
        # number of distinct visited URLs separately, so an
        # alternating A-B-A cycle would otherwise be followed up to
        # twice the cap (ten hops at five). The total-hop count must
        # reject the chain after five hops regardless of the targets'
        # identity.
        responses = {
            "http://origin.test/bank-stats": (
                302,
                [("Location", "http://a.test/x")],
                b"",
            ),
            "http://a.test/x": (
                302,
                [("Location", "http://b.test/y")],
                b"",
            ),
            "http://b.test/y": (
                302,
                [("Location", "http://a.test/x")],
                b"",
            ),
        }
        with self._stubbed_fetch(responses):
            with self.assertRaises(ValueError) as ctx:
                freeze.load_bank_stats_url("http://origin.test/bank-stats")
        message = str(ctx.exception)
        self.assertIn("bank stats fetch failed", message)
        self.assertIn("redirect hops", message)
        self.assertNotIn("\n", message)
        # The origin plus the five allowed hops were fetched — the
        # cycle was abandoned at the cap, never followed further.
        self.assertEqual(
            len(self.transport.requested), freeze.BANK_STATS_MAX_REDIRECTS + 1
        )
        self.assertEqual(
            self.transport.requested[0], "http://origin.test/bank-stats"
        )
        # The counter is total per chain, not per URL: every hop after
        # the first repeats a URL, yet the chain still stops at the
        # cap rather than running on per-URL repeat budgets.
        self.assertEqual(
            len(set(self.transport.requested)),
            3,  # origin plus the two cycle URLs
        )


class EnvFlagSafetyTests(unittest.TestCase):
    """Env flag values must never appear in freeze output."""

    def test_secret_value_never_appears(self):
        # Hermetic regardless of the inherited environment: build an
        # explicit env so VERIFORGE_FLAG_ABSENT is provably absent and
        # VERIFORGE_FLAG_PRESENT is provably set.
        env = {
            k: v
            for k, v in os.environ.items()
            if k not in (SECRET_ENV_NAME, "VERIFORGE_FLAG_PRESENT", "VERIFORGE_FLAG_ABSENT")
        }
        env[SECRET_ENV_NAME] = SECRET_ENV_VALUE
        env["VERIFORGE_FLAG_PRESENT"] = "on"
        with mock.patch.dict(os.environ, env, clear=True):
            doc = freeze.build_freeze(
                "fixture-model",
                repo_path=_make_git_repo(),
                extra_flags=["VERIFORGE_FLAG_PRESENT", "VERIFORGE_FLAG_ABSENT"],
            )
        rendered = freeze.render_freeze(doc)
        self.assertNotIn(SECRET_ENV_VALUE, rendered)
        self.assertIn('"VERIFORGE_TEST_SECRET": "set"', rendered)
        self.assertEqual(doc["env_flags"]["VERIFORGE_FLAG_PRESENT"], "set")
        self.assertEqual(doc["env_flags"]["VERIFORGE_FLAG_ABSENT"], "unset")

    def test_model_comes_from_argument_only(self):
        # patch.dict restores (or removes) VERIFORGE_MODEL afterwards.
        with mock.patch.dict(os.environ, {"VERIFORGE_MODEL": "env-model-must-be-ignored"}):
            doc = freeze.build_freeze("cli-model", repo_path=_make_git_repo())
        self.assertEqual(doc["model"], "cli-model")


class GitStateTests(unittest.TestCase):
    """Dirty/clean handling against a throwaway git repository."""

    def test_clean_then_dirty_repo(self):
        repo = _make_git_repo()
        state = freeze.capture_git_state(repo)
        self.assertFalse(state["dirty"])
        self.assertEqual(state["changed_path_count"], 0)
        self.assertRegex(state["commit"], r"^[0-9a-f]{40}$")
        self.assertTrue(state["branch"])
        with open(os.path.join(repo, "new-file.txt"), "w", encoding="utf-8") as handle:
            handle.write("untracked\n")
        state = freeze.capture_git_state(repo)
        self.assertTrue(state["dirty"])
        self.assertEqual(state["changed_path_count"], 1)
        # Only counts are captured, never changed file names or contents.
        self.assertNotIn("new-file.txt", json.dumps(state))

    def test_git_failure_raises(self):
        empty = tempfile.mkdtemp(prefix="not-a-repo-")
        with self.assertRaises(RuntimeError):
            freeze.capture_git_state(empty)

    def test_git_failure_stderr_is_single_line(self):
        # git stderr can quote repository-controlled names (a hostile
        # branch name); the error message must stay single-line.
        hostile = "fatal: branch 'evil\nFAKE: ok' not found\x00"
        proc = subprocess.CompletedProcess(
            args=[], returncode=128, stdout="", stderr=hostile
        )
        with mock.patch.object(freeze.subprocess, "run", return_value=proc):
            with self.assertRaises(RuntimeError) as ctx:
                freeze.capture_git_state(_make_git_repo())
        message = str(ctx.exception)
        self.assertNotIn("\n", message)
        self.assertNotIn("\x00", message)
        self.assertIn("\\u000A", message)
        self.assertIn("\\u0000", message)

    def test_head_moving_mid_capture_retries_to_one_state(self):
        # A concurrent commit lands between the status observation
        # and the closing HEAD read; the capture detects the moved
        # HEAD and retries, returning a snapshot of the new state
        # (new commit with the status observed on that same state),
        # never a mixture of the two.
        repo = _make_git_repo()
        runner = _HeadMovingGitRunner(moves=1)
        with mock.patch.object(freeze.subprocess, "run", side_effect=runner):
            state = freeze.capture_git_state(repo)
        self.assertEqual(state["commit"], _HeadMovingGitRunner.SECOND_COMMIT)
        self.assertEqual(state["branch"], "main")
        self.assertFalse(state["dirty"])
        self.assertEqual(state["changed_path_count"], 0)
        # The first attempt saw the mismatch (2 HEAD reads) and the
        # retry saw a stable HEAD through its final re-read (3 more).
        self.assertEqual(runner.head_reads, 5)

    def test_never_stable_head_fails_instead_of_mixing_states(self):
        # HEAD keeps moving on every attempt: the capture fails with
        # a clean error instead of freezing a mixture of two states.
        repo = _make_git_repo()
        runner = _HeadMovingGitRunner(moves=freeze.GIT_STATE_MAX_ATTEMPTS + 5)
        with mock.patch.object(freeze.subprocess, "run", side_effect=runner):
            with self.assertRaises(RuntimeError) as ctx:
                freeze.capture_git_state(repo)
        self.assertIn("HEAD, branch, or worktree dirty state moved", str(ctx.exception))
        # Exactly GIT_STATE_MAX_ATTEMPTS captures were attempted, two
        # HEAD reads each.
        self.assertEqual(
            runner.head_reads, 2 * freeze.GIT_STATE_MAX_ATTEMPTS
        )

    def test_branch_switch_mid_capture_retries_to_one_state(self):
        # A checkout to another branch pointing at the same commit
        # used to slip past the HEAD-only consistency check: the
        # branch name is now compared before/after as well, so the
        # capture retries and returns the post-switch branch with the
        # status observed on that same state, never a mixture.
        repo = _make_git_repo()
        runner = _BranchSwitchingGitRunner(switches=1)
        with mock.patch.object(freeze.subprocess, "run", side_effect=runner):
            state = freeze.capture_git_state(repo)
        self.assertEqual(state["branch"], "feature")
        self.assertEqual(state["commit"], _BranchSwitchingGitRunner.COMMIT)
        self.assertFalse(state["dirty"])
        self.assertEqual(state["changed_path_count"], 0)
        # The first attempt saw the mismatch (2 branch reads) and the
        # retry saw a stable branch through its final re-read (3
        # more).
        self.assertEqual(runner.branch_reads, 5)

    def test_never_stable_branch_fails_instead_of_mixing_states(self):
        # The branch keeps switching on every attempt (HEAD never
        # moves): the capture fails with a clean error instead of
        # freezing a snapshot labelled with a stale branch.
        repo = _make_git_repo()
        runner = _BranchSwitchingGitRunner(switches=freeze.GIT_STATE_MAX_ATTEMPTS + 5)
        with mock.patch.object(freeze.subprocess, "run", side_effect=runner):
            with self.assertRaises(RuntimeError) as ctx:
                freeze.capture_git_state(repo)
        self.assertIn("HEAD, branch, or worktree dirty state moved", str(ctx.exception))
        self.assertEqual(
            runner.branch_reads, 2 * freeze.GIT_STATE_MAX_ATTEMPTS
        )

    def test_worktree_changed_and_reverted_mid_capture_retries(self):
        # The worktree changed and changed back between the status
        # observation and the closing reads: HEAD and the branch are
        # stable, so the endpoint check alone recorded the stale
        # first observation (a clean snapshot over a worktree that
        # ended the capture dirty, or the reverse); the closing
        # re-observation detects the mismatch and retries to a
        # snapshot that matches the state the capture ended on.
        repo = _make_git_repo()
        runner = _WorktreeFlippingGitRunner(flips=1)
        with mock.patch.object(freeze.subprocess, "run", side_effect=runner):
            state = freeze.capture_git_state(repo)
        self.assertEqual(state["branch"], "main")
        self.assertEqual(state["commit"], _WorktreeFlippingGitRunner.COMMIT)
        self.assertFalse(state["dirty"])
        self.assertEqual(state["changed_path_count"], 0)
        # The first attempt saw the flip (2 status reads) and the
        # retry saw a stable worktree (2 more).
        self.assertEqual(runner.status_reads, 4)

    def test_never_stable_worktree_fails_instead_of_mixing_states(self):
        # The worktree keeps flipping on every attempt (HEAD and the
        # branch never move): the capture fails with a clean error
        # instead of freezing a stale dirty observation.
        repo = _make_git_repo()
        runner = _WorktreeFlippingGitRunner(flips=freeze.GIT_STATE_MAX_ATTEMPTS + 5)
        with mock.patch.object(freeze.subprocess, "run", side_effect=runner):
            with self.assertRaises(RuntimeError) as ctx:
                freeze.capture_git_state(repo)
        self.assertIn("worktree dirty state moved", str(ctx.exception))
        self.assertEqual(
            runner.status_reads, 2 * freeze.GIT_STATE_MAX_ATTEMPTS
        )

    def test_commit_landing_during_closing_status_read_detected(self):
        # A commit landing during the closing status read used to be
        # missed: HEAD and the branch were not re-read after it, so
        # the snapshot named the pre-landing commit over the new
        # state. The capture sequence now closes with a final HEAD and
        # branch read compared against the recorded values; the
        # mismatch triggers a retry and the returned snapshot names
        # the commit the capture ended on.
        repo = _make_git_repo()
        runner = _ClosingCommitGitRunner(moves=1)
        with mock.patch.object(freeze.subprocess, "run", side_effect=runner):
            state = freeze.capture_git_state(repo)
        self.assertEqual(state["commit"], _ClosingCommitGitRunner.SECOND_COMMIT)
        self.assertEqual(state["branch"], "main")
        self.assertFalse(state["dirty"])
        self.assertEqual(state["changed_path_count"], 0)
        # The first attempt was rejected by the final re-read (2
        # status reads) and the retry captured the stable state (2
        # more).
        self.assertEqual(runner.status_reads, 4)

    def test_commit_landing_on_every_closing_status_read_fails(self):
        # The commit lands during the closing status read of every
        # attempt: the capture fails with a clean error instead of
        # freezing the pre-landing commit over the new state.
        repo = _make_git_repo()
        runner = _ClosingCommitGitRunner(moves=freeze.GIT_STATE_MAX_ATTEMPTS + 5)
        with mock.patch.object(freeze.subprocess, "run", side_effect=runner):
            with self.assertRaises(RuntimeError) as ctx:
                freeze.capture_git_state(repo)
        self.assertIn("HEAD, branch, or worktree dirty state moved", str(ctx.exception))
        self.assertEqual(
            runner.status_reads, 2 * freeze.GIT_STATE_MAX_ATTEMPTS
        )


class FreezeDocumentTests(unittest.TestCase):
    """Freeze document structure and the CLI freeze command."""

    def test_no_bank_stats_records_null_and_note(self):
        doc = freeze.build_freeze("fixture-model", repo_path=_make_git_repo())
        self.assertIsNone(doc["bank_stats"])
        self.assertIn("not captured", doc["bank_stats_note"])
        self.assertEqual(
            doc["pricing"],
            {
                "input_usd_per_mtok": 0.07,
                "cached_input_usd_per_mtok": 0.002,
                "output_usd_per_mtok": 0.35,
            },
        )

    def test_cli_freeze_end_to_end(self):
        repo = _make_git_repo()
        old = os.environ.get(SECRET_ENV_NAME)
        os.environ[SECRET_ENV_NAME] = SECRET_ENV_VALUE
        out_path = os.path.join(tempfile.mkdtemp(prefix="freeze-out-"), "freeze.json")
        try:
            code = cli.main(
                [
                    "freeze",
                    "--model",
                    "fixture-model",
                    "--git-repo",
                    repo,
                    "--bank-stats-file",
                    os.path.join(FIXTURES, "bank-stats.json"),
                    "--output",
                    out_path,
                ]
            )
        finally:
            if old is None:
                os.environ.pop(SECRET_ENV_NAME, None)
            else:
                os.environ[SECRET_ENV_NAME] = old
        self.assertEqual(code, 0)
        with open(out_path, encoding="utf-8") as handle:
            doc = json.load(handle)
        self.assertEqual(doc["model"], "fixture-model")
        self.assertNotIn(SECRET_ENV_VALUE, json.dumps(doc))
        self.assertEqual(doc["bank_stats"]["bug_bank"]["total"], 12)
        self.assertRegex(doc["commit"], r"^[0-9a-f]{40}$")

    def test_cli_freeze_bad_bank_stats_file_is_error(self):
        bad = os.path.join(tempfile.mkdtemp(prefix="freeze-bad-"), "bad.json")
        with open(bad, "w", encoding="utf-8") as handle:
            handle.write("{not json")
        stderr = io.StringIO()
        stdout = io.StringIO()
        with redirect_stderr(stderr), redirect_stdout(stdout):
            code = cli.main(
                [
                    "freeze",
                    "--model",
                    "m",
                    "--git-repo",
                    _make_git_repo(),
                    "--bank-stats-file",
                    bad,
                ]
            )
        self.assertEqual(code, 1)
        self.assertIn("error", stderr.getvalue())

    def test_cli_freeze_bad_bank_stats_url_scheme_is_error(self):
        # A --bank-stats-url outside http/https is rejected before any
        # fetch: no request is made and the run is a clean error.
        stderr = io.StringIO()
        stdout = io.StringIO()
        opener = mock.Mock()
        with mock.patch.object(freeze, "_bank_stats_opener", return_value=opener):
            with redirect_stderr(stderr), redirect_stdout(stdout):
                code = cli.main(
                    [
                        "freeze",
                        "--model",
                        "m",
                        "--git-repo",
                        _make_git_repo(),
                        "--bank-stats-url",
                        "file:///etc/passwd",
                    ]
                )
        self.assertEqual(code, 1)
        self.assertIn("http", stderr.getvalue())
        self.assertIn("https", stderr.getvalue())
        opener.open.assert_not_called()

    def test_cli_freeze_output_is_atomic(self):
        # The freeze output is written via a staged temp file plus one
        # rename: a failure never truncates a pre-existing freeze
        # file, and a successful run leaves no temp files behind.
        directory = tempfile.mkdtemp(prefix="freeze-atomic-")
        out_path = os.path.join(directory, "freeze.json")
        with open(out_path, "w", encoding="utf-8") as handle:
            handle.write("{\"sentinel\": true}")
        # Destination is a directory: the run fails and the
        # pre-existing freeze file is untouched.
        target = os.path.join(directory, "nested")
        os.mkdir(target)
        stderr, stdout = io.StringIO(), io.StringIO()
        with redirect_stderr(stderr), redirect_stdout(stdout):
            code = cli.main(
                [
                    "freeze",
                    "--model",
                    "fixture-model",
                    "--git-repo",
                    _make_git_repo(),
                    "--output",
                    target,
                ]
            )
        self.assertEqual(code, 1)
        self.assertIn("directory", stderr.getvalue())
        with open(out_path, encoding="utf-8") as handle:
            self.assertEqual(json.load(handle), {"sentinel": True})
        self.assertEqual(sorted(os.listdir(directory)), ["freeze.json", "nested"])
        # A successful run replaces the old file and leaves no temp
        # files behind.
        stderr, stdout = io.StringIO(), io.StringIO()
        with redirect_stderr(stderr), redirect_stdout(stdout):
            code = cli.main(
                [
                    "freeze",
                    "--model",
                    "fixture-model",
                    "--git-repo",
                    _make_git_repo(),
                    "--output",
                    out_path,
                ]
            )
        self.assertEqual(code, 0, stderr.getvalue())
        with open(out_path, encoding="utf-8") as handle:
            doc = json.load(handle)
        self.assertEqual(doc["model"], "fixture-model")
        self.assertEqual(sorted(os.listdir(directory)), ["freeze.json", "nested"])

    def test_cli_freeze_failed_output_write_preserves_file_bytes(self):
        # Regression: a failed `freeze --output` write (here a
        # simulated rename failure during the atomic replace) leaves a
        # pre-existing freeze file byte-for-byte intact, and no staged
        # temp file is left behind.
        directory = tempfile.mkdtemp(prefix="freeze-failrename-")
        out_path = os.path.join(directory, "freeze.json")
        sentinel = b'{"commit": "sentinel-keep-me"}\n\x00binary-safe payload'
        with open(out_path, "wb") as handle:
            handle.write(sentinel)

        def failing_replace(src, dst, *args, **kwargs):
            raise OSError("simulated freeze rename failure")

        stderr, stdout = io.StringIO(), io.StringIO()
        with mock.patch("os.replace", side_effect=failing_replace):
            with redirect_stderr(stderr), redirect_stdout(stdout):
                code = cli.main(
                    [
                        "freeze",
                        "--model",
                        "fixture-model",
                        "--git-repo",
                        _make_git_repo(),
                        "--output",
                        out_path,
                    ]
                )
        self.assertEqual(code, 1)
        self.assertIn("simulated freeze rename failure", stderr.getvalue())
        with open(out_path, "rb") as handle:
            self.assertEqual(handle.read(), sentinel)
        self.assertEqual(os.listdir(directory), ["freeze.json"])

    def test_cli_freeze_requires_model(self):
        stderr = io.StringIO()
        stdout = io.StringIO()
        with redirect_stderr(stderr), redirect_stdout(stdout):
            with self.assertRaises(SystemExit):
                cli.build_parser().parse_args(["freeze"])

    def test_cli_freeze_rejects_bad_bank_stats_timeout(self):
        repo = _make_git_repo()
        for bad in ("-1", "0", "nan", "inf"):
            stderr, stdout = io.StringIO(), io.StringIO()
            with redirect_stderr(stderr), redirect_stdout(stdout):
                code = cli.main(
                    [
                        "freeze",
                        "--model",
                        "fixture-model",
                        "--git-repo",
                        repo,
                        "--bank-stats-timeout",
                        bad,
                    ]
                )
            self.assertEqual(code, 1, bad)
            self.assertIn("--bank-stats-timeout", stderr.getvalue(), bad)

    def test_cli_freeze_empty_model_reported_before_bank_stats(self):
        # An empty --model must fail before any bank-stats file is
        # touched, so the missing bank-stats file is never mentioned.
        stderr, stdout = io.StringIO(), io.StringIO()
        with redirect_stderr(stderr), redirect_stdout(stdout):
            code = cli.main(
                [
                    "freeze",
                    "--model",
                    "",
                    "--git-repo",
                    _make_git_repo(),
                    "--bank-stats-file",
                    "/nonexistent/bank-stats.json",
                ]
            )
        self.assertEqual(code, 1)
        message = stderr.getvalue()
        self.assertIn("model must be provided", message)
        self.assertNotIn("/nonexistent/bank-stats.json", message)


if __name__ == "__main__":
    unittest.main()
