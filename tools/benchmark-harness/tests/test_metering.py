"""Tests for metering and usage parsing (synthetic lines only)."""

import json
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from bench_harness import metering  # noqa: E402


class MeteringParseTests(unittest.TestCase):
    """Platform metering lines are unpriced; per-plan counts are correct."""

    LINES = [
        '{"ts": "2024-01-01T00:00:00Z", "plan": "free", "input_chars": 100}',
        '{"ts": "2024-01-01T00:01:00Z", "plan": "free", "input_chars": 200,'
        ' "open_budget_hourly_remaining": 3, "open_budget_daily_remaining": 30}',
        '{"ts": "2024-01-01T00:02:00Z", "plan": "pro", "input_chars": 300}',
        "{not json at all",
        '{"plan": "free", "input_chars": -5}',
        '{"plan": "", "input_chars": 10}',
    ]

    def test_parse_counts_and_plans(self):
        parsed = metering.parse_metering_lines(self.LINES)
        self.assertEqual(len(parsed.records), 3)
        self.assertEqual(parsed.malformed_count, 3)
        plans = {}
        for record in parsed.records:
            plans[record.plan] = plans.get(record.plan, 0) + 1
        self.assertEqual(plans, {"free": 2, "pro": 1})
        # Unpriced by construction: records carry no cost attribute at all.
        self.assertFalse(hasattr(parsed.records[0], "cost_usd"))


class UsageLogParseTests(unittest.TestCase):
    """Usage log lines parse; malformed lines are counted, not fatal."""

    LINES = [
        "2024-01-01T00:00:00Z model usage: prompt_tokens=1000 completion_tokens=200"
        " total_tokens=1200 cached_tokens=0 reasoning_tokens=0 cost_usd=0.000000"
        " effort=medium structured=true",
        "model usage: prompt_tokens=500 completion_tokens=100 total_tokens=600"
        " cached_tokens=500 reasoning_tokens=0 cost_usd=0.000000 effort=low"
        " structured=false",
        "model usage: prompt_tokens=abc completion_tokens=10 total_tokens=20"
        " cached_tokens=0 reasoning_tokens=0 cost_usd=0.000000 effort=low"
        " structured=false",
        "totally unrelated log line",
    ]

    def test_parse_and_clamp(self):
        parsed = metering.parse_usage_log_lines(self.LINES)
        self.assertEqual(len(parsed.records), 2)
        self.assertEqual(parsed.malformed_count, 2)
        first, second = parsed.records
        self.assertEqual(first.kind, "unknown")
        self.assertIsNone(first.duration_ms)
        self.assertAlmostEqual(first.cost_usd, 0.000140, places=12)
        # cached_tokens=500 > prompt_tokens=500 is equal, no clamp needed;
        # the second record is fully cached: 500*0.002 + 100*0.35 = 36 micro-USD.
        self.assertEqual(second.cached_tokens, 500)
        self.assertAlmostEqual(second.cost_usd, 0.000036, places=12)

    def test_clamp_when_cached_exceeds_prompt(self):
        lines = [
            "model usage: prompt_tokens=100 completion_tokens=10 total_tokens=110"
            " cached_tokens=400 reasoning_tokens=0 cost_usd=0.000000 effort=low"
            " structured=false"
        ]
        parsed = metering.parse_usage_log_lines(lines)
        self.assertEqual(parsed.clamped_count, 1)
        self.assertEqual(parsed.records[0].cached_tokens, 100)


class UsageJsonlParseTests(unittest.TestCase):
    """Normalized usage JSONL: kinds, negative tokens, clamp, durations."""

    def test_valid_records(self):
        lines = [
            '{"kind": "pr_review", "prompt_tokens": 1200, "cached_tokens": 400,'
            ' "completion_tokens": 300, "duration_ms": 2500, "ts": "2024-01-01T00:00:00Z"}',
            '{"kind": "audit", "prompt_tokens": 800, "cached_tokens": 0,'
            ' "completion_tokens": 200, "duration_ms": 900}',
        ]
        parsed = metering.parse_usage_jsonl_lines(lines)
        self.assertEqual(len(parsed.records), 2)
        self.assertEqual(parsed.malformed_count, 0)
        # (800 * 0.07 + 200 * 0.35) / 1e6 = 126 micro-USD for the audit record.
        self.assertAlmostEqual(parsed.records[1].cost_usd, 0.000126, places=12)

    def test_negative_tokens_invalid_and_counted(self):
        lines = [
            '{"kind": "poc", "prompt_tokens": -10, "cached_tokens": 0,'
            ' "completion_tokens": 5, "duration_ms": 10}',
        ]
        parsed = metering.parse_usage_jsonl_lines(lines)
        self.assertEqual(len(parsed.records), 0)
        self.assertEqual(parsed.malformed_count, 1)

    def test_bad_kind_skipped(self):
        lines = [
            '{"kind": "smoke_test", "prompt_tokens": 10, "cached_tokens": 0,'
            ' "completion_tokens": 5, "duration_ms": 10}',
        ]
        parsed = metering.parse_usage_jsonl_lines(lines)
        self.assertEqual(len(parsed.records), 0)
        self.assertEqual(parsed.malformed_count, 1)

    def test_clamped_cached_warning(self):
        lines = [
            '{"kind": "pr_review", "prompt_tokens": 100, "cached_tokens": 900,'
            ' "completion_tokens": 5, "duration_ms": 10}',
        ]
        parsed = metering.parse_usage_jsonl_lines(lines)
        self.assertEqual(parsed.clamped_count, 1)
        self.assertEqual(parsed.records[0].cached_tokens, 100)

    def test_negative_duration_invalid(self):
        lines = [
            '{"kind": "pr_review", "prompt_tokens": 10, "cached_tokens": 0,'
            ' "completion_tokens": 5, "duration_ms": -1}',
        ]
        parsed = metering.parse_usage_jsonl_lines(lines)
        self.assertEqual(len(parsed.records), 0)
        self.assertEqual(parsed.malformed_count, 1)

    def test_non_finite_duration_invalid(self):
        # json.loads accepts NaN/Infinity literals; the parser must not.
        lines = [
            '{"kind": "pr_review", "prompt_tokens": 10, "cached_tokens": 0,'
            ' "completion_tokens": 5, "duration_ms": NaN}',
            '{"kind": "pr_review", "prompt_tokens": 10, "cached_tokens": 0,'
            ' "completion_tokens": 5, "duration_ms": Infinity}',
            '{"kind": "pr_review", "prompt_tokens": 10, "cached_tokens": 0,'
            ' "completion_tokens": 5, "duration_ms": -Infinity}',
        ]
        parsed = metering.parse_usage_jsonl_lines(lines)
        self.assertEqual(len(parsed.records), 0)
        self.assertEqual(parsed.malformed_count, 3)

    def test_unconvertible_duration_invalid(self):
        lines = [
            '{"kind": "pr_review", "prompt_tokens": 10, "cached_tokens": 0,'
            ' "completion_tokens": 5, "duration_ms": "fast"}',
            '{"kind": "pr_review", "prompt_tokens": 10, "cached_tokens": 0,'
            ' "completion_tokens": 5, "duration_ms": true}',
        ]
        parsed = metering.parse_usage_jsonl_lines(lines)
        self.assertEqual(len(parsed.records), 0)
        self.assertEqual(parsed.malformed_count, 2)

    def test_malformed_json_counted(self):
        parsed = metering.parse_usage_jsonl_lines(["{broken"])
        self.assertEqual(parsed.malformed_count, 1)


class ReviewIdParseTests(unittest.TestCase):
    """Optional review_id: valid ids kept, invalid records malformed."""

    def test_review_id_kept_and_absent_defaults_to_none(self):
        lines = [
            '{"kind": "pr_review", "prompt_tokens": 100, "cached_tokens": 0,'
            ' "completion_tokens": 10, "duration_ms": 5, "review_id": "rev-1"}',
            '{"kind": "pr_review", "prompt_tokens": 100, "cached_tokens": 0,'
            ' "completion_tokens": 10, "duration_ms": 5}',
        ]
        parsed = metering.parse_usage_jsonl_lines(lines)
        self.assertEqual(parsed.malformed_count, 0)
        self.assertEqual(parsed.records[0].review_id, "rev-1")
        self.assertIsNone(parsed.records[1].review_id)

    def test_invalid_review_id_malformed(self):
        for bad in ("", 5, True, []):
            lines = [
                '{"kind": "pr_review", "prompt_tokens": 100, "cached_tokens": 0,'
                ' "completion_tokens": 10, "review_id": ' + json.dumps(bad) + "}"
            ]
            parsed = metering.parse_usage_jsonl_lines(lines)
            self.assertEqual(len(parsed.records), 0, bad)
            self.assertEqual(parsed.malformed_count, 1, bad)


class OversizedIntegerTests(unittest.TestCase):
    """JSON integers beyond float range count as malformed, never crash."""

    HUGE = 10**400

    def _usage_line(self, **overrides):
        record = {
            "kind": "pr_review",
            "prompt_tokens": 100,
            "cached_tokens": 0,
            "completion_tokens": 10,
            "duration_ms": 5,
        }
        record.update(overrides)
        return json.dumps(record)

    def test_huge_token_counts_malformed(self):
        for field in ("prompt_tokens", "cached_tokens", "completion_tokens"):
            parsed = metering.parse_usage_jsonl_lines(
                [self._usage_line(**{field: self.HUGE})]
            )
            self.assertEqual(len(parsed.records), 0, field)
            self.assertEqual(parsed.malformed_count, 1, field)

    def test_huge_duration_malformed(self):
        parsed = metering.parse_usage_jsonl_lines(
            [self._usage_line(duration_ms=self.HUGE)]
        )
        self.assertEqual(len(parsed.records), 0)
        self.assertEqual(parsed.malformed_count, 1)

    def test_huge_usage_log_tokens_malformed(self):
        digits = "1" * 400
        lines = [
            f"model usage: prompt_tokens={digits} completion_tokens=10"
            f" total_tokens=20 cached_tokens=0 reasoning_tokens=0"
            f" cost_usd=0.000000 effort=low structured=false"
        ]
        parsed = metering.parse_usage_log_lines(lines)
        self.assertEqual(len(parsed.records), 0)
        self.assertEqual(parsed.malformed_count, 1)

    def test_huge_input_chars_malformed(self):
        lines = [json.dumps({"plan": "free", "input_chars": self.HUGE})]
        parsed = metering.parse_metering_lines(lines)
        self.assertEqual(len(parsed.records), 0)
        self.assertEqual(parsed.malformed_count, 1)

    def test_magnitude_boundary_accepted(self):
        # Exactly at the cap is still a valid record.
        parsed = metering.parse_usage_jsonl_lines(
            [self._usage_line(prompt_tokens=metering.MAX_MAGNITUDE)]
        )
        self.assertEqual(parsed.malformed_count, 0)
        self.assertEqual(parsed.records[0].prompt_tokens, metering.MAX_MAGNITUDE)


class HugeDigitIntegerTests(unittest.TestCase):
    """JSON integers beyond the interpreter digit limit (plain
    ValueError, not JSONDecodeError) count as malformed, never crash."""

    # Well beyond the ~4300-digit limit where int(str) raises.
    FIVE_THOUSAND_DIGITS = "9" * 5000

    def test_huge_integer_in_metering_line_malformed(self):
        lines = [
            '{"plan": "free", "input_chars": ' + self.FIVE_THOUSAND_DIGITS + "}"
        ]
        parsed = metering.parse_metering_lines(lines)
        self.assertEqual(len(parsed.records), 0)
        self.assertEqual(parsed.malformed_count, 1)

    def test_huge_integer_in_usage_jsonl_line_malformed(self):
        lines = [
            '{"kind": "pr_review", "prompt_tokens": '
            + self.FIVE_THOUSAND_DIGITS
            + ', "cached_tokens": 0, "completion_tokens": 10}'
        ]
        parsed = metering.parse_usage_jsonl_lines(lines)
        self.assertEqual(len(parsed.records), 0)
        self.assertEqual(parsed.malformed_count, 1)

    def test_huge_digit_run_in_usage_log_malformed(self):
        # The token digit runs are bounded in the pattern itself, so a
        # huge digit string never reaches int() conversion.
        digits = "9" * 5000
        lines = [
            f"model usage: prompt_tokens={digits} completion_tokens=10"
            f" total_tokens=20 cached_tokens=0 reasoning_tokens=0"
            f" cost_usd=0.000000 effort=low structured=false"
        ]
        parsed = metering.parse_usage_log_lines(lines)
        self.assertEqual(len(parsed.records), 0)
        self.assertEqual(parsed.malformed_count, 1)

    def test_usage_log_digit_bound_still_accepts_valid_lines(self):
        # 13 digits can still express anything up to MAX_MAGNITUDE.
        tokens = metering.MAX_MAGNITUDE
        lines = [
            f"model usage: prompt_tokens={tokens} completion_tokens=0"
            f" total_tokens={tokens} cached_tokens=0 reasoning_tokens=0"
            f" cost_usd=0.000000 effort=low structured=false"
        ]
        parsed = metering.parse_usage_log_lines(lines)
        self.assertEqual(parsed.malformed_count, 0)
        self.assertEqual(len(parsed.records), 1)
        self.assertEqual(parsed.records[0].prompt_tokens, tokens)


class LineCapTests(unittest.TestCase):
    """Over-long lines are malformed, never fatal; caps bound reading."""

    def _write_file(self, data: bytes) -> str:
        with tempfile.NamedTemporaryFile(
            suffix=".jsonl", delete=False
        ) as handle:
            handle.write(data)
            return handle.name

    def test_over_long_line_counted_malformed_not_fatal(self):
        path = self._write_file(
            b'{"plan": "free", "input_chars": 10}\n'
            + b"x" * 130 + b"\n"
            + b'{"plan": "pro", "input_chars": 20}\n'
        )
        try:
            with mock.patch.object(metering, "MAX_LINE_CHARS", 64):
                lines, truncated = metering.read_lines(path)
            parsed = metering.parse_metering_lines(lines)
        finally:
            os.unlink(path)
        # The over-long line became a marker every parser rejects.
        self.assertEqual(len(parsed.records), 2)
        self.assertEqual(parsed.malformed_count, 1)
        self.assertFalse(truncated)

    def test_line_at_the_cap_behaves_identically(self):
        payload = b'{"plan": "free", "input_chars": 10}'
        path = self._write_file(payload + b"\n")
        try:
            with mock.patch.object(metering, "MAX_LINE_CHARS", len(payload)):
                lines, truncated = metering.read_lines(path)
                parsed = metering.parse_metering_lines(lines)
        finally:
            os.unlink(path)
        self.assertEqual(len(parsed.records), 1)
        self.assertEqual(parsed.malformed_count, 0)
        self.assertFalse(truncated)

    def test_line_count_cap_stops_reading(self):
        path = self._write_file(
            b'{"plan": "free", "input_chars": 1}\n'
            b'{"plan": "free", "input_chars": 2}\n'
            b'{"plan": "free", "input_chars": 3}\n'
        )
        try:
            with mock.patch.object(metering, "MAX_LINES", 2):
                lines, truncated = metering.read_lines(path)
        finally:
            os.unlink(path)
        self.assertEqual(len(lines), 2)
        # The file held a third line: partial input is flagged, never
        # mistaken for complete input.
        self.assertTrue(truncated)


class CumulativeCapTests(unittest.TestCase):
    """A cumulative character budget bounds the whole read; the reader
    reports truncation so partial input is never silent."""

    def _write_file(self, data: bytes) -> str:
        with tempfile.NamedTemporaryFile(
            suffix=".jsonl", delete=False
        ) as handle:
            handle.write(data)
            return handle.name

    def test_cumulative_cap_stops_reading_and_flags_truncation(self):
        line = b'{"plan": "free", "input_chars": 10}\n'
        path = self._write_file(line * 4)
        try:
            with mock.patch.object(metering, "MAX_TOTAL_CHARS", 2 * len(line)):
                lines, truncated = metering.read_lines(path)
        finally:
            os.unlink(path)
        # Only the lines fitting the budget were read; the rest of the
        # file was never read, and the reader says so.
        self.assertEqual(len(lines), 2)
        self.assertTrue(truncated)
        parsed = metering.parse_metering_lines(lines)
        self.assertEqual(len(parsed.records), 2)
        self.assertEqual(parsed.malformed_count, 0)

    def test_budget_exactly_consumed_is_not_truncation(self):
        line = b'{"plan": "free", "input_chars": 10}\n'
        path = self._write_file(line * 2)
        try:
            with mock.patch.object(metering, "MAX_TOTAL_CHARS", 2 * len(line)):
                lines, truncated = metering.read_lines(path)
        finally:
            os.unlink(path)
        self.assertEqual(len(lines), 2)
        self.assertFalse(truncated)

    def test_partial_line_beyond_budget_truncates(self):
        # A final line that does not fit the remaining budget is not
        # buffered at all; reading stopped before end of file.
        first = b'{"plan": "free", "input_chars": 10}\n'
        path = self._write_file(first + b'{"plan": "pro"}\n')
        try:
            with mock.patch.object(
                metering, "MAX_TOTAL_CHARS", len(first) + 5
            ):
                lines, truncated = metering.read_lines(path)
        finally:
            os.unlink(path)
        self.assertEqual(len(lines), 1)
        self.assertTrue(truncated)


class LineReadingTests(unittest.TestCase):
    """read_lines accepts a BOM; invalid UTF-8 lines are malformed."""

    def test_bom_prefixed_file_parses(self):
        with tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False) as handle:
            handle.write(
                b'\xef\xbb\xbf{"plan": "free", "input_chars": 10}\n'
                b'{"plan": "pro", "input_chars": 20}\n'
            )
            path = handle.name
        try:
            lines, truncated = metering.read_lines(path)
            parsed = metering.parse_metering_lines(lines)
        finally:
            os.unlink(path)
        self.assertEqual(len(parsed.records), 2)
        self.assertEqual(parsed.malformed_count, 0)
        self.assertFalse(truncated)

    def test_invalid_utf8_lines_counted_not_fatal(self):
        with tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False) as handle:
            handle.write(b'\xff\xfe{"plan": "free", "input_chars": 10}\n')
            path = handle.name
        try:
            lines, truncated = metering.read_lines(path)
            parsed = metering.parse_metering_lines(lines)
        finally:
            os.unlink(path)
        self.assertEqual(len(parsed.records), 0)
        self.assertEqual(parsed.malformed_count, 1)
        self.assertFalse(truncated)

    def test_invalid_utf8_review_id_counts_malformed_not_silently_changed(self):
        # A corrupted byte inside a review_id must not become U+FFFD
        # and silently change the record identity: the whole line
        # counts as malformed.
        body = (
            b'{"kind": "pr_review", "prompt_tokens": 10, "cached_tokens": 0,'
            b' "completion_tokens": 5, "review_id": "r\xff1"}\n'
        )
        with tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False) as handle:
            handle.write(body)
            path = handle.name
        try:
            lines, truncated = metering.read_lines(path)
            parsed = metering.parse_usage_jsonl_lines(lines)
        finally:
            os.unlink(path)
        self.assertEqual(len(lines), 1)
        self.assertEqual(lines[0], metering.INVALID_UTF8_LINE_MARKER)
        self.assertEqual(len(parsed.records), 0)
        self.assertEqual(parsed.malformed_count, 1)
        self.assertFalse(truncated)
        self.assertNotIn("\ufffd", "".join(lines))

    def test_invalid_utf8_plan_counts_malformed_not_silently_changed(self):
        # Same guarantee for a metering plan name.
        body = b'{"plan": "pr\xffo", "input_chars": 10}\n'
        with tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False) as handle:
            handle.write(body)
            path = handle.name
        try:
            lines, truncated = metering.read_lines(path)
            parsed = metering.parse_metering_lines(lines)
        finally:
            os.unlink(path)
        self.assertEqual(len(parsed.records), 0)
        self.assertEqual(parsed.malformed_count, 1)
        self.assertEqual(lines[0], metering.INVALID_UTF8_LINE_MARKER)
        self.assertNotIn("\ufffd", "".join(lines))

    def test_valid_multibyte_utf8_lines_still_parse(self):
        # Strict decoding must not reject legitimate non-ASCII input.
        body = (
            '{"plan": "pr\u00e9mium", "input_chars": 10}\n'
        ).encode("utf-8")
        with tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False) as handle:
            handle.write(body)
            path = handle.name
        try:
            lines, truncated = metering.read_lines(path)
            parsed = metering.parse_metering_lines(lines)
        finally:
            os.unlink(path)
        self.assertEqual(len(parsed.records), 1)
        self.assertEqual(parsed.records[0].plan, "pr\u00e9mium")
        self.assertEqual(parsed.malformed_count, 0)

    def test_bom_only_first_line_stripped(self):
        # The BOM is accepted only at the very start of the file.
        body = (
            b'{"plan": "free", "input_chars": 10}\n'
            b'\xef\xbb\xbf{"plan": "pro", "input_chars": 20}\n'
        )
        with tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False) as handle:
            handle.write(body)
            path = handle.name
        try:
            lines, truncated = metering.read_lines(path)
            parsed = metering.parse_metering_lines(lines)
        finally:
            os.unlink(path)
        self.assertEqual(len(parsed.records), 1)
        self.assertEqual(parsed.malformed_count, 1)


class DiscoveryTests(unittest.TestCase):
    """Read-only metering discovery: env override, then default, else none."""

    def test_env_override_used_when_file_exists(self):
        with tempfile.NamedTemporaryFile(suffix=".jsonl") as tmp:
            with mock.patch.object(metering, "DEFAULT_METERING_PATH", "/nonexistent-default"):
                with mock.patch.dict(
                    os.environ, {metering.METERING_LOG_ENV_VAR: tmp.name}
                ):
                    path, origin = metering.discover_metering_path()
        self.assertEqual(path, tmp.name)
        self.assertIn("environment variable", origin)

    def test_default_used_when_env_missing(self):
        with tempfile.NamedTemporaryFile(suffix=".jsonl") as tmp:
            env = {k: v for k, v in os.environ.items() if k != metering.METERING_LOG_ENV_VAR}
            with mock.patch.object(metering, "DEFAULT_METERING_PATH", tmp.name):
                with mock.patch.dict(os.environ, env, clear=True):
                    path, origin = metering.discover_metering_path()
        self.assertEqual(path, tmp.name)
        self.assertEqual(origin, "default path")

    def test_none_found(self):
        env = {k: v for k, v in os.environ.items() if k != metering.METERING_LOG_ENV_VAR}
        with mock.patch.object(metering, "DEFAULT_METERING_PATH", "/nonexistent-default"):
            with mock.patch.dict(os.environ, env, clear=True):
                path, origin = metering.discover_metering_path()
        self.assertIsNone(path)
        self.assertEqual(origin, "no metering source found")


class DeepNestingTests(unittest.TestCase):
    """Deeply nested JSON counts as one malformed line, never a crash."""

    # Deep enough that json.loads raises RecursionError well inside
    # the 1,000,000-character line cap.
    DEPTH = 20000

    def test_deeply_nested_metering_line_malformed(self):
        line = '{"plan": ' * self.DEPTH + "1" + "}" * self.DEPTH
        parsed = metering.parse_metering_lines([line])
        self.assertEqual(len(parsed.records), 0)
        self.assertEqual(parsed.malformed_count, 1)

    def test_deeply_nested_usage_jsonl_line_malformed(self):
        line = '{"kind": ' * self.DEPTH + "1" + "}" * self.DEPTH
        parsed = metering.parse_usage_jsonl_lines([line])
        self.assertEqual(len(parsed.records), 0)
        self.assertEqual(parsed.malformed_count, 1)


class CraftedUsageLogLineTests(unittest.TestCase):
    """A crafted usage-log line parses (as malformed) quickly; the
    pattern is linear in the line length."""

    # Generous bound: the pre-fix nested cost quantifiers needed far
    # more than this on the first case below (minutes, not seconds).
    TIME_BOUND_SECONDS = 5.0

    def test_long_cost_digit_run_returns_quickly(self):
        line = (
            "model usage: prompt_tokens=1 completion_tokens=1"
            " total_tokens=1 cached_tokens=1 reasoning_tokens=1"
            " cost_usd=" + "1" * 300_000 + " x"
        )
        start = time.monotonic()
        parsed = metering.parse_usage_log_lines([line])
        elapsed = time.monotonic() - start
        self.assertEqual(len(parsed.records), 0)
        self.assertEqual(parsed.malformed_count, 1)
        self.assertLess(elapsed, self.TIME_BOUND_SECONDS)

    def test_long_space_and_nonspace_runs_return_quickly(self):
        line = (
            "model usage: prompt_tokens=1"
            + " " * 150_000
            + " completion_tokens=1"
            + " " * 150_000
            + " total_tokens=1 cached_tokens=1 reasoning_tokens=1"
            + " cost_usd=1.0 effort="
            + "e" * 150_000
        )
        start = time.monotonic()
        parsed = metering.parse_usage_log_lines([line])
        elapsed = time.monotonic() - start
        self.assertEqual(len(parsed.records), 0)
        self.assertEqual(parsed.malformed_count, 1)
        self.assertLess(elapsed, self.TIME_BOUND_SECONDS)

    def test_many_partial_marker_lines_return_quickly(self):
        unit = (
            "model usage: prompt_tokens=1 completion_tokens=1"
            " total_tokens=1 cached_tokens=1 reasoning_tokens=1"
            " cost_usd=1.0 effort=low "
        )
        line = unit * 4000
        start = time.monotonic()
        parsed = metering.parse_usage_log_lines([line])
        elapsed = time.monotonic() - start
        self.assertEqual(len(parsed.records), 0)
        self.assertEqual(parsed.malformed_count, 1)
        self.assertLess(elapsed, self.TIME_BOUND_SECONDS)


if __name__ == "__main__":
    unittest.main()
