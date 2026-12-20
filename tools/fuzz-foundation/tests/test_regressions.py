"""Regression tests for review findings fixed after the first tandem pass."""

import math
import os
import tempfile
import unittest

from fuzz_foundation.corpus import (
    CorpusError,
    Seed,
    SeedCorpus,
    SeedOrigin,
    make_seed,
    validate_seed_dict,
)
from fuzz_foundation.crash import crash_signature, signature_from_stderr, stderr_excerpt
from fuzz_foundation.harness import HarnessError, MockModel
from fuzz_foundation.minimize import ddmin
from fuzz_foundation.results import ExecOutcome, RunResult, RunStatus
from fuzz_foundation.runner import E2BSandboxRunner, FixtureRunner, run_parallel

ENABLED_ENV = {"FUZZ_FOUNDATION_ALLOW_E2B": "1"}
TRACEBACK = (
    "Traceback (most recent call last)\n"
    '  File "target.py", line 4, in parse_header\n'
)


class CorpusRegressionTest(unittest.TestCase):
    def test_load_tolerates_utf8_bom(self):
        corpus = SeedCorpus()
        corpus.add_bytes(b"abc")
        with tempfile.NamedTemporaryFile(
            "wb", suffix=".json", delete=False
        ) as fh:
            fh.write(b"\xef\xbb\xbf" + corpus.to_json().encode("utf-8"))
            path = fh.name
        try:
            loaded = SeedCorpus.load(path)
        finally:
            os.unlink(path)
        self.assertEqual(len(loaded), 1)

    def test_unhashable_origin_raises_corpus_error(self):
        entry = {
            "seed_id": "s1",
            "content": "YQ==",
            "origin": ["generated"],
            "created_at": "2026-12-20T00:00:00+00:00",
        }
        with self.assertRaises(CorpusError):
            validate_seed_dict(entry)

    def test_make_seed_rejects_non_enum_origin(self):
        with self.assertRaises(CorpusError):
            make_seed(b"x", origin="generated")

    def test_add_rejects_directly_constructed_invalid_seed(self):
        corpus = SeedCorpus()
        bad = Seed("s", b"x", SeedOrigin.MANUAL, "invalid-timestamp")
        with self.assertRaises(CorpusError):
            corpus.add(bad)
        self.assertEqual(len(corpus), 0)


class HarnessRegressionTest(unittest.TestCase):
    def test_extra_seed_count_bounded(self):
        with self.assertRaises(HarnessError):
            MockModel(extra_seed_count=257)
        with self.assertRaises(HarnessError):
            MockModel(extra_seed_count=10**9)
        # Boundary value works and stays deterministic.
        result = MockModel(extra_seed_count=256).generate("prompt")
        self.assertEqual(len(result.seeds), 5 + 256)


class CrashRegressionTest(unittest.TestCase):
    def test_excerpt_zero_max_chars_is_empty(self):
        self.assertEqual(stderr_excerpt("some stderr", max_chars=0), "")
        self.assertEqual(stderr_excerpt("some stderr", max_chars=-5), "")

    def test_signature_uses_exception_record_not_message(self):
        stderr = TRACEBACK + "ValueError: expected TypeError here\n"
        self.assertEqual(
            signature_from_stderr(stderr, 1), "ValueError@parse_header"
        )

    def test_signature_supports_custom_exception(self):
        stderr = TRACEBACK + "ParseFailure: bad length field\n"
        self.assertEqual(
            signature_from_stderr(stderr, 1), "ParseFailure@parse_header"
        )

    def test_stored_signature_wins_over_truncated_excerpt(self):
        result = RunResult(
            input_id="i1",
            status=RunStatus.CRASH,
            exit_code=1,
            crashed=True,
            stderr_excerpt="..." + "x" * 2000,
            signature="ValueError@parse_header",
        )
        self.assertEqual(crash_signature(result), "ValueError@parse_header")


class _Client:
    """Minimal fake sandbox client for runner regressions."""

    def __init__(self, *, stderr="", exit_code=0, create_advance=None, clock=None):
        self.stderr = stderr
        self.exit_code = exit_code
        self.create_advance = create_advance
        self.clock = clock
        self.killed = []
        self.teardowns = []
        self.executed = []
        self.teardown_raises = False

    def create(self, spec, timeout_s=None):
        self.create_timeout = timeout_s
        if self.create_advance is not None:
            self.clock[0] += self.create_advance
        return "sandbox-1"

    def execute(self, handle, harness_source, payload, timeout_s):
        self.executed.append((payload, timeout_s))
        return ExecOutcome(
            exit_code=self.exit_code, stderr=self.stderr, duration_s=0.001
        )

    def kill(self, handle):
        self.killed.append(handle)

    def teardown(self, handle):
        self.teardowns.append(handle)
        if self.teardown_raises:
            raise RuntimeError("teardown exploded")


class RunnerRegressionTest(unittest.TestCase):
    def make_runner(self, client):
        return E2BSandboxRunner(client, allow_real=True, env=ENABLED_ENV)

    def test_nan_and_inf_timeouts_rejected(self):
        runner = self.make_runner(_Client())
        for bad in (math.nan, math.inf, -math.inf):
            with self.assertRaises(ValueError):
                runner.run_input("h", "i1", b"x", bad)
            with self.assertRaises(ValueError):
                run_parallel(
                    runner, "h", [("i1", b"x")],
                    per_input_timeout_s=1.0, total_budget_s=bad,
                )

    def test_teardown_failure_does_not_mask_result(self):
        client = _Client()
        client.teardown_raises = True
        result = self.make_runner(client).run_input("h", "i1", b"x", 1.0)
        self.assertIs(result.status, RunStatus.OK)
        self.assertEqual(client.teardowns, ["sandbox-1"])

    def test_long_exception_message_keeps_signature(self):
        stderr = TRACEBACK + "ValueError: " + "y" * 5000 + "\n"
        client = _Client(stderr=stderr, exit_code=1)
        result = self.make_runner(client).run_input("h", "i1", b"x", 1.0)
        self.assertIs(result.status, RunStatus.CRASH)
        self.assertEqual(result.signature, "ValueError@parse_header")
        self.assertLessEqual(len(result.stderr_excerpt), 2003)

    def test_sandbox_creation_consumes_budget(self):
        clock = [500.0]
        client = _Client(create_advance=0.8, clock=clock)
        runner = self.make_runner(client)
        result = runner.run_input(
            "h", "i1", b"x", 5.0,
            deadline=501.0, clock=lambda: clock[0],
        )
        self.assertIs(result.status, RunStatus.OK)
        # Only the 0.2s left after creation may be spent executing.
        self.assertAlmostEqual(client.executed[0][1], 0.2, places=6)

    def test_creation_exhausting_budget_skips_execution(self):
        clock = [500.0]
        client = _Client(create_advance=2.0, clock=clock)
        runner = self.make_runner(client)
        result = runner.run_input(
            "h", "i1", b"x", 5.0,
            deadline=501.0, clock=lambda: clock[0],
        )
        self.assertIs(result.status, RunStatus.SKIPPED)
        self.assertEqual(client.executed, [])
        self.assertEqual(client.killed, ["sandbox-1"])
        self.assertEqual(client.teardowns, ["sandbox-1"])

    def test_one_runner_failure_does_not_discard_other_results(self):
        class FlakyRunner(FixtureRunner):
            def run_input(self, harness_source, input_id, payload, timeout_s,
                          deadline=None, clock=None):
                if payload == b"boom":
                    raise RuntimeError("runner exploded")
                return super().run_input(
                    harness_source, input_id, payload, timeout_s
                )

        runner = FlakyRunner("safe_parser")
        inputs = [("i1", b"\x00\x00"), ("i2", b"boom"), ("i3", b"\x00\x00")]
        results = run_parallel(
            runner, "h", inputs,
            per_input_timeout_s=5.0, total_budget_s=30.0, max_workers=2,
        )
        self.assertEqual([r.input_id for r in results], ["i1", "i2", "i3"])
        self.assertIs(results[0].status, RunStatus.OK)
        self.assertIs(results[1].status, RunStatus.ERROR)
        self.assertIn("runner exploded", results[1].detail)
        self.assertIs(results[2].status, RunStatus.OK)

    def test_fixture_runner_has_no_registry_override(self):
        with self.assertRaises(TypeError):
            FixtureRunner("custom", allowed_targets={"custom": lambda b: None})


class MinimizeRegressionTest(unittest.TestCase):
    def test_original_size_captured_before_predicate(self):
        data = bytearray(b"abc")

        def clearing_predicate(chunk):
            data.clear()
            return False

        result = ddmin(data, clearing_predicate)
        self.assertEqual(result.original_size, 3)
        self.assertEqual(result.minimized, b"abc")


if __name__ == "__main__":
    unittest.main()


class Round2RegressionTest(unittest.TestCase):
    def test_stored_seed_metadata_is_immutable(self):
        corpus = SeedCorpus()
        seed_id = corpus.add_bytes(b"x", metadata={"k": "v"})
        with self.assertRaises(TypeError):
            corpus.get(seed_id).metadata["k"] = "tampered"
        self.assertEqual(corpus.get(seed_id).metadata["k"], "v")

    def test_corpus_version_must_be_int(self):
        for bad_version in ("true", "1.0"):
            doc = '{"version": %s, "seeds": []}' % bad_version
            with self.assertRaises(CorpusError):
                SeedCorpus.from_json(doc)

    def test_frame_regex_lambda_and_module(self):
        for func in ("<lambda>", "<module>"):
            stderr = (
                "Traceback (most recent call last)\n"
                f'  File "target.py", line 4, in {func}\n'
                "ValueError: boom\n"
            )
            self.assertEqual(
                signature_from_stderr(stderr, 1), f"ValueError@{func}"
            )

    def test_source_excerpt_type_validated(self):
        from fuzz_foundation.harness import TargetSpec, build_prompt

        spec = TargetSpec(
            name="t", language="python", entry_point="f",
            input_format="bytes", source_excerpt=123,
        )
        with self.assertRaises(HarnessError):
            build_prompt(spec)

    def test_huge_int_timeout_is_value_error(self):
        runner = E2BSandboxRunner(_Client(), allow_real=True, env=ENABLED_ENV)
        with self.assertRaises(ValueError):
            runner.run_input("h", "i1", b"x", 10**400)

    def test_max_workers_capped(self):
        runner = FixtureRunner("safe_parser")
        with self.assertRaises(ValueError):
            run_parallel(
                runner, "h", [("i1", b"\x00\x00")],
                per_input_timeout_s=1.0, total_budget_s=5.0, max_workers=10000,
            )

    def test_kill_failure_does_not_mask_timeout_result(self):
        class KillRaises(_Client):
            def kill(self, handle):
                raise RuntimeError("kill exploded")

            def execute(self, handle, harness_source, payload, timeout_s):
                return ExecOutcome(exit_code=None, stderr="", timed_out=True)

        runner = E2BSandboxRunner(KillRaises(), allow_real=True, env=ENABLED_ENV)
        result = runner.run_input("h", "i1", b"x", 1.0)
        self.assertIs(result.status, RunStatus.TIMEOUT)

    def test_fixture_payload_type_error_not_crash(self):
        runner = FixtureRunner("safe_parser")
        with self.assertRaises(TypeError):
            runner.run_input("h", "i1", "not-bytes", 1.0)


class Round3RegressionTest(unittest.TestCase):
    def test_multiline_exception_message_signature(self):
        stderr = TRACEBACK + "ValueError: bad\nreason\n"
        self.assertEqual(
            signature_from_stderr(stderr, 1), "ValueError@parse_header"
        )
        stderr_spaces = TRACEBACK + "ValueError: bad\nsome longer reason here\n"
        self.assertEqual(
            signature_from_stderr(stderr_spaces, 1), "ValueError@parse_header"
        )

    def test_create_receives_remaining_budget_timeout(self):
        clock = [500.0]
        client = _Client(clock=clock)
        runner = E2BSandboxRunner(client, allow_real=True, env=ENABLED_ENV)
        result = runner.run_input(
            "h", "i1", b"x", 5.0, deadline=501.0, clock=lambda: clock[0]
        )
        self.assertIs(result.status, RunStatus.OK)
        self.assertAlmostEqual(client.create_timeout, 1.0, places=6)

    def test_expired_deadline_skips_before_creation(self):
        clock = [600.0]
        client = _Client(clock=clock)
        runner = E2BSandboxRunner(client, allow_real=True, env=ENABLED_ENV)
        result = runner.run_input(
            "h", "i1", b"x", 5.0, deadline=501.0, clock=lambda: clock[0]
        )
        self.assertIs(result.status, RunStatus.SKIPPED)
        self.assertFalse(hasattr(client, "create_timeout"))
        self.assertEqual(client.executed, [])

class Round4RegressionTest(unittest.TestCase):
    def test_make_seed_rejects_non_mapping_metadata(self):
        with self.assertRaises(CorpusError):
            make_seed(b"x", metadata=["not", "a", "mapping"])


class Round5RegressionTest(unittest.TestCase):
    def test_chained_exception_selects_final_record(self):
        stderr = (
            TRACEBACK
            + "ValueError: inner\n"
            + "\nThe above exception was the direct cause of the following exception:\n"
            + "\nRuntimeError: outer\n"
        )
        self.assertEqual(
            signature_from_stderr(stderr, 1), "RuntimeError@parse_header"
        )
