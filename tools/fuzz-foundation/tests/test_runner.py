import threading
import time
import unittest

from fuzz_foundation.fixtures import FIXTURE_TARGETS, vulnerable_parser
from fuzz_foundation.results import ExecOutcome, RunResult, RunStatus
from fuzz_foundation.runner import (
    E2BSandboxRunner,
    FixtureRunner,
    SandboxDisabledError,
    SandboxError,
    SANDBOX_SPEC,
    UnknownFixtureError,
    run_parallel,
)

ENABLED_ENV = {"FUZZ_FOUNDATION_ALLOW_E2B": "1"}


class FakeSandboxClient:
    """TEST-ONLY in-memory fake of the SandboxClient protocol.

    Simulates sandbox execution with optional per-input delay, forced
    timeouts, and injected infrastructure errors, while recording every
    create/kill/teardown call and the specs used.
    """

    def __init__(self, *, execute_delay_s: float = 0.0):
        self.execute_delay_s = execute_delay_s
        self.created_specs = []
        self.create_timeouts = []
        self.killed = []
        self.teardowns = []
        self.executed = []  # payloads that reached execute()
        self.fail_payloads = set()  # payloads whose execute raises
        self.crash_payloads = set()  # payloads whose execute reports a crash
        self._lock = threading.Lock()
        self._concurrent = 0
        self.max_concurrent = 0
        self.barrier = None  # optional threading.Barrier for overlap proof
        self.barrier_broken = False

    def create(self, spec, timeout_s=None) -> str:
        self.create_timeouts.append(timeout_s)
        with self._lock:
            self.created_specs.append(spec)
            return f"sandbox-{len(self.created_specs)}"

    def execute(self, handle: str, harness_source: str, payload: bytes, timeout_s: float) -> ExecOutcome:
        with self._lock:
            self._concurrent += 1
            self.max_concurrent = max(self.max_concurrent, self._concurrent)
        try:
            if self.barrier is not None:
                try:
                    self.barrier.wait(timeout=10)
                except threading.BrokenBarrierError:
                    self.barrier_broken = True
            payload = bytes(payload)
            with self._lock:
                self.executed.append(payload)
            if payload in self.fail_payloads:
                raise RuntimeError(f"injected sandbox failure for payload {payload!r}")
            start = time.monotonic()
            timed_out = False
            if self.execute_delay_s:
                # Honor the runner's timeout semantics without sleeping the
                # full simulated duration.
                time.sleep(min(self.execute_delay_s, max(timeout_s, 0.001)))
                duration = time.monotonic() - start
                timed_out = self.execute_delay_s > timeout_s
            else:
                duration = time.monotonic() - start
            if timed_out:
                return ExecOutcome(exit_code=None, stderr="", timed_out=True, duration_s=duration)
            if payload in self.crash_payloads:
                return ExecOutcome(
                    exit_code=1,
                    stderr=(
                        "Traceback (most recent call last)\n"
                        '  File "target.py", line 4, in run_target\n'
                        "ValueError: injected crash\n"
                    ),
                    duration_s=duration,
                )
            return ExecOutcome(exit_code=0, stderr="", duration_s=duration)
        finally:
            with self._lock:
                self._concurrent -= 1

    def kill(self, handle: str) -> None:
        self.killed.append(handle)

    def teardown(self, handle: str) -> None:
        self.teardowns.append(handle)


class FailClosedTest(unittest.TestCase):
    def test_disabled_by_default(self):
        client = FakeSandboxClient()
        runner = E2BSandboxRunner(client)
        with self.assertRaises(SandboxDisabledError) as ctx:
            runner.run_input("harness", "i1", b"x", 1.0)
        self.assertIn("no host-execution fallback", str(ctx.exception))
        self.assertEqual(client.created_specs, [])

    def test_allow_real_without_env_flag_still_fails(self):
        client = FakeSandboxClient()
        runner = E2BSandboxRunner(client, allow_real=True, env={})
        with self.assertRaises(SandboxDisabledError):
            runner.run_input("harness", "i1", b"x", 1.0)
        self.assertEqual(client.created_specs, [])

    def test_allow_real_with_wrong_env_value_fails(self):
        client = FakeSandboxClient()
        runner = E2BSandboxRunner(client, allow_real=True, env={"FUZZ_FOUNDATION_ALLOW_E2B": "yes"})
        with self.assertRaises(SandboxDisabledError):
            runner.run_input("harness", "i1", b"x", 1.0)

    def test_allow_real_requires_client(self):
        with self.assertRaises(SandboxDisabledError):
            E2BSandboxRunner(None, allow_real=True)


class E2BRunnerBehaviorTest(unittest.TestCase):
    def make_runner(self, **client_kwargs) -> tuple:
        client = FakeSandboxClient(**client_kwargs)
        runner = E2BSandboxRunner(client, allow_real=True, env=ENABLED_ENV)
        return runner, client

    def test_enabled_run_ok_and_spec_has_no_internet(self):
        runner, client = self.make_runner()
        result = runner.run_input("harness", "i1", b"x", 1.0)
        self.assertIs(result.status, RunStatus.OK)
        self.assertEqual(result.exit_code, 0)
        self.assertFalse(result.crashed)
        # The sandbox spec used for creation must disable internet access.
        self.assertEqual(len(client.created_specs), 1)
        self.assertIs(client.created_specs[0], SANDBOX_SPEC)
        self.assertFalse(client.created_specs[0].internet)
        # Sandbox torn down exactly once per input.
        self.assertEqual(len(client.teardowns), 1)

    def test_crash_is_classified_with_stderr_excerpt(self):
        runner, client = self.make_runner()
        client.crash_payloads.add(b"crash-me")
        result = runner.run_input("harness", "i-crash", b"crash-me", 1.0)
        self.assertIs(result.status, RunStatus.CRASH)
        self.assertTrue(result.crashed)
        self.assertIn("ValueError: injected crash", result.stderr_excerpt)
        self.assertIn("run_target", result.stderr_excerpt)

    def test_timeout_kills_sandbox(self):
        runner, client = self.make_runner(execute_delay_s=0.05)
        result = runner.run_input("harness", "i-slow", b"x", 0.01)
        self.assertIs(result.status, RunStatus.TIMEOUT)
        self.assertFalse(result.crashed)
        self.assertEqual(client.killed, ["sandbox-1"])
        self.assertEqual(client.teardowns, ["sandbox-1"])

    def test_infrastructure_error_teardown_still_guaranteed(self):
        runner, client = self.make_runner()
        client.fail_payloads.add(b"broken")
        with self.assertRaises(SandboxError):
            runner.run_input("harness", "i-broken", b"broken", 1.0)
        # Killed for safety and torn down despite the error.
        self.assertEqual(client.killed, ["sandbox-1"])
        self.assertEqual(client.teardowns, ["sandbox-1"])

    def test_create_failure_raises_without_teardown(self):
        client = FakeSandboxClient()

        def boom(spec, timeout_s=None):
            raise RuntimeError("no sandbox capacity")

        client.create = boom
        runner = E2BSandboxRunner(client, allow_real=True, env=ENABLED_ENV)
        with self.assertRaises(RuntimeError):
            runner.run_input("harness", "i1", b"x", 1.0)
        self.assertEqual(client.teardowns, [])

    def test_rejects_nonpositive_timeout(self):
        runner, _ = self.make_runner()
        with self.assertRaises(ValueError):
            runner.run_input("harness", "i1", b"x", 0.0)


class ParallelRunTest(unittest.TestCase):
    def make_runner(self, **client_kwargs):
        client = FakeSandboxClient(**client_kwargs)
        runner = E2BSandboxRunner(client, allow_real=True, env=ENABLED_ENV)
        return runner, client

    def test_results_preserve_input_order(self):
        runner, client = self.make_runner()
        # Deterministic overlap proof: the first 4 executions must rendezvous
        # at the barrier, which only happens if 4 workers run concurrently.
        client.barrier = threading.Barrier(4)
        inputs = [(f"i{n}", bytes([n])) for n in range(8)]
        results = run_parallel(
            runner,
            "harness",
            inputs,
            per_input_timeout_s=5.0,
            total_budget_s=10.0,
            max_workers=4,
        )
        self.assertEqual([r.input_id for r in results], [i for i, _ in inputs])
        self.assertTrue(all(r.status is RunStatus.OK for r in results))
        # Worker count was respected and overlap really happened.
        self.assertLessEqual(client.max_concurrent, 4)
        self.assertFalse(client.barrier_broken, "workers never overlapped")

    def test_total_budget_cutoff_skips_remaining_inputs(self):
        runner, client = self.make_runner()
        inputs = [(f"i{n}", bytes([n])) for n in range(12)]
        # Deterministic budget: a fake monotonic clock advanced by each
        # sandbox execution, single worker, so exactly the first 3 inputs
        # fit in the 0.15s budget regardless of host load.
        fake_now = [1000.0]
        real_execute = client.execute

        def advancing_execute(handle, harness_source, payload, timeout_s):
            outcome = real_execute(handle, harness_source, payload, timeout_s)
            fake_now[0] += 0.05
            return outcome

        client.execute = advancing_execute
        results = run_parallel(
            runner,
            "harness",
            inputs,
            per_input_timeout_s=5.0,
            total_budget_s=0.15,
            max_workers=1,
            clock=lambda: fake_now[0],
        )
        # Ordering still complete and deterministic.
        self.assertEqual([r.input_id for r in results], [i for i, _ in inputs])
        skipped = [r for r in results if r.status is RunStatus.SKIPPED]
        executed = [r for r in results if r.status is RunStatus.OK]
        self.assertGreater(len(skipped), 0, "budget cutoff must skip some inputs")
        self.assertGreater(len(executed), 0)
        for r in skipped:
            self.assertIn("budget exhausted", r.detail)
            self.assertFalse(r.crashed)
        # Everything that actually ran in a sandbox is accounted for in the
        # results (as OK, or as TIMEOUT when the clamped deadline hit first);
        # skipped inputs were never executed.
        ran = [r for r in results if r.status in (RunStatus.OK, RunStatus.TIMEOUT)]
        self.assertEqual(len(client.executed), len(ran))
        self.assertGreaterEqual(len(executed), 1)

    def test_per_input_timeout_still_applies_in_parallel(self):
        runner, client = self.make_runner(execute_delay_s=0.05)
        results = run_parallel(
            runner,
            "harness",
            [(f"i{n}", b"x") for n in range(4)],
            per_input_timeout_s=0.01,
            total_budget_s=5.0,
            max_workers=2,
        )
        self.assertTrue(all(r.status is RunStatus.TIMEOUT for r in results))
        self.assertEqual(len(client.killed), 4)

    def test_rejects_invalid_arguments(self):
        runner, _ = self.make_runner()
        inputs = [("i1", b"x")]
        with self.assertRaises(ValueError):
            run_parallel(runner, "h", inputs, per_input_timeout_s=0, total_budget_s=1.0)
        with self.assertRaises(ValueError):
            run_parallel(runner, "h", inputs, per_input_timeout_s=1.0, total_budget_s=0)
        with self.assertRaises(ValueError):
            run_parallel(runner, "h", inputs, per_input_timeout_s=1.0, total_budget_s=1.0, max_workers=0)


class FixtureRunnerTest(unittest.TestCase):
    def test_runs_registered_fixture_and_reports_crash(self):
        runner = FixtureRunner("vulnerable_parser")
        ok_result = runner.run_input("", "i-ok", b"\x00\x00", 1.0)
        self.assertIs(ok_result.status, RunStatus.OK)
        crash_result = runner.run_input("", "i-crash", b"\xff\xff", 1.0)
        self.assertIs(crash_result.status, RunStatus.CRASH)
        self.assertTrue(crash_result.crashed)
        self.assertIn("ValueError", crash_result.stderr_excerpt)

    def test_refuses_unknown_target(self):
        with self.assertRaises(UnknownFixtureError):
            FixtureRunner("definitely_not_registered")
        self.assertNotIn("definitely_not_registered", FIXTURE_TARGETS)

    def test_rejects_nonpositive_timeout(self):
        runner = FixtureRunner("vulnerable_parser")
        with self.assertRaises(ValueError):
            runner.run_input("", "i1", b"x", -1.0)

    def test_only_registered_fixtures_available(self):
        self.assertEqual(set(FIXTURE_TARGETS), {"vulnerable_parser", "safe_parser"})
        # The vulnerable fixture really is vulnerable on the magic path too.
        with self.assertRaises(RuntimeError):
            vulnerable_parser(b"FUZZ")


if __name__ == "__main__":
    unittest.main()
