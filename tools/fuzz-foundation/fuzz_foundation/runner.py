"""Sandbox fuzz runner abstraction.

Safety model — read this before touching anything in this module:

- ``E2BSandboxRunner`` is the REAL runner. It executes target code ONLY
  inside an E2B sandbox. It is fail-closed: unless it is constructed with
  ``allow_real=True`` AND the environment flag ``FUZZ_FOUNDATION_ALLOW_E2B``
  is set to exactly ``1``, every execution raises ``SandboxDisabledError``.
  There is deliberately NO host-execution fallback, ever.
- The E2B network path is NOT exercised by the test suite (that would require
  credentials and spend money). Tests inject a fake sandbox client behind the
  small ``SandboxClient`` protocol to verify fail-closed behavior, timeout
  kills, the no-internet sandbox spec, and guaranteed teardown.
- ``FixtureRunner`` is the ONLY runner that executes anything in this
  process. It is clearly labeled TEST-ONLY and can only invoke the fixed,
  in-repo fixture callables registered in ``fixtures.FIXTURE_TARGETS``; it
  refuses unknown names and ignores harness source entirely. It can never be
  used to run real or untrusted code.
"""

import math
import time
import traceback
from abc import ABC, abstractmethod
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, List, Mapping, Optional, Protocol, Tuple, runtime_checkable

from .crash import classify_outcome, signature_from_stderr, stderr_excerpt
from .results import ExecOutcome, RunResult, RunStatus

#: Environment flag that must be set to exactly "1" to allow the real E2B path.
E2B_ENV_FLAG = "FUZZ_FOUNDATION_ALLOW_E2B"


class RunnerError(RuntimeError):
    """Base class for runner failures."""


class SandboxDisabledError(RunnerError):
    """Raised when the real sandbox path is used without explicit opt-in."""


class SandboxError(RunnerError):
    """Raised when the sandbox infrastructure fails (create/execute)."""


class UnknownFixtureError(RunnerError):
    """Raised when a FixtureRunner is pointed at an unregistered target."""


@dataclass(frozen=True)
class SandboxSpec:
    """Specification for a fuzzing sandbox.

    ``internet`` defaults to False and the real runner never overrides it to
    True: fuzzing sandboxes have no network access.
    """

    template: str = "python-3.12-slim"
    internet: bool = False

    def as_dict(self) -> Dict[str, object]:
        return {"template": self.template, "internet": self.internet}


#: Default sandbox spec used for every real execution: no internet, ever.
SANDBOX_SPEC = SandboxSpec()


@runtime_checkable
class SandboxClient(Protocol):
    """Minimal interface to a sandbox provider, injected into the runner.

    The real E2B implementation lives behind this protocol so that unit tests
    can inject a fake. Implementations must honor ``timeout_s`` during
    ``execute`` and must support a forceful ``kill`` and a guaranteed
    ``teardown``.
    """

    def create(self, spec: SandboxSpec, timeout_s: Optional[float] = None) -> str:
        """Start a sandbox for the given spec; return a handle.

        ``timeout_s`` bounds sandbox creation itself so a slow provider
        cannot blow the caller's total budget before execution starts.
        Implementations must raise (TimeoutError) instead of returning a
        handle after the bound.
        """
        ...

    def execute(self, handle: str, harness_source: str, payload: bytes, timeout_s: float) -> ExecOutcome:
        """Run one input inside the sandbox, honoring the per-input timeout."""
        ...

    def kill(self, handle: str) -> None:
        """Force-stop any running execution in the sandbox."""
        ...

    def teardown(self, handle: str) -> None:
        """Destroy the sandbox and release all resources."""
        ...


def _require_finite_positive(name: str, value: float) -> None:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise ValueError(f"{name} must be a finite positive number")
    try:
        finite = math.isfinite(value)
    except OverflowError:  # huge int that does not fit in a float
        finite = False
    if not finite or value <= 0:
        raise ValueError(f"{name} must be a finite positive number")


class Runner(ABC):
    """Interface: execute one input against a target and return a result."""

    @abstractmethod
    def run_input(
        self,
        harness_source: str,
        input_id: str,
        payload: bytes,
        timeout_s: float,
        deadline: Optional[float] = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> RunResult:
        """Execute a single input; must never execute code on this host.

        ``deadline`` is an optional absolute bound for the whole operation
        (including sandbox creation), expressed in ``clock`` time;
        implementations must not execute past it.
        """


class E2BSandboxRunner(Runner):
    """REAL runner: executes target code only inside an E2B sandbox.

    Fail-closed: raises ``SandboxDisabledError`` on every ``run_input`` unless
    constructed with ``allow_real=True`` and the environment flag
    ``FUZZ_FOUNDATION_ALLOW_E2B=1`` is present in the injected (or process)
    environment. When the flag is absent or the client is unavailable the
    runner fails; it never falls back to running anything locally.

    Per input, it creates a fresh sandbox from ``SANDBOX_SPEC`` (no internet),
    executes with a hard per-input timeout, kills the sandbox on timeout or
    infrastructure error, and tears the sandbox down in a ``finally`` block.

    Honest limitation: the real E2B network path is not covered by tests and
    has not been executed in this repository. Verify it out-of-band with real
    credentials before relying on it.
    """

    def __init__(
        self,
        client: SandboxClient,
        *,
        allow_real: bool = False,
        env: Optional[Mapping[str, str]] = None,
    ):
        if allow_real and client is None:
            raise SandboxDisabledError("allow_real=True requires an injected sandbox client")
        self._client = client
        self._allow_real = allow_real
        self._env = env

    def _flag_enabled(self) -> bool:
        if not self._allow_real:
            return False
        if self._env is not None:
            return self._env.get(E2B_ENV_FLAG) == "1"
        import os

        return os.environ.get(E2B_ENV_FLAG) == "1"

    def _ensure_enabled(self) -> None:
        if not self._flag_enabled():
            raise SandboxDisabledError(
                "real sandbox execution is disabled: constructing E2BSandboxRunner "
                "requires allow_real=True and the environment flag "
                f"{E2B_ENV_FLAG}=1; there is no host-execution fallback"
            )

    def _safe_kill(self, handle: str) -> None:
        # A kill failure must not mask the run result or the original error.
        try:
            self._client.kill(handle)
        except Exception:
            pass

    def run_input(
        self,
        harness_source: str,
        input_id: str,
        payload: bytes,
        timeout_s: float,
        deadline: Optional[float] = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> RunResult:
        self._ensure_enabled()
        _require_finite_positive("timeout_s", timeout_s)
        create_timeout = timeout_s
        if deadline is not None:
            remaining = deadline - clock()
            if remaining <= 0:
                return RunResult(
                    input_id=input_id,
                    status=RunStatus.SKIPPED,
                    detail="total budget exhausted before sandbox creation",
                )
            create_timeout = min(timeout_s, remaining)
        handle = self._client.create(SANDBOX_SPEC, timeout_s=create_timeout)
        try:
            if deadline is not None:
                # Sandbox creation consumed part of the budget: only the
                # remaining time may be spent executing.
                remaining = deadline - clock()
                if remaining <= 0:
                    self._safe_kill(handle)
                    return RunResult(
                        input_id=input_id,
                        status=RunStatus.SKIPPED,
                        detail="total budget exhausted during sandbox creation",
                    )
                timeout_s = min(timeout_s, remaining)
            try:
                outcome = self._client.execute(handle, harness_source, payload, timeout_s)
            except TimeoutError:
                self._safe_kill(handle)
                return RunResult(
                    input_id=input_id,
                    status=RunStatus.TIMEOUT,
                    exit_code=None,
                    crashed=False,
                    stderr_excerpt="per-input timeout exceeded; sandbox killed",
                )
            except Exception as exc:
                # Unknown sandbox failure: kill to be safe, then surface the
                # error. We never run the input locally as a fallback.
                self._safe_kill(handle)
                raise SandboxError(f"sandbox execution failed for input {input_id!r}") from exc
            if outcome.timed_out:
                self._safe_kill(handle)
                status = RunStatus.TIMEOUT
            else:
                status = classify_outcome(outcome.exit_code, outcome.stderr, outcome.timed_out)
            return RunResult(
                input_id=input_id,
                status=status,
                exit_code=outcome.exit_code,
                crashed=status is RunStatus.CRASH,
                stderr_excerpt=stderr_excerpt(outcome.stderr),
                duration_ms=outcome.duration_s * 1000.0,
                # Extract from full stderr before truncation so long
                # exception messages cannot collapse distinct crashes.
                signature=(
                    signature_from_stderr(outcome.stderr, outcome.exit_code)
                    if status is RunStatus.CRASH
                    else None
                ),
            )
        finally:
            # Guaranteed teardown: the sandbox is destroyed on every path,
            # including timeouts, kills, and infrastructure errors. A
            # teardown failure must not mask the run result or the original
            # sandbox error, so it is suppressed here.
            try:
                self._client.teardown(handle)
            except Exception:
                pass


def run_parallel(
    runner: Runner,
    harness_source: str,
    inputs: Iterable[Tuple[str, bytes]],
    *,
    per_input_timeout_s: float,
    total_budget_s: float,
    max_workers: int = 4,
    clock: Callable[[], float] = time.monotonic,
) -> List[RunResult]:
    """Run many inputs through a runner concurrently, within a total budget.

    Inputs are (input_id, payload) pairs. Results are always returned in the
    same order as the given inputs, independent of completion order.

    Budget semantics:
    - each worker clamps its per-input timeout to the remaining total budget,
      so any execution that starts ends by the deadline (the real runner
      kills its sandbox when the clamped timeout fires);
    - an input whose worker starts at or after the deadline is returned as
      SKIPPED with detail "total budget exhausted", without executing;
    - once results are collected, any not-yet-started futures are cancelled.
    """
    _require_finite_positive("per_input_timeout_s", per_input_timeout_s)
    _require_finite_positive("total_budget_s", total_budget_s)
    if not isinstance(max_workers, int) or isinstance(max_workers, bool) or not 1 <= max_workers <= 64:
        raise ValueError("max_workers must be between 1 and 64")

    items = list(inputs)
    deadline = clock() + total_budget_s

    def work(input_id: str, payload: bytes) -> RunResult:
        remaining = deadline - clock()
        if remaining <= 0:
            return RunResult(
                input_id=input_id,
                status=RunStatus.SKIPPED,
                detail="total budget exhausted before execution",
            )
        timeout = min(per_input_timeout_s, remaining)
        try:
            return runner.run_input(
                harness_source, input_id, payload, timeout, deadline=deadline, clock=clock
            )
        except Exception as exc:
            # One input's runner failure must not discard every other
            # result: surface it as that input's ERROR result.
            return RunResult(
                input_id=input_id,
                status=RunStatus.ERROR,
                detail=f"runner error: {type(exc).__name__}: {exc}",
            )

    futures = []
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        try:
            for input_id, payload in items:
                futures.append(pool.submit(work, input_id, payload))
            return [future.result() for future in futures]
        finally:
            # If collection aborted early (a runner raised), cancel everything
            # that has not started yet instead of letting it run.
            for future in futures:
                future.cancel()


class FixtureRunner(Runner):
    """TEST-ONLY MOCK RUNNER — never use against real or untrusted code.

    This runner exists solely so the fuzzing pipeline (seeds -> execution ->
    crash detection -> dedupe -> minimization) can be proven end to end by the
    test suite without any sandbox. It executes ONLY the fixed, in-repo
    fixture callables registered in ``fixtures.FIXTURE_TARGETS``:

    - it refuses any target name that is not in that registry;
    - it ignores ``harness_source`` completely (fixtures are plain functions);
    - it runs in-process because the fixtures are our own trusted code.

    For any real target, use ``E2BSandboxRunner`` (sandbox-only, fail-closed).

    Timeout honesty: in-process code cannot be forcibly stopped, so a fixture
    that exceeds ``timeout_s`` is reported as TIMEOUT after the fact, based
    on measured duration. The fixtures used by the tests always return
    quickly; this is a best-effort guard, not isolation.
    """

    def __init__(self, target_name: str):
        from .fixtures import FIXTURE_TARGETS

        # No registry override parameter: the only callables this runner can
        # ever invoke are the fixed in-repo fixtures, so the test-only safety
        # claim cannot be widened by a caller-supplied mapping.
        if target_name not in FIXTURE_TARGETS:
            raise UnknownFixtureError(
                f"fixture target {target_name!r} is not registered; "
                f"known fixtures: {sorted(FIXTURE_TARGETS)}"
            )
        self._target_name = target_name
        self._target = FIXTURE_TARGETS[target_name]

    @property
    def target_name(self) -> str:
        return self._target_name

    def run_input(
        self,
        harness_source: str,
        input_id: str,
        payload: bytes,
        timeout_s: float,
        deadline: Optional[float] = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> RunResult:
        # harness_source, deadline, and clock are intentionally unused:
        # fixtures are plain functions and in-process execution cannot be
        # preempted.
        _require_finite_positive("timeout_s", timeout_s)
        if not isinstance(payload, (bytes, bytearray)):
            raise TypeError(f"payload must be bytes, got {type(payload).__name__}")
        payload = bytes(payload)
        start = time.perf_counter()
        exit_code = 0
        stderr = ""
        crashed = False
        try:
            self._target(payload)
        except Exception:
            crashed = True
            exit_code = 1
            stderr = traceback.format_exc()
        duration_ms = (time.perf_counter() - start) * 1000.0
        if duration_ms > timeout_s * 1000.0:
            # Best-effort post-hoc timeout detection (see class docstring).
            return RunResult(
                input_id=input_id,
                status=RunStatus.TIMEOUT,
                exit_code=None,
                crashed=False,
                stderr_excerpt=stderr_excerpt(stderr),
                duration_ms=duration_ms,
                detail="fixture exceeded per-input timeout (post-hoc detection)",
            )
        return RunResult(
            input_id=input_id,
            status=RunStatus.CRASH if crashed else RunStatus.OK,
            exit_code=exit_code,
            crashed=crashed,
            stderr_excerpt=stderr_excerpt(stderr),
            duration_ms=duration_ms,
            signature=signature_from_stderr(stderr, exit_code) if crashed else None,
        )
