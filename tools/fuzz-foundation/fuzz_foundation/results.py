"""Shared result types for the fuzz foundation.

These types are deliberately free of behavior beyond plain data holding so
that every other module (runner, crash analysis, minimization) can import
them without creating import cycles.
"""

from dataclasses import dataclass
from enum import Enum


class RunStatus(Enum):
    """Terminal status of a single fuzz-input execution."""

    OK = "ok"
    CRASH = "crash"
    TIMEOUT = "timeout"
    ERROR = "error"
    SKIPPED = "skipped"


@dataclass(frozen=True)
class RunResult:
    """Structured result of executing one input against one target.

    Attributes:
        input_id: Stable identifier of the executed input.
        status: Terminal classification of the run.
        exit_code: Process exit code, or None when not applicable.
        crashed: True only when status is CRASH.
        stderr_excerpt: Tail of captured stderr (bounded length).
        duration_ms: Wall-clock duration of the execution in milliseconds.
        detail: Free-form runner note (e.g. why an input was skipped).
        signature: Crash signature extracted from the full stderr before
            excerpt truncation, or None when not a crash / not extracted.
    """

    input_id: str
    status: RunStatus
    exit_code: int | None = None
    crashed: bool = False
    stderr_excerpt: str = ""
    duration_ms: float = 0.0
    detail: str = ""
    signature: str | None = None


@dataclass(frozen=True)
class ExecOutcome:
    """Raw outcome of one execution inside a sandbox.

    Attributes:
        exit_code: Exit code reported by the sandbox process, or None when
            the process produced no exit code (e.g. killed).
        stderr: Full captured stderr text.
        timed_out: True when the sandbox reported a per-input timeout.
        duration_s: Wall-clock duration of the execution in seconds.
    """

    exit_code: int | None
    stderr: str = ""
    timed_out: bool = False
    duration_s: float = 0.0
