"""Delta-debugging minimization of crashing inputs.

``ddmin`` implements a ddmin-style reducer over raw input bytes: it repeatedly
removes chunks while an injected predicate ("does this still crash with the
same signature?") keeps returning True. It always terminates: the loop is
bounded by both the chunk granularity and a hard evaluation budget.
"""

import itertools
from dataclasses import dataclass
from typing import Callable

from .crash import crash_signature
from .results import RunStatus
from .runner import Runner


@dataclass(frozen=True)
class MinimizeResult:
    """Outcome of a minimization run.

    Attributes:
        minimized: The reduced input bytes.
        evaluations: Number of predicate evaluations performed.
        original_size: Size of the input passed in.
        minimized_size: Size of the reduced input.
        budget_exhausted: True when the evaluation budget stopped the search
            before natural convergence.
        still_reproduces: True when ``minimized`` satisfies the predicate.
    """

    minimized: bytes
    evaluations: int
    original_size: int
    minimized_size: int
    budget_exhausted: bool
    still_reproduces: bool


def ddmin(
    data: bytes,
    predicate: Callable[[bytes], bool],
    *,
    max_evaluations: int = 200,
) -> MinimizeResult:
    """Minimize ``data`` while ``predicate`` keeps returning True.

    Classic ddmin over contiguous byte chunks: first try keeping each chunk
    alone (fast reduction), then try removing single chunks (slower
    reduction), growing the chunk count when neither works. The loop
    terminates when the input is a single byte, granularity covers the whole
    input, or the evaluation budget is exhausted.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError(f"data must be bytes, got {type(data).__name__}")
    if max_evaluations < 1:
        raise ValueError("max_evaluations must be >= 1")

    state = {"evals": 0, "exhausted": False}

    def ok(chunk: bytes) -> bool:
        if state["evals"] >= max_evaluations:
            state["exhausted"] = True
            return False
        state["evals"] += 1
        return predicate(chunk)

    current = bytes(data)
    original_size = len(current)
    if not ok(current):
        # Input does not reproduce at all: nothing to minimize.
        return MinimizeResult(current, state["evals"], original_size, len(current), False, False)

    n = 2
    while len(current) >= 2:
        if state["evals"] >= max_evaluations:
            state["exhausted"] = True
            break
        chunk_len = max(1, -(-len(current) // n))  # ceil division
        chunks = [current[i : i + chunk_len] for i in range(0, len(current), chunk_len)]

        reduced = False
        # Pass 1: try keeping a single chunk.
        for chunk in chunks:
            if len(chunk) < len(current) and ok(chunk):
                current = chunk
                n = 2
                reduced = True
                break
        # Pass 2: try removing a single chunk (only meaningful when there is
        # more than one chunk).
        if not reduced and len(chunks) > 1:
            for i in range(len(chunks)):
                complement = current[: i * chunk_len] + current[(i + 1) * chunk_len :]
                if len(complement) < len(current) and ok(complement):
                    current = complement
                    n = min(n * 2, len(current))
                    reduced = True
                    break
        if reduced:
            continue
        if n >= len(current):
            break
        n = min(n * 2, len(current))

    # By the loop invariant, `current` was last assigned from a predicate-True
    # candidate (and the initial full input was verified), so it still
    # reproduces without a further evaluation.
    return MinimizeResult(
        minimized=current,
        evaluations=state["evals"],
        original_size=original_size,
        minimized_size=len(current),
        budget_exhausted=state["exhausted"],
        still_reproduces=True,
    )


def crash_predicate(
    runner: Runner,
    harness_source: str,
    expected_signature: str,
    *,
    timeout_s: float = 10.0,
    input_prefix: str = "minimize",
) -> Callable[[bytes], bool]:
    """Build a "still crashes with the same signature" predicate over a runner.

    Each candidate byte string is executed through the runner under a fresh
    input id; the predicate returns True only when the run crashes AND the
    normalized crash signature equals ``expected_signature``.
    """
    counter = itertools.count()

    def predicate(payload: bytes) -> bool:
        input_id = f"{input_prefix}-{next(counter)}"
        result = runner.run_input(harness_source, input_id, payload, timeout_s)
        if result.status is not RunStatus.CRASH:
            return False
        return crash_signature(result) == expected_signature

    return predicate
