# Fuzz Foundation

Self-contained scaffolding for a sandbox-isolated fuzzing pipeline: prompt
generation for harness/seed creation, a validated seed corpus, a fail-closed
sandbox runner abstraction (E2B), parallel execution with budget control,
crash detection with normalized signatures, dedupe, and ddmin-style input
minimization.

This is foundation scaffolding only. It is not wired into any product,
service, or deployment, and it has no third-party dependencies (Python
standard library only).

## Layout

```
tools/fuzz-foundation/
  fuzz_foundation/
    __init__.py     Public exports
    harness.py      TargetSpec, deterministic prompt builder, ModelClient
                    protocol, MockModel (default), opt-in RealModelAdapter
    corpus.py       Seed schema (dataclass + JSON), SeedCorpus with
                    content-hash dedupe and validated save/load
    results.py      RunStatus, RunResult, ExecOutcome (shared data types)
    runner.py       Runner ABC, E2BSandboxRunner (real, fail-closed),
                    run_parallel, TEST-ONLY FixtureRunner
    crash.py        Outcome classification, normalized crash signatures,
                    signature hashing, dedupe into CrashGroups
    minimize.py     ddmin over input bytes, crash predicate builder
    fixtures.py     Deliberately vulnerable fixture + clean trap fixture
  tests/            stdlib unittest suite (see below)
  README.md         This file
```

`docs/fuzz-foundation.md` (at the repository root docs directory) is a short
architecture and safety note pointing here.

## Running the tests

From the repository root:

```
python3 -m unittest discover -s tools/fuzz-foundation/tests -t tools/fuzz-foundation
```

Verified with Python 3.12: 75 tests, all passing, well under one second.
The suite is fully offline, requires no credentials, performs no model calls
and no sandbox calls, and spends nothing.

## How the pieces fit

1. `build_prompt(TargetSpec)` renders a deterministic, structured prompt
   asking a model for a fuzz harness and seed inputs (sections: target,
   constraints, deliverables, JSON output format).
2. A `ModelClient` answers that prompt. The default is `MockModel`: pure,
   deterministic (same prompt in, same harness text and seed bytes out),
   offline, and free. `RealModelAdapter` is an explicit opt-in bridge
   (constructor flag + `FUZZ_FOUNDATION_ALLOW_REAL_MODEL=1` + injected
   backend callable); it is fail-closed and never exercised by tests.
3. Generated seeds go into a `SeedCorpus` (validated schema: id, base64
   content, origin `generated|mutated|manual`, created-at, metadata; JSON
   round-trip with strict validation; dedupe by content hash).
4. `run_parallel` executes seeds through a `Runner` with bounded worker
   concurrency, a per-input timeout, and a total time budget. Results are
   returned in input order; inputs that would start after the deadline are
   returned as `SKIPPED`.
5. `crash.py` classifies outcomes (ok / crash / timeout / error), extracts a
   normalized crash signature (exception type + innermost function; hex
   addresses, line numbers, and other numeric noise normalized away), and
   dedupes crashes into groups keyed by signature hash, keeping the smallest
   input as the representative.
6. `minimize.ddmin` reduces a crashing input while an injected predicate
   ("still crashes with the same signature", built by `crash_predicate`
   over a runner) stays true, under a hard evaluation budget, and reports
   sizes and evaluation counts.
7. `fixtures.py` provides a deliberately vulnerable parser fixture (two
   intentional crash paths: an unchecked length field and a magic-marker
   branch) and a clean trap fixture that handles the same inputs safely. The
   end-to-end proof test drives the whole pipeline on them.

## Safety model

- Untrusted target code NEVER runs on this host. The only real execution
  path is `E2BSandboxRunner`, which runs everything inside an E2B sandbox
  and is fail-closed: without `allow_real=True` at construction AND the
  environment flag `FUZZ_FOUNDATION_ALLOW_E2B=1`, every run raises
  `SandboxDisabledError`. There is no host-execution fallback, by design.
- The sandbox spec (`SANDBOX_SPEC`) has `internet=False` and the runner
  never overrides it. Per-input timeouts kill the sandbox; teardown is
  guaranteed in a `finally` block on every path, including errors.
- The only in-process execution is `FixtureRunner`, clearly labeled
  TEST-ONLY. It can only invoke the fixed, in-repo callables registered in
  `fixtures.FIXTURE_TARGETS`, refuses unknown names, and ignores harness
  source entirely — it cannot be used to run real or untrusted code. Its
  timeout reporting is post-hoc (in-process code cannot be forcibly
  stopped); the fixtures always return quickly.
- Tests never require secrets, never call a real model, and never contact
  E2B. The sandbox client is injected behind the small `SandboxClient`
  protocol; unit tests use an in-memory fake to verify fail-closed
  behavior, timeout kills, the no-internet spec, teardown guarantees,
  ordering, and budget cutoff.

## Honest limits

- The real E2B network path is untested. No credentials were used and no
  sandbox was started; the runner's E2B behavior is verified only against a
  fake client. Verify out-of-band with real credentials before use.
- `RealModelAdapter` ships without a backend; the caller must inject one.
  The default path (`MockModel`) makes no network calls and spends nothing.
- Resource limits (CPU/memory caps) are not enforced by this scaffolding;
  the `SandboxSpec` currently carries template and network settings only.
  Add provider-specific limits where the API supports them before real use.
- No product wiring yet: nothing in `platform-go`, the dashboard, packages,
  or contracts imports or calls this package.
