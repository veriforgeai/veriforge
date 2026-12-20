# Fuzz Foundation

A self-contained fuzzing foundation lives under `tools/fuzz-foundation`.
See `tools/fuzz-foundation/README.md` for the full layout, test command, and
usage notes. This note summarizes the architecture and the safety model.

## What it is

Scaffolding for a sandbox-isolated fuzzing pipeline, Python standard library
only, with no product wiring:

- a deterministic prompt builder that asks a model for a fuzz harness and
  seed inputs for a described target;
- a validated seed corpus schema with JSON persistence and content-hash
  dedupe;
- a model-call interface whose default implementation is a deterministic,
  offline, zero-cost mock (a real model exists only behind an explicit
  opt-in constructor flag plus an environment flag);
- a runner abstraction: a real runner that executes only inside E2B
  sandboxes (fail-closed, no internet, per-input and total timeouts with
  sandbox kill, guaranteed teardown) and a TEST-ONLY in-process fixture
  runner restricted to the in-repo fixture functions;
- parallel execution with bounded workers, deterministic result ordering,
  and total-budget cutoff;
- crash classification with normalized crash signatures (exception type plus
  innermost function, numeric noise stripped), signature-hash dedupe, and
  ddmin-style input minimization under an evaluation budget.

## Safety model

Untrusted target code never executes on the host. The only real execution
path is the E2B sandbox runner, which refuses to run unless explicitly
enabled (constructor opt-in plus `FUZZ_FOUNDATION_ALLOW_E2B=1`) and never
falls back to host execution. The only in-process execution is the clearly
labeled test-only fixture runner, which can only call the fixed fixture
functions registered in the package and rejects anything else.

Tests run fully offline with the standard library `unittest`; they perform no
model calls, no sandbox calls, and require no credentials.

## Honest limits

- The real E2B path is behind an environment flag and is untested in this
  repository: no credentials were used and no sandbox was started. The
  runner's sandbox behavior is verified only against an injected fake
  client in unit tests.
- The real-model adapter ships without a backend; callers inject their own.
- No product or deployment capability is claimed: nothing outside
  `tools/fuzz-foundation` (and this note) references this package, and the
  foundation is not wired into any service.
