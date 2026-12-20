"""fuzz_foundation — scaffolding for a sandbox-isolated fuzzing pipeline.

Public API. Safety model in one line: untrusted target code NEVER runs on
this host; the only in-process execution is the clearly-labeled TEST-ONLY
FixtureRunner, which can only call the fixed in-repo fixture functions.
"""

from .corpus import CorpusError, Seed, SeedCorpus, SeedOrigin, make_seed
from .crash import (
    CrashGroup,
    CrashRecord,
    classify_outcome,
    crash_signature,
    signature_from_stderr,
    dedupe_crashes,
    normalize_stderr,
    signature_hash,
    stderr_excerpt,
)
from .fixtures import FIXTURE_TARGETS, MAGIC, safe_parser, vulnerable_parser
from .harness import (
    GenerationResult,
    HarnessError,
    MockModel,
    ModelClient,
    RealModelAdapter,
    RealModelDisabledError,
    TargetSpec,
    build_prompt,
)
from .minimize import MinimizeResult, crash_predicate, ddmin
from .results import ExecOutcome, RunResult, RunStatus
from .runner import (
    E2BSandboxRunner,
    FixtureRunner,
    Runner,
    SANDBOX_SPEC,
    SandboxClient,
    SandboxDisabledError,
    SandboxError,
    RunnerError,
    UnknownFixtureError,
    run_parallel,
)

__version__ = "0.1.0"

__all__ = [
    "CorpusError",
    "Seed",
    "SeedCorpus",
    "SeedOrigin",
    "make_seed",
    "CrashGroup",
    "CrashRecord",
    "classify_outcome",
    "crash_signature",
    "signature_from_stderr",
    "dedupe_crashes",
    "normalize_stderr",
    "signature_hash",
    "stderr_excerpt",
    "FIXTURE_TARGETS",
    "MAGIC",
    "safe_parser",
    "vulnerable_parser",
    "GenerationResult",
    "HarnessError",
    "MockModel",
    "ModelClient",
    "RealModelAdapter",
    "RealModelDisabledError",
    "TargetSpec",
    "build_prompt",
    "MinimizeResult",
    "crash_predicate",
    "ddmin",
    "ExecOutcome",
    "RunResult",
    "RunStatus",
    "E2BSandboxRunner",
    "FixtureRunner",
    "Runner",
    "SANDBOX_SPEC",
    "SandboxClient",
    "SandboxDisabledError",
    "SandboxError",
    "RunnerError",
    "UnknownFixtureError",
    "run_parallel",
]
