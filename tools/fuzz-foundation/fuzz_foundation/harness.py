"""Harness/seed generation scaffolding.

This module contains:

- ``TargetSpec``: a plain description of a fuzzing target.
- ``build_prompt``: a pure function that renders a deterministic, structured
  prompt asking a model for (a) a fuzz harness and (b) seed inputs.
- ``ModelClient`` protocol plus two implementations:
  * ``MockModel`` — the default. Fully deterministic, offline, and free: it
    never performs any network call and never spends anything. Tests use it.
  * ``RealModelAdapter`` — an explicit opt-in bridge to a real provider.
    Fail-closed: it refuses to run unless constructed with ``enabled=True``,
    an injected backend callable, and the environment flag
    ``FUZZ_FOUNDATION_ALLOW_REAL_MODEL=1``. Tests never enable it.
"""

import hashlib
from dataclasses import dataclass
from typing import Callable, Mapping, Optional, Protocol, runtime_checkable


class HarnessError(ValueError):
    """Raised for invalid target specs or model misuse."""


@dataclass(frozen=True)
class TargetSpec:
    """Description of the code to fuzz.

    Attributes:
        name: Short target name.
        language: Implementation language of the target.
        entry_point: Signature of the entry point to call.
        input_format: Notes on how raw input bytes map to the entry point's
            parameters (framing, encodings, constraints).
        source_excerpt: Optional source excerpt the model may reference.
    """

    name: str
    language: str
    entry_point: str
    input_format: str
    source_excerpt: str = ""


@dataclass(frozen=True)
class GenerationResult:
    """What a model returns for a fuzz task.

    Attributes:
        harness_source: Source text of the generated fuzz harness.
        seeds: Seed input bytes, deterministic for the mock model.
    """

    harness_source: str
    seeds: list  # list[bytes]


_PROMPT_TEMPLATE = """\
FUZZ TASK: produce one fuzz harness and a set of seed inputs for the target below.

TARGET
- name: {name}
- language: {language}
- entry point: {entry_point}
- input format: {input_format}
{source_excerpt_block}
CONSTRAINTS
1. SANDBOX-ONLY EXECUTION: the harness will run exclusively inside an isolated
   sandbox VM. It must not depend on any host state, filesystem paths, or tools
   outside the sandbox.
2. NO NETWORK: the harness and seeds must not open sockets, make HTTP calls,
   or otherwise use the network. The sandbox has no internet access.
3. DETERMINISTIC SEEDS: every seed must be deterministic and reproducible. No
   randomness unless it comes from a fixed, recorded seed.
4. Standard library only for the target language; no third-party packages.
5. No secrets, credentials, tokens, or personally identifying data in the
   harness or the seeds.
6. The harness must treat input bytes as untrusted data and must not execute
   them as code.

DELIVERABLES
(a) A fuzz harness: a program/function that, given one raw input (bytes),
    feeds it to the target entry point and exits nonzero on failure.
(b) Seed inputs: a compact set of interesting starting inputs, including empty
    input, boundary values, and format-aware edge cases derived from the
    input format notes above.

OUTPUT FORMAT
Return exactly one JSON object, no prose, in the form:
{{
  "harness_source": "<full harness source as a JSON string>",
  "seeds": ["<base64 of seed bytes>", ...]
}}
"""


def build_prompt(spec: TargetSpec) -> str:
    """Render the deterministic fuzz-task prompt for a target.

    Pure function of the spec: identical specs always produce identical
    prompts, with no timestamps or ambient state.
    """
    for field_name, value in (
        ("name", spec.name),
        ("language", spec.language),
        ("entry_point", spec.entry_point),
        ("input_format", spec.input_format),
    ):
        if not isinstance(value, str) or not value.strip():
            raise HarnessError(f"TargetSpec.{field_name} must be a non-empty string")
    if spec.source_excerpt is not None and not isinstance(spec.source_excerpt, str):
        raise HarnessError("TargetSpec.source_excerpt must be a string or None")
    if spec.source_excerpt:
        excerpt = "\n".join("    " + line for line in spec.source_excerpt.splitlines())
        source_excerpt_block = "- source excerpt:\n" + excerpt + "\n"
    else:
        source_excerpt_block = ""
    return _PROMPT_TEMPLATE.format(
        name=spec.name.strip(),
        language=spec.language.strip(),
        entry_point=spec.entry_point.strip(),
        input_format=spec.input_format.strip(),
        source_excerpt_block=source_excerpt_block,
    )


@runtime_checkable
class ModelClient(Protocol):
    """Interface for anything that can answer a fuzz-task prompt."""

    def generate(self, prompt: str) -> GenerationResult:
        ...


# Canonical probe seeds the mock model always includes. These are standard
# fuzzing probes: empty input, zero/one-filled buffers, a magic marker, and an
# oversized length-prefix boundary probe.
_MOCK_BASE_PROBES = (
    b"",
    b"\x00" * 8,
    b"\xff" * 8,
    b"FUZZ",
    b"\xff\xff\x00\x00",
)

_MOCK_HARNESS_TEMPLATE = '''\
# Canned stub harness produced by the deterministic mock model.
# This is NOT a real generated harness; it exists so the pipeline can be
# exercised end to end without any model call. Replace via RealModelAdapter
# (explicit opt-in) or a sandboxed model run.
def fuzz_target(data: bytes) -> int:
    # prompt digest: {prompt_digest}
    if not isinstance(data, (bytes, bytearray)):
        return 2
    return 0
'''


class MockModel:
    """Deterministic mock model — the default ModelClient.

    ``generate`` derives everything from the prompt text plus an optional
    fixed integer seed: the same prompt always yields the same harness text
    and the same seed bytes. It performs no I/O, makes no network calls, and
    spends nothing. It is the only model implementation the test suite uses.
    """

    # Upper bound keeps allocation bounded and the per-seed index byte-sized.
    MAX_EXTRA_SEEDS = 256

    def __init__(self, *, seed: int = 0, extra_seed_count: int = 4):
        if not isinstance(extra_seed_count, int) or isinstance(extra_seed_count, bool):
            raise HarnessError("extra_seed_count must be an integer")
        if extra_seed_count < 0 or extra_seed_count > self.MAX_EXTRA_SEEDS:
            raise HarnessError(
                f"extra_seed_count must be between 0 and {self.MAX_EXTRA_SEEDS}"
            )
        self._seed = seed
        self._extra_seed_count = extra_seed_count

    @property
    def seed(self) -> int:
        return self._seed

    def generate(self, prompt: str) -> GenerationResult:
        if not isinstance(prompt, str):
            raise HarnessError("prompt must be a string")
        digest = hashlib.sha256(f"mock-model:{self._seed}:{prompt}".encode("utf-8")).digest()
        seeds = list(_MOCK_BASE_PROBES)
        for i in range(self._extra_seed_count):
            chunk = hashlib.sha256(digest + bytes([i])).digest()[:16]
            seeds.append(chunk)
        harness = _MOCK_HARNESS_TEMPLATE.format(prompt_digest=digest.hex()[:16])
        return GenerationResult(harness_source=harness, seeds=seeds)


class RealModelDisabledError(RuntimeError):
    """Raised when the real model path is used without explicit opt-in."""


class RealModelAdapter:
    """Explicit opt-in bridge to a real model provider.

    Fail-closed by construction: ``generate`` raises RealModelDisabledError
    unless ALL of the following hold:

    1. the adapter was constructed with ``enabled=True``;
    2. a backend callable was injected at construction time;
    3. the environment variable ``FUZZ_FOUNDATION_ALLOW_REAL_MODEL`` is set
       to exactly ``1`` in the injected environment mapping.

    No HTTP client is bundled with this foundation: the caller supplies the
    backend. The default pipeline (MockModel) makes no network calls and
    spends nothing. The test suite never enables this adapter.
    """

    ENV_FLAG = "FUZZ_FOUNDATION_ALLOW_REAL_MODEL"

    def __init__(
        self,
        backend: Optional[Callable[[str], GenerationResult]],
        *,
        enabled: bool = False,
        env: Optional[Mapping[str, str]] = None,
    ):
        if enabled and backend is None:
            raise HarnessError("enabled=True requires an injected backend callable")
        self._backend = backend
        self._enabled = enabled
        self._env = env

    def _check_enabled(self) -> None:
        if not self._enabled:
            raise RealModelDisabledError(
                "real model path disabled: construct with enabled=True and an "
                "injected backend callable to opt in"
            )
        flag_value = self._env.get(self.ENV_FLAG) if self._env is not None else None
        if flag_value != "1":
            raise RealModelDisabledError(
                f"real model path disabled: set {self.ENV_FLAG}=1 in the "
                "environment to opt in"
            )

    def generate(self, prompt: str) -> GenerationResult:
        self._check_enabled()
        assert self._backend is not None  # guaranteed by the constructor
        result = self._backend(prompt)
        if not isinstance(result, GenerationResult):
            raise HarnessError(
                "real model backend must return a GenerationResult, got "
                + type(result).__name__
            )
        return result
