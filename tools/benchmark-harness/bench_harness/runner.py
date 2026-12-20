"""Held-out-safe runner scaffolding.

The runner validates a manifest, sanity-checks a freeze file, and
prints the run plan. The default mode is a dry run: it never opens any
``content_ref``, never makes network calls, and succeeds even when
every content reference points at a nonexistent path.

Execution is guarded by ``--execute-benchmark``. Even with the flag,
this scaffolding refuses to execute: system adapters are unimplemented
stubs that raise a clear error, and no sample content is read.
"""

from .manifest import (
    load_manifest_document,
    parse_json_stream,
    render_control_placeholders,
    sanitize_single_line,
    validate_manifest,
)

DRY_RUN_SAFEGUARDS = (
    "dry-run only: no sample content_ref is ever opened",
    "no network calls are made",
    "execution requires the --execute-benchmark flag",
    "held-out sample content never enters the repository or the banks",
)

REFUSAL_NO_FLAG = (
    "Execution refused: --execute-benchmark was not given. "
    "This was a dry run; nothing was executed."
)

REFUSAL_NOT_IMPLEMENTED = (
    "Execution refused: system adapters are not implemented in this "
    "scaffolding. No sample content was read and nothing was executed."
)


class AdapterNotImplementedError(RuntimeError):
    """Raised by adapter stubs when execution is attempted."""


def get_adapter(system: str):
    """Return the execution adapter for a system.

    No adapter is implemented in this scaffolding; this stub exists so
    the execution guard rail is exercised before any real adapter lands.
    """
    raise AdapterNotImplementedError(
        f"adapter for system '{render_control_placeholders(system)}' "
        "not implemented in scaffolding"
    )


def load_freeze(path: str) -> dict:
    """Load a freeze file and sanity-check it.

    Raises ValueError when the file is unreadable, unparseable
    (including nested too deeply to parse, or with an integer beyond
    the interpreter digit limit), or does not contain a non-empty
    ``commit`` string.
    """
    try:
        with open(path, "r", encoding="utf-8-sig") as handle:
            data = parse_json_stream(handle, "freeze file")
    except OSError as exc:
        # The OSError text embeds the caller-supplied path; it is
        # rendered single-line so a hostile path cannot forge log lines.
        raise ValueError(
            f"cannot read freeze file: {render_control_placeholders(exc)}"
        ) from exc
    except UnicodeDecodeError as exc:
        raise ValueError(f"freeze file is not valid UTF-8: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("freeze file must contain a JSON object")
    commit = data.get("commit")
    if not isinstance(commit, str) or not commit.strip():
        raise ValueError("freeze file has no 'commit' field; refusing to run")
    return data


def build_run_plan(manifest: dict, freeze: dict) -> str:
    """Render the dry-run plan as text.

    Counts only: the systems x samples matrix size and the total planned
    calls. Sample content references are never opened or printed.
    """
    systems = manifest.get("systems", [])
    samples = manifest.get("samples", [])
    cells = len(systems) * len(samples)
    benchmark_id = sanitize_single_line(manifest.get("benchmark_id", "(missing)"))
    freeze_ref = sanitize_single_line(manifest.get("freeze_ref", "(missing)"))
    commit = sanitize_single_line(freeze.get("commit", "(missing)"))
    # System names are sanitized like the other plan fields: manifest
    # validation restricts them today, but the plan builder must not
    # trust it — a hostile name can never forge extra plan lines.
    system_names = ", ".join(sanitize_single_line(s) for s in systems)
    lines = [
        "Benchmark run plan (dry-run)",
        f"benchmark_id: {benchmark_id}",
        f"freeze_ref: {freeze_ref}",
        f"freeze commit: {commit}",
        f"systems: {len(systems)} ({system_names})",
        f"samples: {len(samples)}",
        f"matrix: {len(systems)} systems x {len(samples)} samples = {cells} cells",
        f"total planned calls: {cells}",
        "safeguards in force:",
    ]
    lines.extend(f"  - {s}" for s in DRY_RUN_SAFEGUARDS)
    return "\n".join(lines)


def run_benchmark(manifest: dict) -> None:
    """Execute the benchmark. Not implemented in this scaffolding.

    Always raises AdapterNotImplementedError before any sample content
    could be read.
    """
    for system in manifest.get("systems", []):
        get_adapter(system)
    raise AdapterNotImplementedError("no system adapter was available")


def prepare_run(manifest_path: str, freeze_path: str) -> tuple[dict, dict, str]:
    """Validate the manifest and freeze file, returning the rendered plan.

    The manifest is loaded exactly once; that same parsed object is
    validated and used to build the plan, so a file changed between a
    validation read and a plan read can never be used unvalidated.
    Raises ValueError with a clear message when either input is
    invalid; the caller maps that to a non-zero exit code.
    """
    try:
        manifest = load_manifest_document(manifest_path)
    except ValueError as exc:
        raise ValueError(f"invalid manifest:\n{exc}") from exc
    validation = validate_manifest(manifest)
    if not validation.valid:
        rendered = "\n".join(
            f"{error['path']}: {error['message']}" for error in validation.errors
        )
        raise ValueError(f"invalid manifest:\n{rendered}")
    freeze = load_freeze(freeze_path)
    return manifest, freeze, build_run_plan(manifest, freeze)
