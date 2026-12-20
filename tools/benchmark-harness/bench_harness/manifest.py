"""Sample manifest validation.

A hand-rolled validator (stdlib only) for benchmark manifests. The
companion ``manifest.schema.json`` documents the same shape; the
validator does not load it.

Safety rules:
- inline content is rejected: a sample key named ``code``, ``content``,
  ``diff``, ``patch``, ``source``, or ``body`` is a validation error;
- unknown keys anywhere are errors (strict schema);
- ``content_ref`` is an opaque string: the validator NEVER opens it.
"""

import json
import re
from dataclasses import dataclass, field
from typing import Any

MANIFEST_VERSION = 1
ALLOWED_SYSTEMS = ("veriforge", "coderabbit", "greptile")
ALLOWED_KINDS = ("bug", "security", "trap", "clean")
ALLOWED_SOURCE_TYPES = ("held_out", "public", "synthetic")
INLINE_CONTENT_KEYS = ("code", "content", "diff", "patch", "source", "body")
REQUIRED_TOP_LEVEL = ("version", "benchmark_id", "freeze_ref", "systems", "samples")
REQUIRED_SAMPLE_KEYS = ("sample_id", "language", "kind", "source_type", "content_ref")

# CR/LF, other control characters, and lone surrogates never survive
# into a generated single-line field. A lone surrogate (for example
# from a JSON "\ud800" escape) cannot be encoded as UTF-8 and would
# crash every stdout/file output path, so it is treated exactly like
# a control character.
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]")


def sanitize_single_line(value: Any) -> str:
    """Render a manifest value as one safe line of output text.

    CR/LF, other control characters, and lone surrogates are replaced
    with spaces and the result is stripped, so a hostile value (for
    example a ``benchmark_id`` full of newlines, or one carrying a
    lone surrogate that no UTF-8 writer could encode) can never forge
    extra lines in generated output such as adjudication sheets and
    run plans, and can never crash an output writer. Callers that
    embed the result in Markdown must additionally escape markup
    characters.
    """
    return _CONTROL_CHARS_RE.sub(" ", str(value)).strip()


def _control_placeholder(match: re.Match) -> str:
    return "".join(f"\\u{ord(ch):04X}" for ch in match.group(0))


def render_control_placeholders(value: Any) -> str:
    """Render a value as one line with visible ``\\uXXXX`` placeholders.

    Each control character (CR/LF included, plus the Unicode line
    separators U+2028/U+2029) and each lone surrogate (U+D800 through
    U+DFFF, which no UTF-8 writer can encode) is replaced by a visible
    placeholder, so the result is single-line, always encodable as
    UTF-8, and can never forge a row or a log line, while two values
    that differ only by such characters stay distinguishable, unlike
    :func:`sanitize_single_line`. Literal backslashes are escaped
    first (one backslash renders as two), so a literal ``\\uXXXX``
    text sequence in a value can never collide with a generated
    placeholder: the mapping from value to rendered form stays
    injective.
    """
    text = str(value).replace("\\", "\\\\")
    return _CONTROL_CHARS_RE.sub(_control_placeholder, text)


def parse_json_stream(handle, subject: str) -> Any:
    """Parse one whole JSON document from an open text handle, safely.

    ``json.load`` raises ``RecursionError`` for a document nested more
    deeply than the interpreter recursion limit and a plain
    ``ValueError`` (not a ``JSONDecodeError``) for an integer beyond
    the interpreter digit limit; both become a clean invalid-JSON
    ``ValueError`` naming ``subject``, so no whole-file loader can
    crash on a crafted document. ``UnicodeDecodeError`` passes through
    so the loaders can report it as an encoding problem.
    """
    try:
        return json.load(handle)
    except UnicodeDecodeError:
        raise
    except ValueError as exc:
        # json.JSONDecodeError and the interpreter's digit-limit
        # ValueError ("Exceeds the limit (4300 digits) ...") both mean
        # the document is not valid JSON for this loader.
        raise ValueError(f"{subject} is not valid JSON: {exc}") from exc
    except RecursionError as exc:
        raise ValueError(
            f"{subject} is not valid JSON: nested too deeply to parse"
        ) from exc


@dataclass
class ManifestValidation:
    """Validation outcome: validity, path-qualified errors, and counts."""

    valid: bool
    errors: list = field(default_factory=list)
    counts: dict = field(default_factory=dict)

    def error_paths(self) -> list[str]:
        """Return the JSON paths of all errors, in reported order."""
        return [e["path"] for e in self.errors]


def _err(errors: list, path: str, message: str) -> None:
    errors.append({"path": path, "message": message})


def _non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and value.strip() != ""


def _empty_counts() -> dict:
    return {"language": {}, "kind": {}, "source_type": {}}


def _bump(counts: dict, group: str, key: str) -> None:
    bucket = counts[group]
    bucket[key] = bucket.get(key, 0) + 1


def validate_manifest(data: Any) -> ManifestValidation:
    """Validate a parsed manifest document.

    Returns a :class:`ManifestValidation` with every error qualified by
    its JSON path (``$.samples[2].kind``) and counts by language, kind,
    and source_type over the samples that carry valid values.
    """
    errors: list = []
    counts = _empty_counts()
    if not isinstance(data, dict):
        _err(errors, "$", "manifest root must be a JSON object")
        return ManifestValidation(False, errors, counts)
    for key in sorted(data):
        if key not in REQUIRED_TOP_LEVEL:
            # Raw JSON keys reach printed error paths; they are
            # sanitized to one line so a hostile key can never forge
            # log lines on stderr.
            _err(
                errors,
                f"$.{render_control_placeholders(key)}",
                "unknown top-level field (strict schema)",
            )
    for required in REQUIRED_TOP_LEVEL:
        if required not in data:
            _err(errors, f"$.{required}", f"missing required top-level field '{required}'")

    version = data.get("version")
    if "version" in data and (isinstance(version, bool) or not isinstance(version, int)):
        _err(errors, "$.version", "version must be an integer")
    elif version != MANIFEST_VERSION:
        _err(errors, "$.version", f"version must be {MANIFEST_VERSION}, got {version!r}")

    if "benchmark_id" in data and not _non_empty_str(data.get("benchmark_id")):
        _err(errors, "$.benchmark_id", "benchmark_id must be a non-empty string")
    if "freeze_ref" in data and not _non_empty_str(data.get("freeze_ref")):
        _err(errors, "$.freeze_ref", "freeze_ref must be a non-empty string")

    systems = data.get("systems")
    if "systems" in data:
        if not isinstance(systems, list) or not systems:
            _err(errors, "$.systems", "systems must be a non-empty list")
        else:
            seen: set[str] = set()
            for i, system in enumerate(systems):
                path = f"$.systems[{i}]"
                if not isinstance(system, str) or system not in ALLOWED_SYSTEMS:
                    _err(
                        errors,
                        path,
                        f"system must be one of {list(ALLOWED_SYSTEMS)}, got {system!r}",
                    )
                elif system in seen:
                    _err(errors, path, f"duplicate system entry '{system}'")
                else:
                    seen.add(system)

    samples = data.get("samples")
    if "samples" in data:
        if not isinstance(samples, list):
            _err(errors, "$.samples", "samples must be a list")
        else:
            _validate_samples(samples, errors, counts)

    return ManifestValidation(not errors, errors, counts)


def _validate_samples(samples: list, errors: list, counts: dict) -> None:
    seen_ids: set[str] = set()
    for i, sample in enumerate(samples):
        base = f"$.samples[{i}]"
        if not isinstance(sample, dict):
            _err(errors, base, "sample must be a JSON object")
            continue
        for key in sorted(sample):
            if key in INLINE_CONTENT_KEYS:
                _err(
                    errors,
                    f"{base}.{key}",
                    f"inline content key '{key}' is forbidden; "
                    "samples must carry a content_ref only",
                )
            elif key not in REQUIRED_SAMPLE_KEYS:
                # Same as top level: keys are sanitized before they
                # reach a printed error path.
                _err(
                    errors,
                    f"{base}.{render_control_placeholders(key)}",
                    "unknown sample field (strict schema)",
                )
        for required in REQUIRED_SAMPLE_KEYS:
            if required not in sample:
                _err(errors, f"{base}.{required}", f"missing required sample field '{required}'")
        sample_id = sample.get("sample_id")
        if "sample_id" in sample:
            if not _non_empty_str(sample_id):
                _err(errors, f"{base}.sample_id", "sample_id must be a non-empty string")
            elif sample_id in seen_ids:
                _err(
                    errors,
                    f"{base}.sample_id",
                    f"duplicate sample_id '{render_control_placeholders(sample_id)}'",
                )
            else:
                seen_ids.add(sample_id)
        if "language" in sample:
            language = sample.get("language")
            if not _non_empty_str(language):
                _err(errors, f"{base}.language", "language must be a non-empty string")
            else:
                _bump(counts, "language", language)
        kind = sample.get("kind")
        if "kind" in sample:
            if kind not in ALLOWED_KINDS:
                _err(
                    errors,
                    f"{base}.kind",
                    f"kind must be one of {list(ALLOWED_KINDS)}, got {kind!r}",
                )
            else:
                _bump(counts, "kind", kind)
        source_type = sample.get("source_type")
        if "source_type" in sample:
            if source_type not in ALLOWED_SOURCE_TYPES:
                _err(
                    errors,
                    f"{base}.source_type",
                    f"source_type must be one of {list(ALLOWED_SOURCE_TYPES)}, "
                    f"got {source_type!r}",
                )
            else:
                _bump(counts, "source_type", source_type)
        if "content_ref" in sample and not _non_empty_str(sample.get("content_ref")):
            _err(errors, f"{base}.content_ref", "content_ref must be a non-empty string")


def load_manifest_document(path: str) -> Any:
    """Load a manifest JSON file once, with clean errors.

    A leading UTF-8 BOM is accepted. Raises ValueError when the file
    cannot be read, decoded, or parsed — including the plain
    ``RecursionError``/digit-limit cases handled by
    :func:`parse_json_stream`, so a crafted document is never a crash.
    The returned document is NOT validated; callers pass it to
    :func:`validate_manifest` and use that same object afterwards, so a
    file changed between the load and the validation can never be used
    unvalidated.
    """
    try:
        with open(path, "r", encoding="utf-8-sig") as handle:
            return parse_json_stream(handle, "manifest")
    except OSError as exc:
        # The OSError text embeds the caller-supplied path; it is
        # rendered single-line so a hostile path cannot forge log lines.
        raise ValueError(f"cannot read manifest: {render_control_placeholders(exc)}") from exc
    except UnicodeDecodeError as exc:
        raise ValueError(f"manifest is not valid UTF-8: {exc}") from exc


def validate_manifest_file(path: str) -> ManifestValidation:
    """Load and validate a manifest JSON file.

    A file that is unreadable, undecodable, or unparseable (including
    one nested too deeply to parse) is reported as an invalid manifest
    with a clear error, never a crash. ``content_ref`` values are never
    opened.
    """
    try:
        data = load_manifest_document(path)
    except ValueError as exc:
        return ManifestValidation(
            False, [{"path": "$", "message": str(exc)}], _empty_counts()
        )
    return validate_manifest(data)
