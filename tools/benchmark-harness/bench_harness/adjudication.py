"""Blind adjudication sheet generation.

Renders a Markdown sheet with one row per sample x anonymized system.
Real system names never appear in the sheet; the name mapping is
returned separately and, at the CLI level, is written to a key file the
adjudicators never see.

Anonymization: the systems are sorted, shuffled with
``random.Random(seed)``, and labeled ``System A``, ``System B``,
``System C`` in the shuffled order. An explicit seed always yields the
same mapping. Without a seed a fresh private seed is generated with
the ``secrets`` module, so the mapping cannot be reproduced by anyone
who merely knows the system list; that seed is recorded only in the
key file, never in the sheet.
"""

import json
import random
import re
import secrets
from typing import Any, Optional

from .manifest import (
    load_manifest_document,
    parse_json_stream,
    render_control_placeholders,
    sanitize_single_line,
    validate_manifest,
)

# Bits of entropy in a generated private seed; generated with the
# ``secrets`` module whenever the caller does not pin a seed.
SEED_BITS = 128

ALLOWED_VERDICTS = ("true_positive", "false_positive", "duplicate", "missed", "not_applicable")

PUBLICATION_RULES = (
    "All failures are published; no result may be withheld.",
    "No sample may be dropped after the run.",
    "Adjudicators do not see system identities.",
    'Summary metrics stay "not measured" until adjudication completes.',
)


def generate_seed() -> int:
    """Generate a fresh private anonymization seed (``secrets`` module).

    Two sheets built without an explicit seed therefore get different
    mappings with overwhelming probability, so blindness does not
    depend on the seed being secret in the first place.
    """
    return secrets.randbits(SEED_BITS)


def anonymize_systems(
    systems: list[str], seed: Optional[int] = None
) -> dict[str, str]:
    """Return a mapping from real system name to anonymized label.

    Deterministic for a given seed: the sorted system list is shuffled
    with ``random.Random(seed)`` and labeled A, B, C in order. Without
    a seed a fresh private seed is generated (see :func:`generate_seed`);
    callers that must be able to recover the mapping later pass an
    explicit seed and record it in the key file.
    """
    if seed is None:
        seed = generate_seed()
    order = sorted(str(s) for s in systems)
    random.Random(seed).shuffle(order)
    return {name: f"System {chr(ord('A') + i)}" for i, name in enumerate(order)}


def load_manifest(path: str) -> dict:
    """Load and validate a manifest for sheet generation.

    The manifest is loaded once; that same parsed object is validated
    and returned, so a file changed between reads can never be used
    unvalidated.
    """
    try:
        data = load_manifest_document(path)
    except ValueError as exc:
        raise ValueError(f"invalid manifest:\n{exc}") from exc
    validation = validate_manifest(data)
    if not validation.valid:
        rendered = "\n".join(
            f"{error['path']}: {error['message']}" for error in validation.errors
        )
        raise ValueError(f"invalid manifest:\n{rendered}")
    return data


# Markdown markup characters that must never forge formatting, code
# spans, links, autolinks, headings, or strikethrough inside a cell.
_CELL_MD_SPECIALS = "*_`[]<>#~"

# Bare-URL and email autolink patterns (the GitHub-flavored Markdown
# extensions): a literal URL or address in a cell becomes a link in
# rendered Markdown even when every markup character is escaped,
# because the autolink pass runs on the rendered cell text, after
# escapes are processed. The characters forming the scheme separator,
# the www authority, and the email at-sign are replaced with visible
# ``\uXXXX`` placeholders (the same style as the control placeholders),
# which keeps the value readable and distinct while no literal
# ``://``, ``www.``, or ``@`` pattern survives for an autolink to form
# on. The placeholders are inserted after the backslash doubling, so a
# single backslash in the result is always generated here, never user
# text: the mapping from value to rendered cell stays injective.
_AUTOLINK_SCHEME_RE = re.compile("://")
_AUTOLINK_WWW_RE = re.compile(r"(?<![A-Za-z0-9])www\.(?=[A-Za-z0-9])", re.IGNORECASE)
_AUTOLINK_EMAIL_RE = re.compile(r"@(?=[A-Za-z0-9])")


def _break_autolinks(text: str) -> str:
    """Break bare-URL and email autolink formation, visibly.

    Each scheme separator ``://`` keeps its colon and renders its two
    slashes as placeholders, each ``www.`` authority loses its dot to
    a placeholder (keeping the case of the matched ``www``, so values
    differing only by that case stay distinguishable), and each email
    at-sign before an alphanumeric character becomes a placeholder —
    so a cell value containing a URL or an address renders as
    visible text and never as a link.
    """
    text = _AUTOLINK_SCHEME_RE.sub(lambda _: ":\\u002F\\u002F", text)
    text = _AUTOLINK_WWW_RE.sub(lambda m: m.group(0)[:-1] + "\\u002E", text)
    return _AUTOLINK_EMAIL_RE.sub(lambda _: "\\u0040", text)


def _escape_cell(value: Any) -> str:
    """Render a value as a safe Markdown table cell.

    Control characters (CR/LF and the Unicode line separators
    U+2028/U+2029 included) and lone surrogates become visible
    ``\\uXXXX`` placeholders, so a value can never forge a row while
    two values that differ only by such characters stay
    distinguishable, and the result is always encodable as UTF-8.
    Ampersand is escaped first (as ``&amp;``), so HTML entities in a
    value always render as literal text, never as markup. Backslash
    is escaped next, then ``|``, so a value like ``a\\|b`` can never
    add or forge a column; the Markdown markup characters are escaped
    so cell content always renders as plain text. Literal URLs and
    email addresses are then broken up by :func:`_break_autolinks`, so
    a bare ``https://...``, ``www....``, or ``user@host`` value can
    never become a link in rendered Markdown. Significant spaces are
    rendered by :func:`_render_significant_spaces` last, so ids that
    differ only by such spaces stay distinguishable; a literal
    U+00A0 becomes a visible ``\\u00A0`` placeholder there, before
    any ``&nbsp;`` marker is generated, so it can never render
    identically to a generated marker.
    """
    text = render_control_placeholders(value)
    text = text.replace("&", "&amp;")
    text = text.replace("\\", "\\\\").replace("|", "\\|")
    text = "".join("\\" + ch if ch in _CELL_MD_SPECIALS else ch for ch in text)
    text = _break_autolinks(text)
    return _render_significant_spaces(text)


def _render_significant_spaces(text: str) -> str:
    """Render significant spaces so distinct ids stay distinct.

    Markdown renderers trim leading and trailing spaces of a table
    cell and collapse runs of spaces, so two ids differing only by
    leading, trailing, or repeated spaces would render identically.
    Leading and trailing spaces, and every space of an internal run
    beyond the first, become ``&nbsp;`` — inserted after the
    ampersand escaping in :func:`_escape_cell`, so the entity always
    renders as a non-breaking space and never as literal text, and a
    value's own ``&nbsp;`` text stays escaped (``&amp;nbsp;``) and
    distinguishable from a generated marker. A literal U+00A0 in the
    value becomes a visible ``\\u00A0`` placeholder first, before any
    marker is generated: a rendered non-breaking space would otherwise
    be indistinguishable from a generated ``&nbsp;`` marker (the ids
    ``"s "`` and ``"s\\u00a0"`` would render alike), and the
    placeholder is inserted after the backslash escaping in
    :func:`_escape_cell`, so the value-to-text mapping stays
    injective. A value made only of
    spaces has no core, so its leading and trailing runs are the very
    same spaces: each space is rendered exactly once (rendering both
    runs would double-count every space, and ``" "`` would render
    with two markers).
    """
    text = text.replace("\u00a0", "\\u00A0")
    if not text.strip(" "):
        return "&nbsp;" * len(text)
    lead = len(text) - len(text.lstrip(" "))
    trail = len(text) - len(text.rstrip(" "))
    core = re.sub(r"(?<= ) ", "&nbsp;", text.strip(" "))
    return "&nbsp;" * lead + core + "&nbsp;" * trail


_MD_SPECIALS = "\\`*_{}[]()<>#+!~"


def _escape_markdown(text: str) -> str:
    """Escape text as safe literal Markdown (outside table cells).

    Used where a hostile manifest or plan value is interpolated into
    running Markdown text (for example the sheet header and the
    report's team assumption line) instead of a table cell: markup
    characters are backslash-escaped and bare-URL and email autolinks
    are broken by :func:`_break_autolinks` — the autolink pass runs on
    the rendered text, after escapes are processed, so escaping alone
    could not stop a literal URL from becoming a link. The break is
    applied after the backslash escaping, so a generated
    single-backslash placeholder can never collide with rendered user
    text, exactly as in :func:`_escape_cell`.
    """
    return _break_autolinks(
        "".join("\\" + ch if ch in _MD_SPECIALS else ch for ch in text)
    )


def _normalize_findings(value: Any) -> str:
    """Render a findings cell from a count or a list of finding ids."""
    if isinstance(value, bool):
        raise ValueError("findings must be an integer count or a list of ids")
    if isinstance(value, int):
        if value < 0:
            raise ValueError("findings count must be non-negative")
        return str(value)
    if isinstance(value, list):
        for item in value:
            if isinstance(item, bool) or not isinstance(item, (int, str)):
                raise ValueError("finding ids must be strings or integers")
        return str(len(value))
    raise ValueError("findings must be an integer count or a list of ids")


def load_results(path: str, manifest: dict) -> dict[str, dict[str, Any]]:
    """Load a results file: per-system, per-sample finding counts or ids.

    Shape: ``{"systems": {"<system>": {"<sample_id>": 3 | ["f-1"]}}}``.
    Unknown systems or sample ids are rejected. A leading UTF-8 BOM is
    accepted; unreadable, undecodable, or unparseable files (including
    one nested too deeply to parse) raise a clean ValueError,
    consistent with the other loaders. System and sample ids come from
    the results document, so they are rendered through
    ``render_control_placeholders`` before they reach an error message:
    a hostile id can never forge log lines.
    """
    try:
        with open(path, "r", encoding="utf-8-sig") as handle:
            data = parse_json_stream(handle, "results file")
    except OSError as exc:
        raise ValueError(
            f"cannot read results file: {render_control_placeholders(exc)}"
        ) from exc
    except UnicodeDecodeError as exc:
        raise ValueError(f"results file is not valid UTF-8: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("systems"), dict):
        raise ValueError("results file must contain a 'systems' object")
    known_systems = set(manifest.get("systems", []))
    known_samples = {s.get("sample_id") for s in manifest.get("samples", [])}
    cleaned: dict[str, dict[str, Any]] = {}
    for system, per_sample in data["systems"].items():
        if system not in known_systems:
            raise ValueError(
                f"results reference unknown system "
                f"'{render_control_placeholders(system)}'"
            )
        if not isinstance(per_sample, dict):
            raise ValueError(
                f"results for system '{render_control_placeholders(system)}' "
                "must be an object"
            )
        cleaned[system] = {}
        for sample_id, value in per_sample.items():
            if sample_id not in known_samples:
                raise ValueError(
                    f"results reference unknown sample_id "
                    f"'{render_control_placeholders(sample_id)}' "
                    f"under system '{render_control_placeholders(system)}'"
                )
            cleaned[system][sample_id] = _normalize_findings(value)
    return cleaned


def build_sheet(
    manifest: dict,
    results: Optional[dict[str, dict[str, Any]]] = None,
    seed: Optional[int] = None,
) -> tuple[str, dict[str, str]]:
    """Build the blind adjudication sheet.

    Returns ``(sheet_markdown, key_mapping)``. The sheet contains no
    real system names and never contains the seed; the mapping must go
    to a separate key file together with the seed (see
    :func:`render_key_file`). Without an explicit seed a fresh private
    seed is generated, so callers that must recover the mapping later
    pass an explicit seed (the CLI always does).
    """
    systems = [str(s) for s in manifest.get("systems", [])]
    mapping = anonymize_systems(systems, seed)
    anonymized_order = sorted(mapping.values())
    samples = manifest.get("samples", [])
    benchmark_id = manifest.get("benchmark_id", "(missing)")
    benchmark_line = _escape_markdown(sanitize_single_line(benchmark_id))
    lines = [
        "# Blind adjudication sheet",
        "",
        f"Benchmark: {benchmark_line}",
        f"Samples: {len(samples)} | Systems: {len(systems)} (anonymized)",
        "",
        "Verdict allowed values: "
        + ", ".join(ALLOWED_VERDICTS)
        + ". Leave verdict, adjudicator, and notes blank until adjudication.",
        "",
        "| sample_id | language | kind | system | findings reported | verdict | adjudicator | notes |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for sample in samples:
        for label in anonymized_order:
            real_system = next(name for name, lab in mapping.items() if lab == label)
            findings = "-"
            if results is not None:
                findings = results.get(real_system, {}).get(sample.get("sample_id"), "-")
            lines.append(
                f"| {_escape_cell(sample.get('sample_id'))} | "
                f"{_escape_cell(sample.get('language'))} | "
                f"{_escape_cell(sample.get('kind'))} | {label} | "
                f"{_escape_cell(findings)} |  |  |  |"
            )
    lines.extend(["", "## Publication rules"])
    lines.extend(f"- {rule}" for rule in PUBLICATION_RULES)
    lines.append("")
    sheet = "\n".join(lines)
    _assert_no_real_names(sheet, mapping)
    return sheet, mapping


def _assert_no_real_names(sheet: str, mapping: dict[str, str]) -> None:
    """Guard rail: refuse to emit a sheet that names a real system.

    Underscore counts as a word boundary for this check: an id like
    ``x_veriforge`` contains the system name and must be refused just
    like ``x-veriforge`` or ``x.veriforge``. A plain ``\\b`` would
    treat the underscore as a word character and miss the name, so
    the boundaries are explicit: the name must not be preceded or
    followed by an ASCII alphanumeric character. The match is
    case-insensitive: ``Veriforge`` or ``CODERABBIT`` inside a value
    names the system just as much as the canonical lowercase form,
    and case is not a disguise the blindness guarantee can afford.
    """
    for real in mapping:
        pattern = r"(?<![A-Za-z0-9])" + re.escape(real) + r"(?![A-Za-z0-9])"
        if re.search(pattern, sheet, re.IGNORECASE):
            raise ValueError(
                "internal error: real system name would appear in the sheet"
            )


def render_key_file(mapping: dict[str, str], seed: int) -> str:
    """Render the anonymization key file contents (JSON, sorted keys)."""
    payload = {
        "seed": seed,
        "mapping": {label: real for real, label in mapping.items()},
    }
    return json.dumps(payload, sort_keys=True, indent=2) + "\n"


def build_sheet_from_manifest_path(
    manifest_path: str,
    results: Optional[dict[str, dict[str, Any]]] = None,
    seed: Optional[int] = None,
) -> tuple[str, dict[str, str]]:
    """Load the manifest and build the sheet (results already loaded)."""
    manifest = load_manifest(manifest_path)
    return build_sheet(manifest, results, seed)
