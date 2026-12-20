"""Cost report assembly and rendering.

Builds aggregates-only reports from parsed metering and usage records.
Raw input lines are never echoed into a report. Markdown is the default
format; ``--format json`` emits the same structure as JSON.
"""

import json
import math
import re
from typing import Any, Optional

from .adjudication import _escape_cell, _escape_markdown
from .manifest import render_control_placeholders
from .metering import REPORT_KINDS, UsageRecord
from .pricing import (
    DEFAULT_PLANS,
    _as_plan_number,
    _beyond_finite_range,
    _bound_plan_value,
    break_even_reviews,
    cost_at_quota,
    gross_margin,
    gross_margin_usd,
    team_plan_assumption,
)
from .stats import mean, median, percentile

NOT_MEASURED = "not measured"

# The cost unit a set of aggregates is expressed over. Usage records are
# per model call; records that share a review_id within a kind form one
# review unit. "mixed" covers scopes holding both kinds of unit.
UNIT_REVIEW = "review"
UNIT_MODEL_CALL = "model_call"
UNIT_MIXED = "mixed"

UNIT_LABELS = {
    UNIT_REVIEW: "per review (records grouped by review_id)",
    UNIT_MODEL_CALL: "per model call",
    UNIT_MIXED: "mixed: grouped review units and ungrouped model calls",
}

PER_CALL_WARNING = (
    "Warning: the unit-cost basis is per model call, not per review. One "
    "review can make several model calls (chunked reviews), so a "
    "per-call median or mean does not measure the cost of one review "
    "and the cost at quota, gross margin, and break-even figures are "
    "not comparable to a review quota until instrumentation emits "
    "review grouping ids (review_id) so each review can be priced as "
    "a single unit."
)

# Printed whenever an input cap stopped reading before end of file, so
# truncated (partial) input is explicit and never silent.
TRUNCATION_WARNING = (
    "Warning: a hard input cap stopped reading before end of file; the "
    "figures above cover partial input only."
)


def build_review_units(records: list[UsageRecord]) -> tuple[list[UsageRecord], str]:
    """Group usage records into the cost units used for reporting.

    Records sharing a ``review_id`` within a kind are summed into one
    review unit: costs and token counts add up, and the duration is the
    sum only when every record in the group carries one (else the unit
    has no duration). Records without a ``review_id`` stay individual
    per-model-call units.

    Returns ``(units, unit)`` where ``unit`` is ``UNIT_REVIEW`` when
    every record is grouped, ``UNIT_MODEL_CALL`` when none is, and
    ``UNIT_MIXED`` when both kinds are present. No input record is
    mutated.
    """
    groups: dict[tuple[str, str], list[UsageRecord]] = {}
    singles: list[UsageRecord] = []
    for record in records:
        if record.review_id:
            groups.setdefault((record.kind, record.review_id), []).append(record)
        else:
            singles.append(record)
    units: list[UsageRecord] = []
    for (kind, review_id), group in groups.items():
        durations = [g.duration_ms for g in group]
        duration = sum(durations) if all(d is not None for d in durations) else None
        units.append(
            UsageRecord(
                kind=kind,
                prompt_tokens=sum(g.prompt_tokens for g in group),
                cached_tokens=sum(g.cached_tokens for g in group),
                completion_tokens=sum(g.completion_tokens for g in group),
                duration_ms=duration,
                cost_usd=sum(g.cost_usd for g in group),
                review_id=review_id,
            )
        )
    units.extend(singles)
    if groups and singles:
        unit = UNIT_MIXED
    elif groups:
        unit = UNIT_REVIEW
    else:
        unit = UNIT_MODEL_CALL
    return units, unit


def aggregate_usage(
    records: list[UsageRecord], unit: str = UNIT_MODEL_CALL
) -> Optional[dict]:
    """Aggregate cost/duration/token statistics for a set of units.

    ``records`` must already be cost units (see
    :func:`build_review_units`); ``unit`` labels what one record is, so
    the per-1,000 figures are named honestly. Per-1,000 figures are
    emitted only when the scope has a single unit kind: as
    ``cost_per_1000_reviews_*`` for review units or
    ``cost_per_1000_model_calls_*`` for model calls. Mixed scopes get
    ``None`` for both, never an invented number. Duration statistics
    cover only units that carry a duration. Returns None when the
    record set is empty.
    """
    if not records:
        return None
    costs = [r.cost_usd for r in records]
    durations = [r.duration_ms for r in records if r.duration_ms is not None]
    cost_median = median(costs)
    cost_mean = mean(costs)
    per_1000_median = None if cost_median is None else cost_median * 1000
    per_1000_mean = None if cost_mean is None else cost_mean * 1000
    return {
        "record_count": len(records),
        "unit": unit,
        "cost_median_usd": cost_median,
        "cost_p95_usd": percentile(costs, 95),
        "cost_mean_usd": cost_mean,
        "cost_total_usd": sum(costs),
        "cost_per_1000_reviews_median_usd": (
            per_1000_median if unit == UNIT_REVIEW else None
        ),
        "cost_per_1000_reviews_mean_usd": (
            per_1000_mean if unit == UNIT_REVIEW else None
        ),
        "cost_per_1000_model_calls_median_usd": (
            per_1000_median if unit == UNIT_MODEL_CALL else None
        ),
        "cost_per_1000_model_calls_mean_usd": (
            per_1000_mean if unit == UNIT_MODEL_CALL else None
        ),
        "duration_ms_present_count": len(durations),
        "duration_ms_median": median(durations),
        "duration_ms_p95": percentile(durations, 95),
        "prompt_tokens_median": median([r.prompt_tokens for r in records]),
        "cached_tokens_median": median([r.cached_tokens for r in records]),
        "completion_tokens_median": median([r.completion_tokens for r in records]),
    }


def _plan_fields(plan: Any) -> dict:
    """Parameter fields of one plan entry; a non-dict entry has none.

    A plan entry that is not a JSON object (a string, a number, a
    list, ``None``) is unavailable rather than a crash: it yields no
    fields, so every figure derived from it degrades to the
    documented None marker and renders "n/a", consistent with the
    other unavailable values.
    """
    return plan if isinstance(plan, dict) else {}


def build_margin_section(usage_records: list[UsageRecord], plans: dict | None = None) -> dict:
    """Build the margin-vs-plans section.

    The unit cost basis is the overall ``pr_review`` cost when pr_review
    records exist, otherwise the overall cost across all kinds; grouped
    per-review units are preferred for the basis whenever review
    grouping ids are present. ``basis`` names the record selection and
    ``basis_unit`` the cost unit; when the basis is per model call (or
    mixes units) a warning states that the per-call figures do not
    measure the cost of one review and are not comparable to a review
    quota until instrumentation emits review grouping ids.
    With zero priced records the section reports ``not measured``
    instead of inventing numbers. The section's ``plans`` structure
    retains only the bounded, validated values the arithmetic uses —
    an unavailable plan value (non-numeric, NaN, nested, or beyond
    the finite float range) becomes the documented None marker
    (rendered "n/a"/null), so hostile raw values never reach the
    report structure, its Markdown render, or its JSON emission.
    """
    plans = plans if plans is not None else DEFAULT_PLANS
    # The report structure retains only the bounded, validated plan
    # values the arithmetic uses — coerced floats, with the documented
    # None marker ("n/a" / null) for unavailable ones — so hostile
    # raw values (nested structures, integers beyond the finite float
    # range) are never carried through to rendering or JSON emission.
    bounded_plans = {
        name: {
            field: _as_plan_number(_bound_plan_value(_plan_fields(plan).get(field)))
            for field in ("monthly_price_usd", "monthly_reviews")
        }
        for name, plan in plans.items()
    }
    section: dict = {
        "plans": bounded_plans,
        "team_assumption": team_plan_assumption(plans),
        "basis": None,
        "basis_unit": None,
        "unit_cost_median_usd": None,
        "unit_cost_p95_usd": None,
        "rows": [],
        "note": None,
        "warning": None,
    }
    if not usage_records:
        section["note"] = (
            f"margin vs plans: {NOT_MEASURED} (no priced records; nothing was invented)"
        )
        return section
    pr_review = [r for r in usage_records if r.kind == "pr_review"]
    if pr_review:
        basis_records = pr_review
        section["basis"] = "pr_review"
    else:
        basis_records = usage_records
        section["basis"] = "overall"
    units, unit = build_review_units(basis_records)
    section["basis_unit"] = unit
    if unit != UNIT_REVIEW:
        section["warning"] = PER_CALL_WARNING
    basis_agg = aggregate_usage(units, unit)
    section["unit_cost_median_usd"] = basis_agg["cost_median_usd"]
    section["unit_cost_p95_usd"] = basis_agg["cost_p95_usd"]
    unit_median = section["unit_cost_median_usd"]
    unit_p95 = section["unit_cost_p95_usd"]
    for name in sorted(plans):
        plan_fields = _plan_fields(plans[name])
        # Plan parameters are caller-supplied: the math uses the
        # bounded, validated values retained above (hostile values
        # become None and render "n/a") so a hostile plan can never
        # crash the report, while the row cells keep the original
        # values for display — bounded at this boundary: a value
        # beyond the finite float range (necessarily an integer with
        # more digits than the interpreter's str() limit), and any
        # nested structure hiding one anywhere inside it, degrades to
        # None, so no downstream str() or JSON emission ever sees a
        # huge integer. A non-dict plan entry has no fields at all
        # (see :func:`_plan_fields`), so every cell derived from it
        # degrades to None — rendered "n/a" — and a hostile plan can
        # never crash the report. An unavailable input (non-numeric,
        # NaN, or a negative quota) degrades every figure derived from
        # it to None — no figure is ever computed from an unavailable
        # value, and an indeterminate combination (both operands
        # saturated to infinity) yields None, never a fabricated NaN.
        price = bounded_plans[name]["monthly_price_usd"]
        quota = bounded_plans[name]["monthly_reviews"]
        cost_median = cost_at_quota(unit_median, quota)
        cost_p95 = cost_at_quota(unit_p95, quota)
        section["rows"].append(
            {
                "plan": name,
                "monthly_price_usd": _bound_plan_value(plan_fields.get("monthly_price_usd")),
                "monthly_reviews": _bound_plan_value(plan_fields.get("monthly_reviews")),
                "cost_at_full_quota_median_usd": cost_median,
                "cost_at_full_quota_p95_usd": cost_p95,
                "gross_margin_usd": gross_margin_usd(price, cost_median),
                "gross_margin_pct": gross_margin(price, cost_median),
                "break_even_reviews": break_even_reviews(price, unit_median),
                "free_plan_cost_exposure_usd": (
                    cost_median if price == 0 else None
                ),
            }
        )
    return section


def build_cost_report(
    *,
    metering_records: list,
    metering_sources: list[dict],
    metering_malformed_count: int,
    usage_records: list[UsageRecord],
    usage_malformed_count: int,
    usage_clamped_count: int,
    metering_input_truncated: bool = False,
    usage_input_truncated: bool = False,
    plans: dict | None = None,
) -> dict:
    """Assemble the full cost report as a plain dict.

    Records that share a ``review_id`` within a kind are grouped into
    single review units before aggregation; the aggregates state which
    unit they are expressed over (per review or per model call).
    ``metering_input_truncated``/``usage_input_truncated`` mark input
    files a hard cap stopped reading before end of file; the report
    carries the flags so partial input is never presented as complete.
    """
    by_kind = {}
    for kind in REPORT_KINDS:
        kind_records = [r for r in usage_records if r.kind == kind]
        units, unit = build_review_units(kind_records)
        by_kind[kind] = aggregate_usage(units, unit)
    chars = [m.input_chars for m in metering_records]
    per_plan: dict[str, int] = {}
    for m in metering_records:
        per_plan[m.plan] = per_plan.get(m.plan, 0) + 1
    overall_units, overall_unit = build_review_units(usage_records)
    report = {
        "report_kind": "cost-report",
        "metering": {
            "unpriced": True,
            "note": (
                "platform metering lines carry no token counts and no "
                "duration; they are reported unpriced and never assigned "
                "a fabricated cost"
            ),
            "sources": metering_sources,
            "record_count": len(metering_records),
            "malformed_line_count": metering_malformed_count,
            "input_truncated": metering_input_truncated,
            "per_plan_counts": dict(sorted(per_plan.items())),
            "input_chars_median": median(chars),
            "input_chars_p95": percentile(chars, 95),
        },
        "usage": {
            "priced_record_count": len(usage_records),
            "malformed_line_count": usage_malformed_count,
            "clamped_cached_warning_count": usage_clamped_count,
            "input_truncated": usage_input_truncated,
            "by_kind": by_kind,
            "overall": aggregate_usage(overall_units, overall_unit),
        },
        "margin": build_margin_section(usage_records, plans),
    }
    if not usage_records:
        report["usage"]["note"] = f"priced usage: {NOT_MEASURED} (no valid priced records)"
    if not metering_records:
        report["metering"]["note"] = (
            "platform metering: no source found or no valid lines; "
            f"{NOT_MEASURED}"
        )
    return report


def _fmt(value, digits: int = 6) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, float):
        return f"{value:.{digits}f}"
    if isinstance(value, int):
        # Backstop behind the plan boundary: an integer beyond the
        # finite float range is the only class with more digits than
        # the interpreter's str() limit, so it degrades to "n/a"
        # instead of crashing the render.
        if _beyond_finite_range(value):
            return "n/a"
        return str(value)
    # Backstop behind the plan boundary: a huge integer hiding
    # anywhere inside a nested value would crash this str() render;
    # the whole value degrades to "n/a" instead.
    if _contains_beyond_finite_range(value):
        return "n/a"
    # Anything else (a hostile plan parameter) is rendered as safe
    # literal text, never formatted as a number.
    return render_control_placeholders(value)


def _contains_beyond_finite_range(value) -> bool:
    """True when an integer beyond the finite float range hides in value.

    The plan boundary degrades such integers (and any structure
    holding them) before rendering; this is the render-side backstop
    that audits the same class recursively: a huge integer anywhere
    inside a nested value — as a list item, a dict value, or a dict
    key — would crash the ``str()`` renders and the JSON emission, so
    the caller degrades the whole value instead.
    """
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return _beyond_finite_range(value)
    if isinstance(value, dict):
        return any(
            _contains_beyond_finite_range(key) or _contains_beyond_finite_range(item)
            for key, item in value.items()
        )
    if isinstance(value, (list, tuple, set, frozenset)):
        return any(_contains_beyond_finite_range(item) for item in value)
    return False


def _fmt_cell(value, digits: int = 6) -> str:
    """Render any report value as a safe Markdown table cell.

    Every value that enters a report table cell goes through here.
    Numbers and None are formatted by :func:`_fmt` and the result is
    escaped by the cell escaper (a no-op for plain digits and "n/a");
    a value hiding a huge integer anywhere inside a nested structure
    degrades to "n/a" (the render-side backstop behind the plan
    boundary); anything else (a hostile plan parameter) skips number
    formatting and is escaped directly from the raw value, so
    control-character placeholders are generated exactly once and a
    hostile value can never forge a column, a row, or markup even
    after formatting.
    """
    if value is None or isinstance(value, (int, float)):
        return _escape_cell(_fmt(value, digits))
    if _contains_beyond_finite_range(value):
        return _escape_cell("n/a")
    return _escape_cell(value)


def _fmt_plan_counts(counts: dict) -> str:
    """Render per-plan record counts as safe literal Markdown text.

    Plan names come from the input records, so each is escaped as a
    table-cell-safe literal; a hostile name can never forge markup or
    columns the way a plain ``str(dict)`` render could.
    """
    if not counts:
        return "n/a"
    return ", ".join(f"{_escape_cell(name)}: {count}" for name, count in counts.items())


def _code_span(text: str) -> str:
    """Render text as a Markdown code span that backticks cannot break.

    The delimiter is one backtick longer than the longest backtick run
    inside the text, and the content is space-padded when it starts or
    ends with a backtick, so a hostile value (for example a metering
    source path) always renders verbatim inside the span.
    """
    runs = re.findall(r"`+", text)
    delim = "`" * (max((len(r) for r in runs), default=0) + 1)
    content = f" {text} " if text.startswith("`") or text.endswith("`") else text
    return f"{delim}{content}{delim}"


def _usage_table(title: str, agg: Optional[dict]) -> list[str]:
    lines = [f"### {title}"]
    if agg is None:
        lines.append(f"{NOT_MEASURED} (no records)")
        lines.append("")
        return lines
    if agg["unit"] == UNIT_REVIEW:
        per_1000_rows = [
            ("Cost per 1,000 reviews, median-based (USD)", agg["cost_per_1000_reviews_median_usd"]),
            ("Cost per 1,000 reviews, mean-based (USD)", agg["cost_per_1000_reviews_mean_usd"]),
        ]
    elif agg["unit"] == UNIT_MODEL_CALL:
        per_1000_rows = [
            (
                "Cost per 1,000 model calls, median-based (USD)",
                agg["cost_per_1000_model_calls_median_usd"],
            ),
            (
                "Cost per 1,000 model calls, mean-based (USD)",
                agg["cost_per_1000_model_calls_mean_usd"],
            ),
        ]
    else:
        per_1000_rows = [
            ("Cost per 1,000 (omitted: mixed review and model-call units)", None),
        ]
    lines.extend(
        [
            "| Metric | Value |",
            "|---|---|",
            f"| Unit | {_fmt_cell(UNIT_LABELS[agg['unit']])} |",
            f"| Unit count | {_fmt_cell(agg['record_count'])} |",
            f"| Cost median (USD) | {_fmt_cell(agg['cost_median_usd'])} |",
            f"| Cost p95 (USD) | {_fmt_cell(agg['cost_p95_usd'])} |",
            f"| Cost mean (USD) | {_fmt_cell(agg['cost_mean_usd'])} |",
            f"| Cost total (USD) | {_fmt_cell(agg['cost_total_usd'])} |",
        ]
    )
    lines.extend(f"| {label} | {_fmt_cell(value)} |" for label, value in per_1000_rows)
    lines.extend(
        [
            f"| Duration median (ms) | {_fmt_cell(agg['duration_ms_median'])} |",
            f"| Duration p95 (ms) | {_fmt_cell(agg['duration_ms_p95'])} |",
            f"| Prompt tokens median | {_fmt_cell(agg['prompt_tokens_median'])} |",
            f"| Cached tokens median | {_fmt_cell(agg['cached_tokens_median'])} |",
            f"| Completion tokens median | {_fmt_cell(agg['completion_tokens_median'])} |",
        ]
    )
    lines.append("")
    return lines


def render_cost_report_markdown(report: dict) -> str:
    """Render the cost report dict as Markdown (aggregates only)."""
    lines = ["# Cost report", ""]
    metering = report["metering"]
    lines.append("## Platform metering (unpriced)")
    lines.append(metering["note"])
    lines.append("")
    for source in metering["sources"]:
        # The path and origin come from the invocation environment.
        # Control characters in the path become visible placeholders
        # (single line), the path sits in a backtick-proof code span,
        # and the origin is escaped, so a hostile value can never
        # forge markup or lines.
        lines.append(
            f"- source: {_code_span(render_control_placeholders(source['path']))} "
            f"({_escape_cell(source['origin'])})"
        )
    if not metering["sources"]:
        lines.append("- source: none found")
    lines.extend(
        [
            f"- record count: {metering['record_count']}",
            f"- malformed lines skipped: {metering['malformed_line_count']}",
            f"- per-plan counts: {_fmt_plan_counts(metering['per_plan_counts'])}",
            f"- input_chars median: {_fmt(metering['input_chars_median'])}",
            f"- input_chars p95: {_fmt(metering['input_chars_p95'])}",
        ]
    )
    if metering.get("input_truncated"):
        lines.append(f"- {TRUNCATION_WARNING}")
    lines.append("")
    usage = report["usage"]
    lines.append("## Priced usage")
    if "note" in usage:
        lines.append(usage["note"])
        lines.append("")
    lines.append(
        f"Records: {usage['priced_record_count']}, "
        f"malformed lines skipped: {usage['malformed_line_count']}, "
        f"cached-clamp warnings: {usage['clamped_cached_warning_count']}"
    )
    if usage.get("input_truncated"):
        lines.append("")
        lines.append(TRUNCATION_WARNING)
    lines.append("")
    for kind in REPORT_KINDS:
        lines.extend(_usage_table(f"Kind: {kind}", usage["by_kind"][kind]))
    lines.extend(_usage_table("Overall (all priced kinds)", usage["overall"]))
    margin = report["margin"]
    lines.append("## Margin vs plans")
    basis = margin["basis"]
    if basis is None:
        lines.append(f"Unit-cost basis: {NOT_MEASURED}.")
    else:
        lines.append(
            f"Unit-cost basis: {basis} ({UNIT_LABELS[margin['basis_unit']]})."
        )
    if margin["note"]:
        lines.append(margin["note"])
    if margin["warning"]:
        lines.append(margin["warning"])
    lines.append("")
    if margin["rows"]:
        lines.append("| Plan | Monthly price (USD) | Reviews at full quota | Cost at full quota, median (USD) | Cost at full quota, p95 (USD) | Gross margin (USD) | Gross margin (%) | Break-even reviews |")
        lines.append("|---|---|---|---|---|---|---|---|")
        for row in margin["rows"]:
            # An undefined margin percent reads "n/a (free plan)" only
            # for the free plan (price 0: no revenue); every other
            # unavailable combination renders plain "n/a".
            if row["gross_margin_pct"] is None:
                margin_pct = "n/a (free plan)" if row["monthly_price_usd"] == 0 else "n/a"
            else:
                margin_pct = _fmt_cell(row["gross_margin_pct"], 2)
            break_even = (
                "n/a" if row["break_even_reviews"] is None else _fmt_cell(row["break_even_reviews"], 1)
            )
            lines.append(
                f"| {_escape_cell(row['plan'])} | {_fmt_cell(row['monthly_price_usd'], 2)} | "
                f"{_fmt_cell(row['monthly_reviews'])} | "
                f"{_fmt_cell(row['cost_at_full_quota_median_usd'])} | "
                f"{_fmt_cell(row['cost_at_full_quota_p95_usd'])} | {_fmt_cell(row['gross_margin_usd'])} | "
                f"{margin_pct} | {break_even} |"
            )
        lines.append("")
        # The assumption text is derived from caller-supplied plan
        # values; it is already single-line, and is additionally
        # escaped as literal Markdown text.
        lines.append(
            f"Team assumption: {_escape_markdown(report['margin']['team_assumption'])}"
        )
        for row in margin["rows"]:
            if row["free_plan_cost_exposure_usd"] is not None:
                lines.append(
                    "Free-plan cost exposure at full quota (median unit cost): "
                    f"{_fmt(row['free_plan_cost_exposure_usd'])} USD; there is no "
                    "revenue to break even against."
                )
        lines.append("")
    return "\n".join(lines)


def _json_safe(value):
    """Recursively normalize a report structure for strict JSON.

    Non-finite floats (a legitimately saturated infinity or an
    indeterminate NaN) become ``None`` anywhere in the structure —
    dicts, lists, and scalars alike — because ``json.dumps`` would
    otherwise emit the non-standard ``Infinity``/``NaN`` literals
    that strict parsers reject. An integer beyond the finite float
    range (the only class with more digits than the interpreter's
    str() limit, which ``json.dumps`` would refuse to render) also
    becomes ``None``; plan values are bounded at the boundary, this
    is the backstop. The same integer hiding inside a nested
    structure is normalized away recursively — as a value anywhere
    in the structure, or as a dict key, whose whole entry is dropped
    (a huge key cannot be rendered as JSON at all). The
    normalization is documented in the report: a ``null`` figure
    means "unavailable or saturated", exactly like the "n/a" cells
    of the Markdown render.
    """
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if isinstance(value, int) and _beyond_finite_range(value):
        return None
    if isinstance(value, dict):
        return {
            key: _json_safe(item)
            for key, item in value.items()
            if not _contains_beyond_finite_range(key)
        }
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    return value


def render_cost_report_json(report: dict) -> str:
    """Render the cost report dict as JSON with sorted keys.

    Non-finite floats anywhere in the structure are rendered as
    ``null`` (see :func:`_json_safe`), so the output is always strict
    JSON — a strict parser never sees a ``NaN`` or ``Infinity``
    literal. ``allow_nan=False`` is the backstop: any non-finite
    value the normalization missed would fail the render loudly
    instead of emitting a non-standard literal.
    """
    return json.dumps(
        _json_safe(report), sort_keys=True, indent=2, allow_nan=False
    ) + "\n"
