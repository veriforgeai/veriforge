"""Pricing constants, cost math, and plan definitions.

All prices are USD per million tokens and mirror the provider list prices
in use when this scaffolding was written. Prices and plan parameters are
module-level constants and function arguments so they can be overridden
without editing call sites.
"""

import math
from dataclasses import dataclass
from typing import Any, Optional

from .manifest import render_control_placeholders

DEFAULT_PRICE_INPUT_USD_PER_MTOK = 0.07
DEFAULT_PRICE_CACHED_INPUT_USD_PER_MTOK = 0.002
DEFAULT_PRICE_OUTPUT_USD_PER_MTOK = 0.35


@dataclass(frozen=True)
class Prices:
    """Token prices in USD per million tokens."""

    input_usd_per_mtok: float = DEFAULT_PRICE_INPUT_USD_PER_MTOK
    cached_input_usd_per_mtok: float = DEFAULT_PRICE_CACHED_INPUT_USD_PER_MTOK
    output_usd_per_mtok: float = DEFAULT_PRICE_OUTPUT_USD_PER_MTOK

    def validated(self) -> "Prices":
        """Return self if all prices are finite and non-negative, else raise."""
        for name in (
            "input_usd_per_mtok",
            "cached_input_usd_per_mtok",
            "output_usd_per_mtok",
        ):
            value = getattr(self, name)
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                # The magnitude check runs before math.isfinite (which
                # raises OverflowError on a huge int) and keeps the
                # error message renderable (repr would raise too).
                or _beyond_finite_range(value)
                or not math.isfinite(value)
                or value < 0
            ):
                raise ValueError(
                    f"price {name} must be a finite non-negative number, "
                    f"got {_describe_value(value)}"
                )
        return self

    def to_dict(self) -> dict:
        """Return the three price constants as a JSON-friendly dict."""
        return {
            "input_usd_per_mtok": self.input_usd_per_mtok,
            "cached_input_usd_per_mtok": self.cached_input_usd_per_mtok,
            "output_usd_per_mtok": self.output_usd_per_mtok,
        }


def default_prices() -> Prices:
    """Return the default price set."""
    return Prices()


def _mtok(tokens: int) -> float:
    """Token count as millions of tokens, saturating instead of raising.

    The counts are scaled down before any multiplication, so an
    extreme (but accepted) count can never overflow float math the way
    a huge ``count * price`` product would. A count too large for
    float at all saturates to infinity, mirroring the statistics
    helpers, instead of raising OverflowError.
    """
    try:
        return tokens / 1_000_000.0
    except OverflowError:
        return math.inf


def compute_cost_usd(
    prompt_tokens: int,
    cached_tokens: int,
    completion_tokens: int,
    prices: Prices | None = None,
) -> float:
    """Compute the USD cost of one request.

    Formula: ((prompt - cached) * input + cached * cached_input +
    completion * output) / 1e6. ``cached_tokens`` is clamped to
    ``prompt_tokens`` so a malformed record can never produce a negative
    uncached component. Each count is divided by 1e6 before it is
    multiplied by a price (see :func:`_mtok`), so an extreme count
    degrades to infinity instead of raising OverflowError, and results
    for normal values are unchanged. A price component of zero
    contributes nothing, so its token count is never converted at all:
    an extreme count cannot overflow (or saturate) a term whose price
    is zero, where the previous ``inf * 0.0`` product would have
    poisoned the total with NaN.
    """
    p = prices or default_prices()
    cached = min(max(cached_tokens, 0), max(prompt_tokens, 0))
    uncached = max(prompt_tokens, 0) - cached
    completion = max(completion_tokens, 0)
    cost = 0.0
    if p.input_usd_per_mtok:
        cost += _mtok(uncached) * p.input_usd_per_mtok
    if p.cached_input_usd_per_mtok:
        cost += _mtok(cached) * p.cached_input_usd_per_mtok
    if p.output_usd_per_mtok:
        cost += _mtok(completion) * p.output_usd_per_mtok
    return cost


# Plan parameters are configurable: pass a dict with the same shape to
# the margin helpers to model different plans.
DEFAULT_PLANS = {
    # name: {"monthly_price_usd": revenue per month, "monthly_reviews": quota}
    "free": {"monthly_price_usd": 0.0, "monthly_reviews": 50},
    "pro": {"monthly_price_usd": 15.0, "monthly_reviews": 200},
    # Team plan: 500 reviews pooled across the team, $30 per seat per
    # month, minimum 2 seats, so revenue at minimum seating is $60/month.
    "team": {"monthly_price_usd": 60.0, "monthly_reviews": 500},
}

TEAM_PLAN_ASSUMPTION = (
    "Team plan: 500 reviews pooled across the team, $30 per seat per "
    "month, minimum 2 seats; revenue at minimum seats is $60/month."
)


def _beyond_finite_range(value: Any) -> bool:
    """True for an integer beyond the finite float range.

    Such an integer is the only numeric class that can exceed the
    interpreter's int-to-str digit limit (``str()`` would raise on it),
    and it is by definition beyond any sane finite magnitude.
    """
    if isinstance(value, bool) or not isinstance(value, int):
        return False
    try:
        float(value)
    except OverflowError:
        return True
    return False


def _describe_value(value: Any) -> str:
    """Repr that survives an integer beyond the str() digit limit.

    ``repr()`` itself would raise on such an integer, so it is
    described by its bit length instead of its digits.
    """
    if _beyond_finite_range(value):
        sign = "-" if value < 0 else ""
        return (
            f"{sign}integer beyond the finite float range "
            f"({abs(value).bit_length()} bits)"
        )
    return repr(value)


def _bound_plan_value(value: Any) -> Any:
    """Bound a plan parameter at the boundary.

    Two classes of value degrade to None (rendered "n/a" / ``null``)
    before any render sees them:

    - an integer beyond the sane finite range — necessarily one with
      more digits than the interpreter's int-to-str limit, on which
      ``str()`` would raise — so no downstream ``str()`` or JSON
      emission ever sees a huge integer;
    - any nested structure (a list, tuple, dict, or set, at any depth):
      a container is never a usable plan parameter, and a huge
      integer hiding anywhere inside it would crash the ``str()``
      renders, so the whole value degrades wholesale instead of being
      inspected item by item.

    Every other value (including non-numeric ones, which render as
    safe literal text) passes through unchanged.
    """
    if isinstance(value, (list, tuple, dict, set, frozenset)):
        return None
    return None if _beyond_finite_range(value) else value


def _as_plan_number(value: Any) -> Optional[float]:
    """Coerce a plan parameter to a float, degrading instead of raising.

    Booleans and non-numeric values become None (rendered "n/a"), NaN
    is not a usable number and becomes None like any other
    unavailable value, and an integer beyond the finite float range —
    necessarily one with more digits than the interpreter's
    int-to-str limit, on which ``str()`` would raise — is beyond any
    sane magnitude and degrades to None as well ("n/a" / ``null``),
    consistent with the other unavailable values, so hostile plan
    parameters can never crash a report with an OverflowError,
    TypeError, a fabricated NaN figure, or a str() failure.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if _beyond_finite_range(value):
        return None
    number = float(value)
    return None if math.isnan(number) else number


def team_plan_assumption(plans: dict | None = None) -> str:
    """Describe the team-plan revenue assumption actually used.

    The text is derived from the ``team`` plan values behind the margin
    rows, so custom plan parameters are reflected honestly instead of
    restating the default-plan assumption. ``TEAM_PLAN_ASSUMPTION`` is
    the reference description of the default plan. A ``team`` entry
    that is present but is not a JSON object (a string, a number, a
    list, ``None``) carries no usable parameters: it degrades to
    "n/a" fields, consistent with the other unavailable values. Plan
    values are caller-supplied, so they are bounded at this boundary
    (a value beyond the finite float range, or a nested structure
    hiding one anywhere inside it, degrades to "n/a") and rendered
    through ``render_control_placeholders`` (and never formatted as
    numbers when they are not) — hostile values can neither crash the
    description nor forge lines in it.
    """
    team = (DEFAULT_PLANS if plans is None else plans).get("team")
    if not team:
        return "No team plan is configured; no team revenue assumption applies."
    if not isinstance(team, dict):
        # A non-dict entry has no usable plan parameters; it degrades
        # to "n/a" fields like any other unavailable value.
        team = {}
    reviews = _bound_plan_value(team.get("monthly_reviews"))
    reviews_text = "n/a" if reviews is None else render_control_placeholders(reviews)
    price = _as_plan_number(_bound_plan_value(team.get("monthly_price_usd")))
    if price is None:
        price_raw = _bound_plan_value(team.get("monthly_price_usd"))
        price_text = "n/a" if price_raw is None else render_control_placeholders(price_raw)
    else:
        price_text = f"${price:.2f}"
    return (
        f"Team plan: {reviews_text} reviews pooled across the team; revenue at "
        f"minimum seats is {price_text}/month."
    )


def cost_at_quota(unit_cost_usd: Optional[float], reviews: Optional[float]) -> Optional[float]:
    """Cost of serving a full monthly quota at the given per-review cost.

    An unavailable input (a None unit cost, or a quota that is None
    or negative: a negative review count is not a usable quota) returns
    None instead of a fabricated cost. A review count too large for
    float saturates to infinity instead of raising OverflowError. An
    infinite operand is treated explicitly, because the plain product
    would turn ``0 * inf`` into NaN: an infinite operand against a
    zero partner is indeterminate and returns None (rendered "n/a"),
    never a fabricated NaN, while an infinite operand against a
    nonzero partner saturates the product to the corresponding
    (sign-honest) infinity.
    """
    if unit_cost_usd is None or reviews is None:
        return None
    # Coerce with saturation: an integer beyond float range would
    # make math.isinf raise OverflowError, so it saturates first,
    # mirroring the statistics helpers.
    try:
        cost = float(unit_cost_usd)
    except OverflowError:
        cost = math.inf if unit_cost_usd > 0 else -math.inf
    try:
        quota = float(reviews)
    except OverflowError:
        quota = math.inf if reviews > 0 else -math.inf
    if quota < 0:
        return None
    if math.isinf(cost) or math.isinf(quota):
        if cost == 0 or quota == 0:
            return None
        return math.inf if (cost > 0) == (quota > 0) else -math.inf
    try:
        return cost * quota
    except OverflowError:
        return math.inf


def break_even_reviews(monthly_price_usd: float, unit_cost_usd: float) -> float | None:
    """Review count at which revenue covers cost.

    None when the unit cost is zero or the plan has no revenue (free
    plan: there is nothing to break even against), or when the price
    is not a usable number. An indeterminate ratio (both values
    saturated to infinity) also returns None, never NaN.
    """
    if (
        monthly_price_usd is None
        or unit_cost_usd is None
        or monthly_price_usd <= 0
        or unit_cost_usd <= 0
    ):
        return None
    reviews = monthly_price_usd / unit_cost_usd
    return None if math.isnan(reviews) else reviews


def gross_margin_usd(monthly_price_usd: Optional[float], cost_usd: Optional[float]) -> Optional[float]:
    """Gross margin in USD at a price point.

    None when either input is unavailable, or when the difference is
    indeterminate (both saturated to the same infinity) — never NaN.
    """
    if monthly_price_usd is None or cost_usd is None:
        return None
    margin = monthly_price_usd - cost_usd
    return None if math.isnan(margin) else margin


def gross_margin(monthly_price_usd: float, cost_usd: Optional[float]) -> float | None:
    """Gross margin percent at a price point; None when price is zero,
    the cost is unavailable, or not a usable number. An indeterminate
    ratio (infinite price) also returns None, never NaN."""
    if monthly_price_usd is None or cost_usd is None or monthly_price_usd <= 0:
        return None
    pct = (monthly_price_usd - cost_usd) / monthly_price_usd * 100.0
    return None if math.isnan(pct) else pct
