"""Deterministic median, mean, and percentile helpers.

All functions accept any sequence of numbers, never mutate it, and
return ``None`` for empty input so callers can render "n/a" instead of
inventing a zero. Percentiles use linear interpolation between the
closest ranks: index = (n - 1) * pct / 100 on the sorted values.
Values too large for float (huge integers beyond float range) saturate
to infinity instead of raising OverflowError. Interpolation handles
saturated (infinite) endpoints explicitly: median and percentile
saturate instead of returning NaN, so finite input values can never
produce a NaN statistic (see :func:`_lerp`). Interpolation between
finite endpoints, like the mean, is computed exactly (rational
arithmetic) and rounded once, so no subnormal value is flushed to zero
on the way.
"""

import math
from fractions import Fraction
from typing import Sequence


def _as_float(value) -> float:
    """Convert one value to float without raising on huge integers.

    An integer too large for float (for example ``10**400``) saturates
    to positive or negative infinity instead of raising OverflowError,
    so a stray huge count degrades the statistic instead of crashing
    the report.
    """
    try:
        return float(value)
    except OverflowError:
        return math.inf if value > 0 else -math.inf


def _numbers(values: Sequence[float]) -> list[float]:
    return sorted(_as_float(v) for v in values)


def _lerp(lo: float, hi: float, t: float) -> float:
    """Linear interpolation between ``lo`` and ``hi`` at weight ``t``.

    ``t`` is in (0, 1) for every interpolation the statistics helpers
    perform. Finite endpoints are interpolated with exact rational
    arithmetic (:class:`fractions.Fraction`) and the exact result is
    rounded to float once, mirroring the exactness of the mean: the
    exact weighted combination always lies between the endpoints, so
    the single rounding can neither overflow a finite interval nor
    flush a subnormal endpoint to zero on the way — the float form
    ``lo * (1 - t) + hi * t`` rounded away the subnormal low bits of
    e.g. ``median([5e-324, 1e-323])`` through its intermediate
    products. Saturated (infinite) endpoints are handled explicitly,
    because the plain difference form would turn ``inf - inf`` into
    NaN:

    - equal endpoints (both ``+inf`` or both ``-inf`` included) return
      that endpoint without interpolating;
    - a finite value toward ``+inf`` saturates to ``+inf``;
    - ``-inf`` toward a finite value saturates to ``-inf``: no finite
      step away from a saturated bound ever crosses it;
    - an interval spanning ``-inf`` to ``+inf`` saturates to the
      endpoint carrying the larger weight; an exactly balanced
      interpolation resolves upward to ``+inf``, mirroring the
      nearest-rank convention of :func:`percentile`, which rounds
      rank ties upward.

    NaN inputs propagate as NaN (the statistic is undefined); the
    saturation rules above apply only to infinite endpoints, so no
    NaN is ever produced from finite or saturated inputs.
    """
    if lo == hi:
        return lo
    if math.isnan(lo) or math.isnan(hi):
        return math.nan
    if math.isfinite(lo) and math.isfinite(hi):
        # Exact weighted combination, rounded once: no intermediate
        # product can flush a subnormal endpoint to zero, and the
        # result lies between the finite endpoints, so the single
        # float conversion can never overflow.
        exact = Fraction(lo) * (1 - Fraction(t)) + Fraction(hi) * Fraction(t)
        return float(exact)
    if hi == math.inf:
        return -math.inf if lo == -math.inf and t < 0.5 else math.inf
    # hi is finite, so the saturated endpoint is lo == -inf.
    return -math.inf


def median(values: Sequence[float]) -> float | None:
    """Median of the values, or None for empty input.

    For an even count the two middle values are interpolated with the
    saturated-endpoint rules of :func:`_lerp`, so a median over
    saturated values never returns NaN.
    """
    nums = _numbers(values)
    n = len(nums)
    if n == 0:
        return None
    mid = n // 2
    if n % 2 == 1:
        return nums[mid]
    return _lerp(nums[mid - 1], nums[mid], 0.5)


def mean(values: Sequence[float]) -> float | None:
    """Arithmetic mean of the values, or None for empty input.

    The values are summed exactly (:class:`fractions.Fraction` can
    neither overflow nor round a term away) and the exact sum is
    divided by n before the single conversion to float, so the mean
    is correctly rounded. Rounding the sum to float first — however
    exactly it is summed — and dividing afterwards would round twice,
    and the second rounding can pick a neighbouring float: dividing
    the exact sum first avoids that. Exact summation preserves small
    terms through cancellation: in ``[1e16, 1.0, -1e16]`` the ``1.0``
    survives the cancelling pair and the mean is the honest ``1/3``,
    and a tiny value caught between two huge cancelling values
    survives as well. Keeping the division before the float
    conversion also keeps an overflowing same-sign sum finite:
    ``mean([max_float, max_float])`` is the honest finite value, not
    a spurious infinity, and a tiny mean never underflows to zero on
    the way (``mean([min_subnormal, min_subnormal])`` keeps the tiny
    mean). Saturation mirrors the other statistics helpers: a NaN
    input propagates as NaN (the statistic is undefined), a
    single-sided infinite input saturates the mean to that infinity,
    and a mix of ``+inf`` and ``-inf`` is indeterminate and stays
    NaN, since no single infinity is an honest mean of such data. A
    mean still beyond the float range after exact summation
    (unreachable for finite inputs, whose mean is bounded by the
    largest magnitude; kept as a backstop) saturates to that sign's
    infinity instead of raising.
    """
    if not values:
        return None
    n = len(values)
    nums = [_as_float(v) for v in values]
    if any(math.isnan(x) for x in nums):
        return math.nan
    has_pos_inf = any(x == math.inf for x in nums)
    has_neg_inf = any(x == -math.inf for x in nums)
    if has_pos_inf and has_neg_inf:
        return math.nan
    if has_pos_inf or has_neg_inf:
        return math.inf if has_pos_inf else -math.inf
    # Exact rational summation, division by n, then one rounding:
    # the exact mean cannot overflow (it is bounded by the largest
    # magnitude) and cannot lose a term, so the single float
    # conversion is correctly rounded.
    exact_mean = sum((Fraction(x) for x in nums), Fraction(0)) / n
    try:
        return float(exact_mean)
    except OverflowError:
        # The mean of finite values is bounded by the largest
        # magnitude, so this is unreachable; kept as a backstop that
        # saturates to the honest sign's infinity, mirroring the
        # other helpers.
        return math.inf if max(nums, key=abs) > 0 else -math.inf


def percentile(values: Sequence[float], pct: float) -> float | None:
    """Percentile via linear interpolation between closest ranks.

    ``pct`` is in [0, 100]. For a single value the value itself is
    returned. Returns None for empty input. Raises ValueError when
    ``pct`` is outside [0, 100]. Saturated (infinite) endpoints
    interpolate under the rules of :func:`_lerp`, so the result
    saturates and is never NaN.
    """
    if not 0.0 <= pct <= 100.0:
        raise ValueError(f"percentile must be in [0, 100], got {pct}")
    nums = _numbers(values)
    if not nums:
        return None
    if len(nums) == 1:
        return nums[0]
    idx = (len(nums) - 1) * (pct / 100.0)
    low = math.floor(idx)
    high = math.ceil(idx)
    if low == high:
        return nums[low]
    return _lerp(nums[low], nums[high], idx - low)
