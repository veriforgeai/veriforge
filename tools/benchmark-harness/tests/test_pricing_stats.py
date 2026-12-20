"""Tests for pricing math and statistics helpers (synthetic values only)."""

import math
import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from bench_harness import pricing, stats  # noqa: E402


class ComputeCostTests(unittest.TestCase):
    """Hand-computed cost values against the documented formula."""

    def test_plain_request(self):
        # (1000 - 0) * 0.07 + 0 * 0.002 + 200 * 0.35 = 70 + 70 = 140 micro-USD
        self.assertAlmostEqual(
            pricing.compute_cost_usd(1000, 0, 200), 0.000140, places=12
        )

    def test_cached_request(self):
        # 600 * 0.07 + 400 * 0.002 + 100 * 0.35 = 42 + 0.8 + 35 = 77.8 micro-USD
        self.assertAlmostEqual(
            pricing.compute_cost_usd(1000, 400, 100), 0.0000778, places=12
        )

    def test_cached_tokens_clamped_to_prompt(self):
        # cached=500 > prompt=100 -> clamp to 100:
        # 0 * 0.07 + 100 * 0.002 + 100 * 0.35 = 0.2 + 35 = 35.2 micro-USD
        self.assertAlmostEqual(
            pricing.compute_cost_usd(100, 500, 100), 0.0000352, places=12
        )

    def test_all_cached(self):
        # 600 * 0.002 + 100 * 0.35 = 1.2 + 35 = 36.2 micro-USD
        self.assertAlmostEqual(
            pricing.compute_cost_usd(600, 600, 100), 0.0000362, places=12
        )

    def test_normal_values_match_the_documented_formula(self):
        # The scaled implementation (divide by 1e6 first) matches the
        # naive product formula to full test precision for every
        # normal token count.
        for prompt, cached, completion in (
            (0, 0, 0),
            (1, 0, 1),
            (1000, 0, 200),
            (1000, 400, 100),
            (100, 500, 100),
            (600, 600, 100),
            (12345, 100, 999),
            (10**9, 10**8, 10**7),
        ):
            naive = (
                (max(prompt, 0) - min(max(cached, 0), max(prompt, 0)))
                * 0.07
                + min(max(cached, 0), max(prompt, 0)) * 0.002
                + max(completion, 0) * 0.35
            ) / 1_000_000.0
            self.assertAlmostEqual(
                pricing.compute_cost_usd(prompt, cached, completion),
                naive,
                places=12,
                msg=(prompt, cached, completion),
            )

    def test_huge_token_count_never_raises(self):
        # A count too large for float used to raise OverflowError in
        # the int-to-float conversion of the product; scaling first
        # degrades to infinity instead of crashing.
        self.assertEqual(
            pricing.compute_cost_usd(10**400, 0, 0), float("inf")
        )
        self.assertEqual(
            pricing.compute_cost_usd(0, 10**400, 10**400), float("inf")
        )
        # Counts that fit float after scaling compute a finite cost.
        finite = pricing.compute_cost_usd(10**300, 0, 0)
        self.assertTrue(math.isfinite(finite))
        self.assertAlmostEqual(finite, 10**294 * 0.07, places=280)

    def test_zero_price_component_skips_its_token_count(self):
        # A zero price contributes nothing, so its count is never
        # converted: a huge count cannot overflow (or saturate) a
        # term that contributes nothing — the previous inf * 0.0
        # product poisoned the total with NaN.
        prices = pricing.Prices(
            input_usd_per_mtok=0.0,
            cached_input_usd_per_mtok=0.002,
            output_usd_per_mtok=0.0,
        )
        # Only the cached term is priced; the huge prompt and
        # completion counts sit behind zero prices and are skipped.
        self.assertEqual(
            pricing.compute_cost_usd(10**5000, 1000, 10**5000, prices),
            1000 / 1_000_000.0 * 0.002,
        )
        self.assertFalse(
            math.isnan(pricing.compute_cost_usd(10**5000, 1000, 10**5000, prices))
        )
        # Moderate counts behind zero prices are unchanged: only the
        # cached term is priced.
        self.assertEqual(
            pricing.compute_cost_usd(1000, 400, 200, prices),
            400 / 1_000_000.0 * 0.002,
        )

    def test_negative_prices_rejected(self):
        with self.assertRaises(ValueError):
            pricing.Prices(input_usd_per_mtok=-0.01).validated()

    def test_non_finite_prices_rejected(self):
        # NaN slips past a plain "< 0" check; all three prices must
        # require finite values.
        for bad in (float("nan"), float("inf"), float("-inf")):
            for field in (
                "input_usd_per_mtok",
                "cached_input_usd_per_mtok",
                "output_usd_per_mtok",
            ):
                with self.assertRaises(ValueError):
                    pricing.Prices(**{field: bad}).validated()

    def test_huge_int_price_rejected_without_crashing(self):
        # An integer with more digits than the interpreter's str()
        # limit used to crash validated() (math.isfinite raises
        # OverflowError, and repr would raise too); it is now rejected
        # with a clean ValueError whose message stays renderable.
        with self.assertRaises(ValueError) as ctx:
            pricing.Prices(input_usd_per_mtok=10**5000).validated()
        self.assertIn("finite non-negative", str(ctx.exception))
        self.assertIn("beyond the finite float range", str(ctx.exception))


class PlanTests(unittest.TestCase):
    """Plan parameters, quota cost, break-even, and margin math."""

    def test_default_plans(self):
        self.assertEqual(pricing.DEFAULT_PLANS["free"]["monthly_reviews"], 50)
        self.assertEqual(pricing.DEFAULT_PLANS["pro"]["monthly_price_usd"], 15.0)
        self.assertEqual(pricing.DEFAULT_PLANS["pro"]["monthly_reviews"], 200)
        # Team: 500 pooled reviews, revenue at minimum seats (2 x $30) = $60.
        self.assertEqual(pricing.DEFAULT_PLANS["team"]["monthly_reviews"], 500)
        self.assertEqual(pricing.DEFAULT_PLANS["team"]["monthly_price_usd"], 60.0)

    def test_cost_at_quota_huge_reviews_never_raises(self):
        # A quota too large for float saturates to infinity instead
        # of raising OverflowError.
        self.assertEqual(pricing.cost_at_quota(0.0001, 10**400), float("inf"))
        self.assertAlmostEqual(pricing.cost_at_quota(0.00014, 200), 0.028, places=12)

    def test_zero_times_infinite_quota_never_nan(self):
        # 0 * inf is indeterminate: the plain product yields NaN, so
        # an infinite operand against a zero partner degrades to None
        # ("n/a"), never a fabricated NaN figure.
        self.assertIsNone(pricing.cost_at_quota(0.0, float("inf")))
        self.assertIsNone(pricing.cost_at_quota(float("inf"), 0))
        self.assertIsNone(pricing.cost_at_quota(0.0, float("-inf")))
        # An infinite operand against a nonzero partner saturates to
        # the sign-honest infinity instead.
        self.assertEqual(pricing.cost_at_quota(0.00014, float("inf")), float("inf"))
        self.assertEqual(pricing.cost_at_quota(float("inf"), 200), float("inf"))
        self.assertEqual(pricing.cost_at_quota(float("-inf"), 200), float("-inf"))
        # A negative infinite quota is not a usable quota at all.
        self.assertIsNone(pricing.cost_at_quota(0.00014, float("-inf")))
        # Finite zero combinations are unaffected.
        self.assertEqual(pricing.cost_at_quota(0.0, 200), 0.0)
        self.assertEqual(pricing.cost_at_quota(0.00014, 0), 0.0)

    def test_hostile_plan_values_never_crash_the_assumption_text(self):
        plans = {
            "team": {
                "monthly_price_usd": "evil\nFAKE",
                "monthly_reviews": "not-a-number",
            }
        }
        text = pricing.team_plan_assumption(plans)
        self.assertNotIn("\nFAKE", text)
        self.assertIn("not-a-number", text)

    def test_huge_plan_price_never_crashes_the_assumption_text(self):
        # A price beyond the finite float range (10**400 and the
        # 10**5000 digit-limit case alike) degrades to "n/a" at the
        # plan boundary instead of reaching a str() call.
        for huge in (10**400, 10**5000):
            plans = {"team": {"monthly_price_usd": huge, "monthly_reviews": 500}}
            text = pricing.team_plan_assumption(plans)
            self.assertIn("Team plan: 500 reviews", text)
            self.assertIn("n/a/month", text)
            self.assertNotIn("$inf", text)

    def test_huge_plan_reviews_never_crash_the_assumption_text(self):
        plans = {"team": {"monthly_price_usd": 60.0, "monthly_reviews": 10**5000}}
        text = pricing.team_plan_assumption(plans)
        self.assertIn("Team plan: n/a reviews", text)
        self.assertIn("$60.00/month", text)

    def test_nested_plan_values_degrade_at_the_boundary(self):
        # A nested structure hiding a huge integer used to pass the
        # top-level bound and crash the str() renders; the boundary
        # now degrades any nested value wholesale, whatever hides
        # inside it — including a container with no huge integer at
        # all, which is never a usable plan parameter either.
        for nested in (
            [10**5000],
            (10**400,),
            {"seats": 10**5000},
            [[{"deep": [10**5000]}]],
            ["not", "nested", "numbers"],
        ):
            self.assertIsNone(pricing._bound_plan_value(nested))
        # Plain values keep their documented behavior: numbers and
        # literal-text strings pass, a huge integer degrades.
        self.assertEqual(pricing._bound_plan_value(60.0), 60.0)
        self.assertEqual(pricing._bound_plan_value("per-seat"), "per-seat")
        self.assertIsNone(pricing._bound_plan_value(10**5000))

    def test_nested_plan_values_never_crash_the_assumption_text(self):
        # The team assumption is derived from the plan values through
        # str() renders; a nested value used to crash it and now
        # degrades to "n/a" like any other unavailable value.
        plans = {
            "team": {
                "monthly_price_usd": [10**5000],
                "monthly_reviews": {"pooled": 10**400},
            }
        }
        text = pricing.team_plan_assumption(plans)
        self.assertIn("Team plan: n/a reviews", text)
        self.assertIn("n/a/month", text)

    def test_margin_helpers_tolerate_unusable_numbers(self):
        # Non-numeric plan values degrade to None instead of raising.
        self.assertIsNone(pricing.gross_margin(None, 1.0))
        self.assertIsNone(pricing.break_even_reviews(None, 1.0))
        self.assertIsNone(pricing.gross_margin(0.0, 1.0))
        self.assertIsNone(pricing.break_even_reviews(0.0, 1.0))

    def test_cost_at_quota_unusable_inputs_return_none(self):
        # An unavailable unit cost or quota (None, or a negative
        # review count) yields None, never a fabricated cost.
        self.assertIsNone(pricing.cost_at_quota(None, 200))
        self.assertIsNone(pricing.cost_at_quota(0.00014, None))
        self.assertIsNone(pricing.cost_at_quota(0.00014, -200))
        self.assertEqual(pricing.cost_at_quota(0.00014, 0), 0.0)

    def test_as_plan_number_degrades_unusable_values(self):
        # NaN is not a usable plan number, and an integer beyond the
        # finite float range (necessarily one with more digits than
        # the interpreter's str() limit) is beyond any sane magnitude:
        # both degrade to None like any other unavailable value
        # instead of poisoning the math or crashing a str() call.
        self.assertIsNone(pricing._as_plan_number(float("nan")))
        self.assertIsNone(pricing._as_plan_number("x"))
        self.assertIsNone(pricing._as_plan_number(True))
        self.assertIsNone(pricing._as_plan_number(10**400))
        self.assertIsNone(pricing._as_plan_number(10**5000))
        self.assertIsNone(pricing._as_plan_number(-(10**5000)))
        self.assertEqual(pricing._as_plan_number(15.0), 15.0)
        # A huge but float-representable integer stays usable.
        self.assertEqual(pricing._as_plan_number(10**300), 1e300)
        # An explicit infinite float stays an honest saturated bound.
        self.assertEqual(pricing._as_plan_number(float("inf")), float("inf"))

    def test_margin_usd_never_nan(self):
        # The price-minus-cost difference is None when either input
        # is unavailable or the difference is indeterminate (both
        # operands saturated to the same infinity).
        self.assertIsNone(pricing.gross_margin_usd(None, 1.0))
        self.assertIsNone(pricing.gross_margin_usd(15.0, None))
        self.assertIsNone(pricing.gross_margin_usd(float("inf"), float("inf")))
        self.assertEqual(pricing.gross_margin_usd(15.0, 0.028), 14.972)
        self.assertEqual(pricing.gross_margin_usd(float("inf"), 0.028), float("inf"))
        self.assertEqual(pricing.gross_margin_usd(15.0, float("inf")), float("-inf"))

    def test_gross_margin_and_break_even_never_nan(self):
        # Saturated combinations that would produce inf - inf or
        # inf / inf NaN degrade to None instead.
        self.assertIsNone(pricing.gross_margin(float("inf"), 0.028))
        self.assertIsNone(pricing.gross_margin(float("inf"), float("inf")))
        self.assertIsNone(pricing.gross_margin(15.0, None))
        self.assertIsNone(pricing.break_even_reviews(float("inf"), float("inf")))
        # A saturated but determinate ratio stays an honest bound.
        self.assertEqual(pricing.break_even_reviews(15.0, float("inf")), 0.0)
        self.assertEqual(pricing.break_even_reviews(float("inf"), 0.00014), float("inf"))

    def test_cost_break_even_margin(self):
        self.assertAlmostEqual(pricing.cost_at_quota(0.00014, 200), 0.028, places=12)
        self.assertAlmostEqual(
            pricing.break_even_reviews(15.0, 0.00014), 107142.85714285715, places=9
        )
        self.assertIsNone(pricing.break_even_reviews(15.0, 0.0))
        self.assertAlmostEqual(pricing.gross_margin(15.0, 0.028), 99.813333333, places=9)
        # Free plan has no revenue: margin percent is undefined.
        self.assertIsNone(pricing.gross_margin(0.0, 0.007))


class StatsTests(unittest.TestCase):
    """Median/p95/mean on known arrays (odd/even/single/empty)."""

    def test_median_odd_even_single_empty(self):
        self.assertEqual(stats.median([1, 3, 2]), 2.0)
        self.assertEqual(stats.median([1, 2, 3, 4]), 2.5)
        self.assertEqual(stats.median([5]), 5.0)
        self.assertIsNone(stats.median([]))

    def test_percentile_known_arrays(self):
        self.assertAlmostEqual(stats.percentile([10, 20, 30], 95), 29.0)
        self.assertAlmostEqual(
            stats.percentile([0.00014, 0.00014, 0.00028], 95), 0.000266, places=12
        )
        self.assertEqual(stats.percentile([7], 95), 7.0)
        self.assertIsNone(stats.percentile([], 95))
        with self.assertRaises(ValueError):
            stats.percentile([1, 2], 101)

    def test_mean(self):
        self.assertAlmostEqual(stats.mean([1, 2, 3]), 2.0)
        self.assertIsNone(stats.mean([]))

    def test_mean_divides_exact_sum_before_rounding(self):
        # The exact rational sum is divided by n before the single
        # float rounding. Summing in float first (however exactly)
        # and dividing afterwards rounds twice, and the second
        # rounding can pick a neighbouring float: this triple
        # distinguishes the two orders.
        values = [-513928.7558762875, 462978.4415816956, -765731.4135829641]
        self.assertEqual(stats.mean(values), -272227.242625852)
        self.assertNotEqual(stats.mean(values), math.fsum(values) / 3)

    def test_mean_keeps_small_terms_through_cancellation(self):
        # Exact summation first: the small term between two huge
        # cancelling values survives the sum, so the mean is the
        # honest 1/3 instead of the 0 the cancelling pair would leave.
        self.assertAlmostEqual(stats.mean([1e16, 1.0, -1e16]), 1.0 / 3.0, places=12)
        self.assertAlmostEqual(stats.mean([1e16, -1e16, 1.0, 2.0]), 0.75, places=12)
        # The same guarantee holds at the top of the range: a tiny
        # value caught between two huge cancelling values survives,
        # where the scaled form alone flushed it below the smallest
        # subnormal and lost it. (Compared relatively: the honest
        # mean is ~3e-309, far below any fixed decimal place.)
        self.assertTrue(
            math.isclose(
                stats.mean([1e308, 1e-308, -1e308]), 1e-308 / 3.0, rel_tol=1e-9
            )
        )
        # Exact cancellation still yields exactly zero.
        self.assertEqual(stats.mean([1e16, -1e16]), 0.0)

    def test_mean_of_large_finite_values_does_not_overflow(self):
        # sum([max_float, max_float]) overflows to infinity before the
        # division; scaling each value by 1/n first keeps the honest
        # finite mean.
        max_float = sys.float_info.max
        self.assertEqual(stats.mean([max_float, max_float]), max_float)
        # Opposite extremes cancel instead of overflowing the sum.
        self.assertEqual(stats.mean([max_float, -max_float]), 0.0)
        # A longer run of near-max values stays finite.
        result = stats.mean([max_float] * 100)
        self.assertTrue(math.isfinite(result))
        self.assertTrue(math.isclose(result, max_float, rel_tol=1e-9))
        # Ordinary values are unchanged by the scaled form: the mean
        # still agrees with the plain sum/len formula.
        self.assertEqual(stats.mean([1, 2, 3]), 2.0)
        self.assertAlmostEqual(
            stats.mean([0.00014, 0.00014, 0.00028]),
            (0.00014 + 0.00014 + 0.00028) / 3,
            places=15,
        )

    def test_mean_of_tiny_values_does_not_underflow(self):
        # Scaling each value by 1/n before summing used to underflow
        # subnormal values to zero, losing them entirely; the
        # power-of-two scaling keeps the honest tiny mean.
        tiny = 5e-324  # the smallest positive subnormal
        self.assertEqual(stats.mean([tiny, tiny]), tiny)
        self.assertEqual(stats.mean([tiny, 2 * tiny, 3 * tiny]), 2 * tiny)
        self.assertEqual(stats.mean([tiny] * 1000), tiny)
        # A tiny value next to a huge one is below any ulp of the
        # mean; the mean stays finite and honest.
        self.assertTrue(math.isfinite(stats.mean([1e308, tiny])))
        # The huge-value direction keeps its guarantee as well.
        max_float = sys.float_info.max
        self.assertEqual(stats.mean([max_float, max_float]), max_float)
        self.assertTrue(math.isfinite(stats.mean([max_float] * 100)))

    def test_mean_saturation_documented_and_never_spurious(self):
        # A NaN input propagates as NaN (undefined statistic); a
        # single-sided infinite input saturates the mean to that
        # infinity; a mixed +inf/-inf input is indeterminate and
        # stays NaN — no single infinity is an honest mean.
        inf, ninf, nan = float("inf"), float("-inf"), float("nan")
        self.assertEqual(stats.mean([1.0, inf]), inf)
        self.assertEqual(stats.mean([inf, inf, 2]), inf)
        self.assertEqual(stats.mean([1.0, ninf]), ninf)
        self.assertTrue(math.isnan(stats.mean([inf, ninf])))
        self.assertTrue(math.isnan(stats.mean([1.0, nan])))
        self.assertTrue(math.isnan(stats.mean([inf, nan])))

    def test_huge_integers_never_raise(self):
        # 10**400 is beyond float range; the helpers must saturate
        # instead of raising OverflowError.
        huge = 10**400
        self.assertEqual(stats.median([huge]), math.inf)
        self.assertEqual(stats.median([1, huge]), math.inf)
        self.assertEqual(stats.mean([1, huge]), math.inf)
        self.assertEqual(stats.percentile([1, huge], 95), math.inf)
        self.assertEqual(stats.mean([huge, huge, 2]), math.inf)


class SaturatedEndpointTests(unittest.TestCase):
    """Median/percentile with saturated (infinite) endpoints saturate
    explicitly; NaN is never produced from finite or saturated data."""

    INF = float("inf")
    NINF = float("-inf")

    def test_median_equal_infinite_endpoints(self):
        self.assertEqual(stats.median([self.INF, self.INF]), self.INF)
        self.assertEqual(stats.median([self.NINF, self.NINF]), self.NINF)
        self.assertEqual(stats.median([1.0, self.INF, self.INF]), self.INF)

    def test_median_one_infinite_endpoint_saturates(self):
        # From -inf toward a finite value the median stays -inf; from
        # a finite value toward +inf it saturates to +inf.
        self.assertEqual(stats.median([self.NINF, 1.0]), self.NINF)
        self.assertEqual(stats.median([1.0, self.INF]), self.INF)
        self.assertEqual(stats.median([1.0, 2.0, self.NINF, 5.0]), 1.5)

    def test_median_spanning_both_infinities_saturates_upward(self):
        # The exactly balanced interpolation between -inf and +inf
        # resolves upward to +inf (the nearest-rank convention), never
        # to inf + -inf = NaN.
        self.assertEqual(stats.median([self.NINF, self.INF]), self.INF)

    def test_percentile_infinite_endpoints_never_nan(self):
        self.assertEqual(
            stats.percentile([1.0, self.INF, self.INF], 95), self.INF
        )
        self.assertEqual(stats.percentile([1.0, self.INF], 95), self.INF)
        self.assertEqual(stats.percentile([self.NINF, 5.0], 95), self.NINF)
        # Spanning -inf..+inf saturates to the endpoint carrying the
        # larger weight.
        self.assertEqual(stats.percentile([self.NINF, self.INF], 95), self.INF)
        self.assertEqual(stats.percentile([self.NINF, self.INF], 5), self.NINF)
        self.assertEqual(stats.percentile([self.NINF, self.INF], 50), self.INF)

    def test_percentile_huge_integers_saturate_not_nan(self):
        huge = 10**400
        self.assertEqual(stats.percentile([-(huge), huge], 95), math.inf)
        self.assertEqual(stats.percentile([-(huge), huge], 5), -math.inf)
        self.assertEqual(stats.percentile([huge, huge, 1], 95), math.inf)

    def test_no_nan_from_any_combination(self):
        values = [self.NINF, -1.0, 0.0, 1.0, self.INF, 10**400, -(10**400)]
        for seq in ([a, b] for a in values for b in values):
            for result in (stats.median(seq), stats.percentile(seq, 95)):
                self.assertFalse(
                    math.isnan(result),
                    f"NaN from {seq!r}",
                )

    def test_finite_extremes_interpolate_without_spurious_infinity(self):
        # Finite endpoints use the weighted form, so a median across
        # the extreme finite range is the honest 0.0, not an overflow
        # infinity from a subtraction.
        self.assertEqual(stats.median([-1.0e308, 1.0e308]), 0.0)
        self.assertEqual(stats.percentile([-1.0e308, 1.0e308], 50), 0.0)

    def test_finite_values_match_the_plain_formula(self):
        # For two values the interpolated percentile is lo + (hi -
        # lo) * t with t = pct / 100; the weighted form agrees for
        # every finite pair.
        for lo, hi, pct in (
            (10.0, 20.0, 25.0),
            (1.0, 2.0, 95.0),
            (0.00014, 0.00028, 50.0),
            (-3.0, 7.0, 10.0),
        ):
            expected = lo + (hi - lo) * (pct / 100.0)
            self.assertAlmostEqual(
                stats.percentile([lo, hi], pct), expected, places=12
            )


class TeamAssumptionTests(unittest.TestCase):
    """The team-plan assumption text follows the plan values used."""

    def test_default_plans_described(self):
        text = pricing.team_plan_assumption()
        self.assertIn("500 reviews", text)
        self.assertIn("$60.00/month", text)

    def test_custom_plan_values_followed(self):
        plans = {"team": {"monthly_price_usd": 123.0, "monthly_reviews": 800}}
        text = pricing.team_plan_assumption(plans)
        self.assertIn("800 reviews", text)
        self.assertIn("$123.00/month", text)
        self.assertNotIn("500 reviews", text)

    def test_no_team_plan_stated(self):
        text = pricing.team_plan_assumption({"free": {}})
        self.assertIn("No team plan", text)

    def test_non_dict_team_entries_degrade_to_n_a_fields(self):
        # A ``team`` entry that is not a JSON object (a string, a
        # number, a list) used to crash the assumption text with an
        # AttributeError; it now degrades to "n/a" fields, consistent
        # with the other unavailable values.
        for team in ("team-plan", 42, 12.5, [500], ("team",)):
            text = pricing.team_plan_assumption({"team": team})
            self.assertIn("Team plan: n/a reviews", text)
            self.assertIn("n/a/month", text)

    def test_missing_or_empty_team_entry_still_not_configured(self):
        for plans in ({"team": None}, {"team": 0}, {"team": 0.0}, {"team": []}, {"team": {}}):
            text = pricing.team_plan_assumption(plans)
            self.assertIn("No team plan", text)


class SubnormalInterpolationTests(unittest.TestCase):
    """Interpolation preserves subnormal values exactly.

    The expectations are hand-decided: the smallest subnormal is
    2^-1074 (5e-324) and every representable subnormal is a whole
    multiple of it, so the exact weighted combination is decided by
    paper arithmetic and round-to-nearest-even.
    """

    TINY = 5e-324  # 2^-1074, the smallest subnormal

    def test_median_between_subnormals_is_exact(self):
        # median of [1 unit, 2 units] is exactly 1.5 units, an
        # unrepresentable tie that rounds to even (2 units = 1e-323);
        # the float form used to flush the low half to zero and answer
        # 1 unit.
        self.assertEqual(stats.median([self.TINY, 2 * self.TINY]), 1e-323)
        # [1 unit, 3 units] interpolates to exactly 2 units.
        self.assertEqual(stats.median([self.TINY, 3 * self.TINY]), 1e-323)
        # [1 unit, 4 units] is exactly 2.5 units, a tie that rounds
        # to even (2 units).
        self.assertEqual(stats.median([self.TINY, 4 * self.TINY]), 1e-323)
        # [2 units, 3 units] is exactly 2.5 units as well.
        self.assertEqual(stats.median([2 * self.TINY, 3 * self.TINY]), 1e-323)
        # Equal endpoints short-circuit without interpolating.
        self.assertEqual(stats.median([2 * self.TINY, 2 * self.TINY]), 1e-323)

    def test_percentile_between_subnormals_is_exact(self):
        # 40% of the way from 1 unit to 2 units is exactly 1.4 units,
        # which rounds to the nearer 1 unit; the float form flushed
        # the low term and answered 2 units.
        self.assertEqual(stats.percentile([self.TINY, 2 * self.TINY], 40), self.TINY)
        # 25% of the way from 1 unit to 3 units is exactly 1.5 units,
        # a tie that rounds to even (2 units).
        self.assertEqual(stats.percentile([self.TINY, 3 * self.TINY], 25), 1e-323)
        # 10% of the way from 1 unit to 5 units is exactly 1.4 units.
        self.assertEqual(stats.percentile([self.TINY, 5 * self.TINY], 10), self.TINY)
        # 60% of the way from 1 unit to 2 units is exactly 1.6 units,
        # which rounds to the nearer 2 units.
        self.assertEqual(stats.percentile([self.TINY, 2 * self.TINY], 60), 1e-323)

    def test_subnormal_interpolation_never_flushes_to_zero(self):
        # Every weighted combination of positive subnormals is
        # positive; none may come back as an invented zero.
        units = [self.TINY * k for k in range(1, 8)]
        for lo in units:
            for hi in units:
                for pct in (10, 25, 40, 50, 60, 75, 90):
                    result = stats.percentile([lo, hi], pct)
                    self.assertGreater(result, 0.0)
        for seq in ([self.TINY, 2 * self.TINY], [self.TINY, 3 * self.TINY]):
            self.assertGreater(stats.median(seq), 0.0)

    def test_normal_range_interpolation_unchanged(self):
        # Exact interpolation agrees with the float form wherever the
        # float form was already exact.
        self.assertEqual(stats.median([1, 2, 3, 4]), 2.5)
        # (4.0 + 1e16) / 2 is exactly representable: 5000000000000002.
        self.assertEqual(stats.median([1e16, 1e16, 2.0, 4.0]), 5000000000000002.0)
        self.assertAlmostEqual(stats.percentile([10, 20, 30], 95), 29.0)


class MeanOverflowFallbackTests(unittest.TestCase):
    """The overflow fallback keeps cancellation residuals whole."""

    def test_cancellation_residual_survives_whole(self):
        # The exact total is 1.0: fsum raises on the overflowing
        # partials, and the fallback must keep the residual whole —
        # the honest mean is exactly 0.2, where the old scaled form
        # answered 0.20000000000000018.
        big = 1e308
        self.assertEqual(stats.mean([big, big, -big, -big, 1.0]), 0.2)
        # A residual below the ulp of the mean is honestly lost, but
        # no approximation error may appear beside it.
        self.assertEqual(stats.mean([big, big, -big, -big]), 0.0)
        self.assertEqual(stats.mean([big, -big, big, -big, 1.0]), 0.2)

    def test_overlapping_huge_values_stay_honest(self):
        # A same-sign sum beyond the float range keeps a finite mean.
        big = 1e308
        self.assertEqual(stats.mean([big, big]), big)
        self.assertEqual(stats.mean([big, big, big]), big)
        # The tiny residual rides along exactly: the honest mean of
        # [1e308, 1e308, 1.0] is (2e308 + 1) / 3, which rounds to the
        # same float whether or not the residual is representable
        # in the result (it is not — 1.0 is below any ulp of it).
        self.assertEqual(stats.mean([big, big, 1.0]), 6.666666666666666e307)
        # Cancellation down to a subnormal-scale residual survives
        # exactly: the total is 6 units over 10 values, the exact
        # mean is 0.6 units, which rounds to 1 unit.
        tiny = 5e-324
        self.assertEqual(stats.mean([big, big, -big, -big] + [tiny] * 6), tiny)

    def test_tiny_and_ordinary_means_unchanged(self):
        tiny = 5e-324
        self.assertEqual(stats.mean([tiny, tiny]), tiny)
        self.assertEqual(stats.mean([tiny, 2 * tiny, 3 * tiny]), 2 * tiny)
        self.assertEqual(stats.mean([1, 2, 3]), 2.0)
        self.assertEqual(stats.mean([1e16, 1.0, -1e16]), 1.0 / 3.0)


if __name__ == "__main__":
    unittest.main()
