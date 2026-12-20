"""Tests for report aggregation and margin math (synthetic records only)."""

import json
import math
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from bench_harness import metering, report  # noqa: E402


def _jsonl_records(lines):
    parsed = metering.parse_usage_jsonl_lines(lines)
    assert parsed.malformed_count == 0, "fixture lines must parse cleanly"
    return parsed.records


PR_REVIEW_LINES = [
    '{"kind": "pr_review", "prompt_tokens": 1000, "cached_tokens": 0,'
    ' "completion_tokens": 200, "duration_ms": 1000}',
    '{"kind": "pr_review", "prompt_tokens": 1000, "cached_tokens": 0,'
    ' "completion_tokens": 200, "duration_ms": 2000}',
    '{"kind": "audit", "prompt_tokens": 2000, "cached_tokens": 0,'
    ' "completion_tokens": 400, "duration_ms": 3000}',
]
# Costs: pr_review records cost 0.00014 each, audit costs 0.00028.
UNIT_MEDIAN = 0.00014


class MarginTests(unittest.TestCase):
    """Margin table math against hand-computed values."""

    def _usage_records(self):
        return _jsonl_records(PR_REVIEW_LINES)

    def test_margin_rows_hand_computed(self):
        section = report.build_margin_section(self._usage_records())
        self.assertEqual(section["basis"], "pr_review")
        self.assertAlmostEqual(section["unit_cost_median_usd"], UNIT_MEDIAN, places=12)
        rows = {row["plan"]: row for row in section["rows"]}
        # Pro: 200 * 0.00014 = 0.028 USD at full quota; 15 - 0.028 = 14.972.
        self.assertAlmostEqual(rows["pro"]["cost_at_full_quota_median_usd"], 0.028, places=12)
        self.assertAlmostEqual(rows["pro"]["gross_margin_usd"], 14.972, places=12)
        self.assertAlmostEqual(
            rows["pro"]["gross_margin_pct"], 99.8133333333, places=9
        )
        self.assertAlmostEqual(
            rows["pro"]["break_even_reviews"], 107142.857142857, places=6
        )
        # Free: 50 * 0.00014 = 0.007 USD exposure, no revenue.
        self.assertAlmostEqual(
            rows["free"]["free_plan_cost_exposure_usd"], 0.007, places=12
        )
        self.assertIsNone(rows["free"]["gross_margin_pct"])
        self.assertIsNone(rows["free"]["break_even_reviews"])
        # Team: 500 pooled, $60 revenue at minimum seats; 500 * 0.00014 = 0.07.
        self.assertAlmostEqual(rows["team"]["cost_at_full_quota_median_usd"], 0.07, places=12)
        self.assertAlmostEqual(rows["team"]["gross_margin_usd"], 59.93, places=12)

    def test_basis_falls_back_to_overall(self):
        lines = [
            '{"kind": "audit", "prompt_tokens": 1000, "cached_tokens": 0,'
            ' "completion_tokens": 200, "duration_ms": 500}',
        ]
        section = report.build_margin_section(_jsonl_records(lines))
        self.assertEqual(section["basis"], "overall")

    def test_zero_priced_records_not_measured(self):
        section = report.build_margin_section([])
        self.assertIsNone(section["basis"])
        self.assertEqual(section["rows"], [])
        self.assertIn("not measured", section["note"])

    def test_hostile_plan_name_escaped_in_margin_table(self):
        # A plan name is caller-supplied via the plans dict; it must
        # render as literal table-cell text and never forge rows,
        # columns, or markup.
        plans = {
            "evil | *b* `x` [l](u)\nFAKE": {
                "monthly_price_usd": 15.0,
                "monthly_reviews": 200,
            },
            "free": {"monthly_price_usd": 0.0, "monthly_reviews": 50},
        }
        cost_report = report.build_cost_report(
            metering_records=[],
            metering_sources=[],
            metering_malformed_count=0,
            usage_records=_jsonl_records(PR_REVIEW_LINES),
            usage_malformed_count=0,
            usage_clamped_count=0,
            plans=plans,
        )
        markdown = report.render_cost_report_markdown(cost_report)
        margin_rows = [l for l in markdown.splitlines() if l.startswith("| evil")]
        self.assertEqual(len(margin_rows), 1)
        row = margin_rows[0]
        self.assertNotIn("\n", row)
        self.assertNotIn("| *b*", row)
        self.assertNotIn("[l](u)", row)
        self.assertIn("\\u000A", row)
        # No forged table row: the header still has 9 columns and the
        # hostile row keeps the same count over unescaped pipes.
        import re as _re

        split_re = _re.compile(r"(?<!\\)\|")
        header = [l for l in markdown.splitlines() if l.startswith("| Plan ")][0]
        self.assertEqual(len(split_re.split(row)), len(split_re.split(header)))
        # The JSON render is safe by construction (json.dumps escapes
        # control characters) and keeps the raw plan name.
        parsed = json.loads(report.render_cost_report_json(cost_report))
        self.assertEqual(
            parsed["margin"]["rows"][0]["plan"], "evil | *b* `x` [l](u)\nFAKE"
        )

    def test_hostile_plan_values_render_without_crashing(self):
        # Non-numeric plan parameters degrade to n/a/None instead of
        # raising, and their markdown rendering stays single-line.
        plans = {
            "weird": {
                "monthly_price_usd": "evil\nFAKE",
                "monthly_reviews": "x|y",
            }
        }
        cost_report = report.build_cost_report(
            metering_records=[],
            metering_sources=[],
            metering_malformed_count=0,
            usage_records=_jsonl_records(PR_REVIEW_LINES),
            usage_malformed_count=0,
            usage_clamped_count=0,
            plans=plans,
        )
        markdown = report.render_cost_report_markdown(cost_report)
        row = [l for l in markdown.splitlines() if l.startswith("| weird")][0]
        self.assertNotIn("\n", row)
        self.assertIn("n/a", row)
        self.assertIn("Team assumption", markdown)

    def test_huge_plan_quota_degrades_to_n_a(self):
        # A quota beyond the finite float range is bounded at the
        # plan boundary and degrades to None ("n/a"/null) instead of
        # saturating the figures with a fabricated infinity.
        plans = {"huge": {"monthly_price_usd": 15.0, "monthly_reviews": 10**400}}
        section = report.build_margin_section(
            _jsonl_records(PR_REVIEW_LINES), plans=plans
        )
        row = section["rows"][0]
        self.assertIsNone(row["monthly_reviews"])
        self.assertIsNone(row["cost_at_full_quota_median_usd"])
        self.assertIsNone(row["cost_at_full_quota_p95_usd"])
        self.assertIsNone(row["gross_margin_usd"])
        self.assertIsNone(row["gross_margin_pct"])


class MarginHostileInputTests(unittest.TestCase):
    """Every hostile price/quota combination degrades to n/a, never a
    crash and never a fabricated number. Expectations are hand-decided
    literals, never values derived from the implementation's own
    helpers."""

    # Each price paired with a hand-decided expectation, computed
    # independently of the implementation's helpers: can the value
    # act as a usable plan number (a finite number — never a
    # boolean, a non-numeric value, or an integer beyond the finite
    # float range)? When it cannot, every price-derived figure is
    # None ("n/a"/null).
    PRICES = (
        (15.0, True),
        (-15.0, True),  # negative, but an honest usable number
        (0.0, True),  # the free plan's price
        (10**400, False),  # integer beyond the finite float range
        (float("nan"), False),
        ("not-a-number", False),
        (None, False),
        (True, False),  # boolean, never a plan number
        ([15], False),  # nested structure
    )
    # Each quota paired with a hand-decided expectation, computed
    # independently of the implementation's helpers: can the value
    # yield a cost at full quota (a finite or saturating number —
    # never negative, unavailable, boolean, or beyond the float
    # range)? When it cannot, the quota-derived figures are None.
    QUOTAS = (
        (200, True),
        (0, True),
        (-200, False),  # a negative review count is not a usable quota
        (-0.5, False),
        (float("inf"), True),  # saturates the cost, never None
        (10**400, False),
        (float("nan"), False),
        ("not-a-number", False),
        (None, False),
        (True, False),
    )

    DERIVED_FIELDS = (
        "cost_at_full_quota_median_usd",
        "cost_at_full_quota_p95_usd",
        "gross_margin_usd",
        "gross_margin_pct",
        "break_even_reviews",
        "free_plan_cost_exposure_usd",
    )

    def _usage_records(self):
        return _jsonl_records(PR_REVIEW_LINES)

    def test_price_numeric_quota_unavailable_degrades_row(self):
        # The crash case from the review: a numeric price with an
        # unavailable quota must degrade the quota-derived figures to
        # None ("n/a"), not raise TypeError on the unavailable cost.
        plans = {"pro": {"monthly_price_usd": 15.0, "monthly_reviews": "x"}}
        section = report.build_margin_section(self._usage_records(), plans=plans)
        row = section["rows"][0]
        self.assertIsNone(row["cost_at_full_quota_median_usd"])
        self.assertIsNone(row["cost_at_full_quota_p95_usd"])
        self.assertIsNone(row["gross_margin_usd"])
        self.assertIsNone(row["gross_margin_pct"])
        self.assertIsNone(row["free_plan_cost_exposure_usd"])
        # Break-even depends on price and unit cost only; it stays.
        self.assertAlmostEqual(row["break_even_reviews"], 107142.857, places=3)
        markdown = report.render_cost_report_markdown(
            report.build_cost_report(
                metering_records=[],
                metering_sources=[],
                metering_malformed_count=0,
                usage_records=self._usage_records(),
                usage_malformed_count=0,
                usage_clamped_count=0,
                plans=plans,
            )
        )
        row_line = [l for l in markdown.splitlines() if l.startswith("| pro")][0]
        self.assertIn("n/a", row_line)
        self.assertNotIn("nan", row_line.lower())

    def test_hostile_price_quota_matrix_never_crashes_or_fabricates(self):
        # Every combination of numeric/negative/huge/NaN/unavailable
        # price and quota renders without raising, and no derived
        # figure is ever NaN; which figures degrade is decided by the
        # hand-computed expectations above, not by asking the
        # implementation's own helpers.
        for price, price_usable in self.PRICES:
            for quota, quota_usable in self.QUOTAS:
                plan = {"monthly_price_usd": price, "monthly_reviews": quota}
                section = report.build_margin_section(
                    self._usage_records(), plans={"p": plan}
                )
                row = section["rows"][0]
                for field in self.DERIVED_FIELDS:
                    value = row[field]
                    self.assertTrue(
                        value is None
                        or (isinstance(value, float) and not math.isnan(value)),
                        f"{field} is NaN for price={price!r} quota={quota!r}",
                    )
                # An unusable quota degrades the quota-derived cost.
                if not quota_usable:
                    self.assertIsNone(
                        row["cost_at_full_quota_median_usd"],
                        f"quota {quota!r} must degrade the quota-derived cost",
                    )
                # An unusable price degrades the price-derived
                # figures.
                if not price_usable:
                    self.assertIsNone(row["gross_margin_usd"])
                    self.assertIsNone(row["gross_margin_pct"])
                    self.assertIsNone(row["break_even_reviews"])

    def test_huge_price_and_quota_degrade_to_n_a_never_nan(self):
        # Both plan values are beyond the finite float range: they
        # are bounded at the plan boundary and degrade to None
        # ("n/a"/null), never a fabricated NaN or a saturated figure.
        plans = {"huge": {"monthly_price_usd": 10**400, "monthly_reviews": 10**400}}
        section = report.build_margin_section(self._usage_records(), plans=plans)
        row = section["rows"][0]
        self.assertIsNone(row["monthly_price_usd"])
        self.assertIsNone(row["monthly_reviews"])
        self.assertIsNone(row["cost_at_full_quota_median_usd"])
        self.assertIsNone(row["gross_margin_usd"])
        self.assertIsNone(row["gross_margin_pct"])
        self.assertIsNone(row["break_even_reviews"])
        markdown = report.render_cost_report_markdown(
            report.build_cost_report(
                metering_records=[],
                metering_sources=[],
                metering_malformed_count=0,
                usage_records=self._usage_records(),
                usage_malformed_count=0,
                usage_clamped_count=0,
                plans=plans,
            )
        )
        row_line = [l for l in markdown.splitlines() if l.startswith("| huge")][0]
        self.assertNotIn("nan", row_line.lower())
        self.assertIn("n/a", row_line)

    def test_huge_price_with_numeric_quota_degrades_price_figures(self):
        # A huge price degrades the price-derived figures to None;
        # the quota-derived cost at full quota stays honest.
        plans = {"huge": {"monthly_price_usd": 10**400, "monthly_reviews": 200}}
        section = report.build_margin_section(self._usage_records(), plans=plans)
        row = section["rows"][0]
        self.assertAlmostEqual(row["cost_at_full_quota_median_usd"], 0.028, places=12)
        self.assertIsNone(row["gross_margin_usd"])
        self.assertIsNone(row["gross_margin_pct"])
        self.assertIsNone(row["break_even_reviews"])

    def test_huge_int_plan_values_render_n_a_and_null(self):
        # The regression from the review: a plan value that is an
        # integer with more digits than the interpreter's str() limit
        # used to crash the Markdown render (str()) and the JSON
        # render (json.dumps); it is bounded at the plan boundary and
        # degrades to "n/a"/null in both outputs.
        plans = {"team": {"monthly_price_usd": 10**5000, "monthly_reviews": 10**5000}}
        cost_report = report.build_cost_report(
            metering_records=[],
            metering_sources=[],
            metering_malformed_count=0,
            usage_records=_jsonl_records(PR_REVIEW_LINES),
            usage_malformed_count=0,
            usage_clamped_count=0,
            plans=plans,
        )
        row = cost_report["margin"]["rows"][0]
        self.assertIsNone(row["monthly_price_usd"])
        self.assertIsNone(row["monthly_reviews"])
        # The team assumption text (derived from the same values)
        # degrades instead of crashing str().
        self.assertIn("n/a", cost_report["margin"]["team_assumption"])
        markdown = report.render_cost_report_markdown(cost_report)
        row_line = [l for l in markdown.splitlines() if l.startswith("| team")][0]
        self.assertIn("n/a", row_line)
        self.assertNotIn("nan", row_line.lower())
        parsed = json.loads(report.render_cost_report_json(cost_report))
        parsed_row = parsed["margin"]["rows"][0]
        self.assertIsNone(parsed_row["monthly_price_usd"])
        self.assertIsNone(parsed_row["monthly_reviews"])
        self.assertIsNone(parsed_row["cost_at_full_quota_median_usd"])

    def test_nested_huge_int_plan_values_render_n_a_and_null(self):
        # The round-nine finding: a nested structure hiding a huge
        # integer passed the top-level bound (only plain integers
        # were checked) and crashed the Markdown render's str() —
        # the boundary now degrades any nested plan value wholesale
        # before rendering, in both output formats.
        plans = {
            "team": {
                "monthly_price_usd": [10**5000],
                "monthly_reviews": {"pooled": 10**400},
            }
        }
        cost_report = report.build_cost_report(
            metering_records=[],
            metering_sources=[],
            metering_malformed_count=0,
            usage_records=_jsonl_records(PR_REVIEW_LINES),
            usage_malformed_count=0,
            usage_clamped_count=0,
            plans=plans,
        )
        row = cost_report["margin"]["rows"][0]
        self.assertIsNone(row["monthly_price_usd"])
        self.assertIsNone(row["monthly_reviews"])
        self.assertIsNone(row["cost_at_full_quota_median_usd"])
        # The team assumption text (derived from the same values)
        # degrades instead of crashing str().
        self.assertIn("n/a", cost_report["margin"]["team_assumption"])
        markdown = report.render_cost_report_markdown(cost_report)
        row_line = [l for l in markdown.splitlines() if l.startswith("| team")][0]
        self.assertIn("n/a", row_line)
        self.assertNotIn("[", row_line)
        self.assertNotIn("{", row_line)
        parsed = json.loads(report.render_cost_report_json(cost_report))
        parsed_row = parsed["margin"]["rows"][0]
        self.assertIsNone(parsed_row["monthly_price_usd"])
        self.assertIsNone(parsed_row["monthly_reviews"])
        # The retained plans structure never carries the raw nested
        # values: the JSON emission sees the bounded, validated
        # values (None for the degraded ones).
        self.assertIsNone(parsed["margin"]["plans"]["team"]["monthly_price_usd"])
        self.assertIsNone(parsed["margin"]["plans"]["team"]["monthly_reviews"])

    def test_plans_structure_retains_bounded_validated_values_only(self):
        # The report structure never carries raw caller-supplied plan
        # values through to rendering or JSON: only the bounded,
        # validated numbers the arithmetic uses are retained, and
        # unavailable ones become the documented None marker
        # ("n/a"/null).
        plans = {
            "paid": {"monthly_price_usd": 15.0, "monthly_reviews": 200},
            "stringy": {"monthly_price_usd": "15.0", "monthly_reviews": "x"},
            "nested": {
                "monthly_price_usd": [15],
                "monthly_reviews": {"pooled": 200},
            },
            "huge": {"monthly_price_usd": 10**400, "monthly_reviews": 10**400},
        }
        cost_report = report.build_cost_report(
            metering_records=[],
            metering_sources=[],
            metering_malformed_count=0,
            usage_records=_jsonl_records(PR_REVIEW_LINES),
            usage_malformed_count=0,
            usage_clamped_count=0,
            plans=plans,
        )
        retained = cost_report["margin"]["plans"]
        self.assertEqual(
            retained,
            {
                "paid": {"monthly_price_usd": 15.0, "monthly_reviews": 200.0},
                "stringy": {"monthly_price_usd": None, "monthly_reviews": None},
                "nested": {"monthly_price_usd": None, "monthly_reviews": None},
                "huge": {"monthly_price_usd": None, "monthly_reviews": None},
            },
        )
        # The bounded values are exactly what the arithmetic used:
        # the paid plan's row is computed from them.
        rows = {row["plan"]: row for row in cost_report["margin"]["rows"]}
        self.assertAlmostEqual(
            rows["paid"]["cost_at_full_quota_median_usd"], 0.028, places=12
        )
        # The JSON render carries the same bounded structure.
        parsed = json.loads(report.render_cost_report_json(cost_report))
        self.assertEqual(parsed["margin"]["plans"], retained)

    def test_fmt_and_json_safe_backstop_huge_integers(self):
        # Backstops behind the plan boundary: a huge integer that
        # reaches a formatter or the JSON normalizer degrades to
        # "n/a"/null instead of raising the interpreter's digit-limit
        # error.
        self.assertEqual(report._fmt(10**5000), "n/a")
        self.assertIsNone(report._json_safe(10**5000))
        self.assertIsNone(report._json_safe({"nested": [10**5000]})["nested"][0])
        # The same integer hiding inside a nested value — a list
        # item, a dict value, a dict key — degrades the whole value
        # or drops the entry instead of crashing the str() and JSON
        # renders.
        self.assertEqual(report._fmt([10**5000]), "n/a")
        self.assertEqual(report._fmt({"seats": 10**5000}), "n/a")
        self.assertEqual(report._fmt_cell((10**5000,)), "n/a")
        self.assertEqual(report._fmt_cell({"seats": [10**5000]}), "n/a")
        self.assertEqual(report._json_safe({10**5000: "x"}), {})
        self.assertEqual(
            report._json_safe({"keep": 1, 10**5000: "x"}), {"keep": 1}
        )
        # Float-representable integers render as before.
        self.assertEqual(report._fmt(123), "123")
        self.assertEqual(report._json_safe(123), 123)

    def test_negative_price_margin_usd_is_honest_arithmetic(self):
        # A negative price is a usable number: the margin USD shows the
        # honest arithmetic, while percent and break-even (undefined
        # without revenue) degrade to None.
        plans = {"neg": {"monthly_price_usd": -15.0, "monthly_reviews": 200}}
        section = report.build_margin_section(self._usage_records(), plans=plans)
        row = section["rows"][0]
        self.assertAlmostEqual(row["cost_at_full_quota_median_usd"], 0.028, places=12)
        self.assertAlmostEqual(row["gross_margin_usd"], -15.028, places=12)
        self.assertIsNone(row["gross_margin_pct"])
        self.assertIsNone(row["break_even_reviews"])
        self.assertIsNone(row["free_plan_cost_exposure_usd"])

    def test_negative_quota_is_not_a_usable_quota(self):
        # A negative review count must not produce a fabricated
        # negative cost at full quota.
        plans = {"neg": {"monthly_price_usd": 15.0, "monthly_reviews": -200}}
        section = report.build_margin_section(self._usage_records(), plans=plans)
        row = section["rows"][0]
        self.assertIsNone(row["cost_at_full_quota_median_usd"])
        self.assertIsNone(row["cost_at_full_quota_p95_usd"])
        self.assertIsNone(row["gross_margin_usd"])
        self.assertIsNone(row["gross_margin_pct"])
        self.assertIsNone(row["free_plan_cost_exposure_usd"])

    def test_free_plan_with_unavailable_quota_has_no_exposure(self):
        plans = {"free": {"monthly_price_usd": 0.0, "monthly_reviews": "x"}}
        section = report.build_margin_section(self._usage_records(), plans=plans)
        row = section["rows"][0]
        self.assertIsNone(row["free_plan_cost_exposure_usd"])

    def test_zero_unit_cost_times_infinite_quota_is_none_never_nan(self):
        # The 0 * inf regression: a zero unit cost against an
        # infinite quota must degrade the quota-derived figures to
        # None ("n/a"), never a fabricated NaN that would surface in
        # the rendered report.
        lines = [
            '{"kind": "pr_review", "prompt_tokens": 0, "cached_tokens": 0,'
            ' "completion_tokens": 0, "duration_ms": 100}',
        ]
        plans = {"unlimited": {"monthly_price_usd": 15.0, "monthly_reviews": float("inf")}}
        section = report.build_margin_section(_jsonl_records(lines), plans=plans)
        row = section["rows"][0]
        self.assertEqual(section["unit_cost_median_usd"], 0.0)
        self.assertIsNone(row["cost_at_full_quota_median_usd"])
        self.assertIsNone(row["cost_at_full_quota_p95_usd"])
        self.assertIsNone(row["gross_margin_usd"])
        self.assertIsNone(row["gross_margin_pct"])
        self.assertIsNone(row["free_plan_cost_exposure_usd"])
        markdown = report.render_cost_report_markdown(
            report.build_cost_report(
                metering_records=[],
                metering_sources=[],
                metering_malformed_count=0,
                usage_records=_jsonl_records(lines),
                usage_malformed_count=0,
                usage_clamped_count=0,
                plans=plans,
            )
        )
        row_line = [l for l in markdown.splitlines() if l.startswith("| unlimited")][0]
        self.assertNotIn("nan", row_line.lower())
        self.assertIn("n/a", row_line)


class MarginTableCellEscapingTests(unittest.TestCase):
    """Every value rendered into a report table cell is escaped,
    including formatted prices and derived figures."""

    def _markdown(self, plans):
        return report.render_cost_report_markdown(
            report.build_cost_report(
                metering_records=[],
                metering_sources=[],
                metering_malformed_count=0,
                usage_records=_jsonl_records(PR_REVIEW_LINES),
                usage_malformed_count=0,
                usage_clamped_count=0,
                plans=plans,
            )
        )

    def test_formatted_price_with_pipes_cannot_forge_columns(self):
        # A hostile price string lands in the formatted price cell;
        # its pipes must be escaped so the row keeps the header's
        # column count.
        markdown = self._markdown(
            {
                "evil": {
                    "monthly_price_usd": "15 | fake | *b* [l](u)",
                    "monthly_reviews": 200,
                }
            }
        )
        row = [l for l in markdown.splitlines() if l.startswith("| evil")][0]
        self.assertIn("15 \\| fake \\| \\*b\\* \\[l\\](u)", row)
        self.assertNotIn("15 | fake", row)
        self.assertNotIn("*b*", row)
        import re as _re

        split_re = _re.compile(r"(?<!\\)\|")
        header = [l for l in markdown.splitlines() if l.startswith("| Plan ")][0]
        self.assertEqual(len(split_re.split(row)), len(split_re.split(header)))

    def test_hostile_price_cell_placeholders_generated_once(self):
        # The price cell is escaped from the raw value, so a control
        # character becomes exactly one visible placeholder (the
        # backslash is doubled once for Markdown), never two.
        markdown = self._markdown(
            {"weird": {"monthly_price_usd": "evil\nFAKE", "monthly_reviews": 200}}
        )
        row = [l for l in markdown.splitlines() if l.startswith("| weird")][0]
        self.assertIn("evil" + 2 * "\\" + "u000AFAKE", row)
        self.assertNotIn(4 * "\\" + "u000A", row)

    def test_hostile_quota_cell_keeps_the_row_intact(self):
        markdown = self._markdown(
            {"evil": {"monthly_price_usd": 15.0, "monthly_reviews": "q|r\nFAKE"}}
        )
        row = [l for l in markdown.splitlines() if l.startswith("| evil")][0]
        self.assertIn("q\\|r", row)
        self.assertNotIn("\n", row)
        import re as _re

        split_re = _re.compile(r"(?<!\\)\|")
        header = [l for l in markdown.splitlines() if l.startswith("| Plan ")][0]
        self.assertEqual(len(split_re.split(row)), len(split_re.split(header)))

    def test_usage_table_cells_are_escaped(self):
        # The per-kind usage tables render every value through the
        # cell escaper too; a hostile aggregate value (only reachable
        # through the internal aggregate dict) cannot forge a column.
        agg = report.aggregate_usage(_jsonl_records(PR_REVIEW_LINES))
        agg["cost_median_usd"] = "x | forged | *b*"
        lines = report._usage_table("Kind: pr_review", agg)
        row = [l for l in lines if l.startswith("| Cost median")][0]
        self.assertIn("x \\| forged \\| \\*b\\*", row)
        self.assertNotIn("| forged |", "".join(lines))

    def test_margin_pct_n_a_labelled_free_plan_only_for_free_plan(self):
        # An unavailable quota on a paid plan renders plain "n/a" for
        # the margin percent, not the free-plan label.
        markdown = self._markdown(
            {"pro": {"monthly_price_usd": 15.0, "monthly_reviews": "x"}}
        )
        row = [l for l in markdown.splitlines() if l.startswith("| pro")][0]
        self.assertNotIn("n/a (free plan)", row)
        self.assertIn("n/a", row)
        # The actual free plan keeps its explanatory label.
        markdown = self._markdown(
            {"free": {"monthly_price_usd": 0.0, "monthly_reviews": 50}}
        )
        row = [l for l in markdown.splitlines() if l.startswith("| free")][0]
        self.assertIn("n/a (free plan)", row)


class CostReportTests(unittest.TestCase):
    """Whole-report assembly and rendering."""

    def test_report_markdown_and_json(self):
        metering_parsed = metering.parse_metering_lines(
            [
                '{"ts": "t", "plan": "free", "input_chars": 100}',
                '{"ts": "t", "plan": "pro", "input_chars": 200}',
                '{"ts": "t", "plan": "pro", "input_chars": 300}',
                "{broken",
            ]
        )
        cost_report = report.build_cost_report(
            metering_records=metering_parsed.records,
            metering_sources=[{"path": "/synthetic/metering.jsonl", "origin": "test"}],
            metering_malformed_count=metering_parsed.malformed_count,
            usage_records=_jsonl_records(PR_REVIEW_LINES),
            usage_malformed_count=0,
            usage_clamped_count=0,
        )
        markdown = report.render_cost_report_markdown(cost_report)
        self.assertIn("unpriced", markdown)
        self.assertIn("free: 1", markdown)
        # input_chars median over [100, 200, 300] is 200.
        self.assertIn("200.0", markdown)
        self.assertIn("Margin vs plans", markdown)
        self.assertIn("pr_review", markdown)
        # No raw input line may be echoed into the report.
        self.assertNotIn("{broken", markdown)
        # JSON render must round-trip.
        parsed = json.loads(report.render_cost_report_json(cost_report))
        self.assertEqual(parsed["usage"]["priced_record_count"], 3)
        self.assertEqual(parsed["metering"]["record_count"], 3)
        self.assertEqual(parsed["metering"]["per_plan_counts"], {"free": 1, "pro": 2})

    def test_truncation_flags_surface_in_json_and_markdown(self):
        cost_report = report.build_cost_report(
            metering_records=[],
            metering_sources=[{"path": "/synthetic/metering.jsonl", "origin": "test"}],
            metering_malformed_count=0,
            metering_input_truncated=True,
            usage_records=[],
            usage_malformed_count=0,
            usage_clamped_count=0,
            usage_input_truncated=True,
        )
        self.assertTrue(cost_report["metering"]["input_truncated"])
        self.assertTrue(cost_report["usage"]["input_truncated"])
        markdown = report.render_cost_report_markdown(cost_report)
        self.assertIn("partial input only", markdown)
        parsed = json.loads(report.render_cost_report_json(cost_report))
        self.assertTrue(parsed["metering"]["input_truncated"])
        self.assertTrue(parsed["usage"]["input_truncated"])

    def test_no_truncation_means_no_warning(self):
        cost_report = report.build_cost_report(
            metering_records=[],
            metering_sources=[],
            metering_malformed_count=0,
            usage_records=[],
            usage_malformed_count=0,
            usage_clamped_count=0,
        )
        self.assertFalse(cost_report["metering"]["input_truncated"])
        self.assertFalse(cost_report["usage"]["input_truncated"])
        markdown = report.render_cost_report_markdown(cost_report)
        self.assertNotIn("partial input only", markdown)

    def test_hostile_source_path_escaped_in_markdown(self):
        # The metering source path comes from the invocation
        # environment; a hostile path must not forge markup or lines.
        # The path sits in a code span; control characters become
        # visible placeholders, so the forged heading stays inside the
        # source line.
        cost_report = report.build_cost_report(
            metering_records=[],
            metering_sources=[
                {
                    "path": "/tmp/x|y\\|z \r\n# forged heading",
                    "origin": "explicit --metering-jsonl",
                }
            ],
            metering_malformed_count=0,
            usage_records=[],
            usage_malformed_count=0,
            usage_clamped_count=0,
        )
        markdown = report.render_cost_report_markdown(cost_report)
        # The literal backslash in the path renders as two visible
        # backslashes (render_control_placeholders escapes backslashes
        # so literal \uXXXX text cannot collide with a generated
        # placeholder), and the CR/LF become visible placeholders.
        self.assertIn(
            "`/tmp/x|y" + 2 * "\\" + "|z \\u000D\\u000A# forged heading`",
            markdown,
        )
        self.assertNotIn("\r", markdown)
        self.assertNotIn("\n# forged heading", markdown)

    def test_backticks_in_source_path_cannot_break_the_code_span(self):
        # The code-span delimiter grows past any backtick run inside
        # the path, so the path always renders verbatim.
        cost_report = report.build_cost_report(
            metering_records=[],
            metering_sources=[
                {"path": "/tmp/me`ter`ing.jsonl", "origin": "test"},
                {"path": "`/tmp/leading", "origin": "test"},
                {"path": "/tmp/trailing`", "origin": "test"},
            ],
            metering_malformed_count=0,
            usage_records=[],
            usage_malformed_count=0,
            usage_clamped_count=0,
        )
        markdown = report.render_cost_report_markdown(cost_report)
        self.assertIn("``/tmp/me`ter`ing.jsonl``", markdown)
        # Content that starts or ends with a backtick is space-padded
        # per the Markdown code-span rules.
        self.assertIn("`` `/tmp/leading ``", markdown)
        self.assertIn("`` /tmp/trailing` ``", markdown)

    def test_hostile_plan_name_in_per_plan_counts_escaped(self):
        # Plan names come from the metering records; the per-plan
        # counts line renders them as literal text.
        cost_report = report.build_cost_report(
            metering_records=[metering.MeteringRecord(plan="evil|x\nFAKE", input_chars=10)],
            metering_sources=[],
            metering_malformed_count=0,
            usage_records=[],
            usage_malformed_count=0,
            usage_clamped_count=0,
        )
        markdown = report.render_cost_report_markdown(cost_report)
        counts_line = [
            l for l in markdown.splitlines() if l.startswith("- per-plan counts:")
        ][0]
        self.assertNotIn("\nFAKE", markdown)
        self.assertIn("u000A", counts_line)
        # The pipe inside the plan name is escaped, so the name
        # stays one literal cell-like token on the line.
        self.assertIn("evil\\|x", counts_line)
        # The JSON output keeps the raw plan name, escaped by
        # json.dumps itself.
        parsed = json.loads(report.render_cost_report_json(cost_report))
        self.assertEqual(
            parsed["metering"]["per_plan_counts"], {"evil|x\nFAKE": 1}
        )

    def test_zero_priced_report_says_not_measured(self):
        cost_report = report.build_cost_report(
            metering_records=[],
            metering_sources=[],
            metering_malformed_count=0,
            usage_records=[],
            usage_malformed_count=0,
            usage_clamped_count=0,
        )
        markdown = report.render_cost_report_markdown(cost_report)
        self.assertIn("not measured", markdown)
        self.assertEqual(cost_report["usage"]["overall"], None)
        self.assertIn("not measured", cost_report["margin"]["note"])

    def test_json_render_is_strict_json_with_non_finite_figures(self):
        # Saturation can legitimately put infinite figures into the
        # report (an infinite quota, an overflowing cost), and json
        # would render them as the non-standard Infinity/NaN
        # literals; the JSON render must normalize every non-finite
        # float anywhere in the structure to null, so the output
        # parses with a strict parser.
        cost_report = report.build_cost_report(
            metering_records=[],
            metering_sources=[],
            metering_malformed_count=0,
            usage_records=_jsonl_records(PR_REVIEW_LINES),
            usage_malformed_count=0,
            usage_clamped_count=0,
            plans={
                "unlimited": {
                    "monthly_price_usd": 15.0,
                    "monthly_reviews": float("inf"),
                }
            },
        )
        # The in-memory report does carry a non-finite figure.
        self.assertEqual(
            cost_report["margin"]["rows"][0]["cost_at_full_quota_median_usd"],
            float("inf"),
        )
        # A NaN can only reach the structure through the internal
        # aggregate dict; inject one to pin the recursive
        # normalization alongside the saturated infinity.
        cost_report["usage"]["overall"]["cost_mean_usd"] = float("nan")
        cost_report["metering"]["input_chars_median"] = float("-inf")
        text = report.render_cost_report_json(cost_report)
        self.assertNotIn("Infinity", text)
        self.assertNotIn("NaN", text)

        def _reject(literal):
            raise ValueError(f"non-strict JSON literal in output: {literal}")

        parsed = json.loads(text, parse_constant=_reject)
        self.assertIsNone(parsed["margin"]["rows"][0]["cost_at_full_quota_median_usd"])
        self.assertIsNone(parsed["usage"]["overall"]["cost_mean_usd"])
        self.assertIsNone(parsed["metering"]["input_chars_median"])
        # Finite figures are untouched by the normalization.
        self.assertEqual(parsed["usage"]["priced_record_count"], 3)
        self.assertAlmostEqual(
            parsed["usage"]["overall"]["cost_median_usd"], UNIT_MEDIAN, places=12
        )

    def test_json_safe_normalizes_non_finite_recursively(self):
        # The normalization walks dicts, lists, and tuples at any
        # depth; finite numbers, strings, booleans, and None pass
        # through unchanged.
        structure = {
            "nan": float("nan"),
            "inf": float("inf"),
            "ninf": float("-inf"),
            "nested": [1.0, float("inf"), {"deep": [float("-inf")]}],
            "kept": 1.5,
            "text": "x",
            "flag": True,
            "none": None,
        }
        cleaned = report._json_safe(structure)
        self.assertEqual(
            cleaned,
            {
                "nan": None,
                "inf": None,
                "ninf": None,
                "nested": [1.0, None, {"deep": [None]}],
                "kept": 1.5,
                "text": "x",
                "flag": True,
                "none": None,
            },
        )

    def test_duration_stats_omit_records_without_duration(self):
        log_parsed = metering.parse_usage_log_lines(
            [
                "model usage: prompt_tokens=1000 completion_tokens=200"
                " total_tokens=1200 cached_tokens=0 reasoning_tokens=0"
                " cost_usd=0.000000 effort=medium structured=true",
            ]
        )
        agg = report.aggregate_usage(log_parsed.records)
        self.assertEqual(agg["record_count"], 1)
        self.assertIsNone(agg["duration_ms_median"])
        self.assertEqual(agg["duration_ms_present_count"], 0)


class ReviewUnitTests(unittest.TestCase):
    """Records sharing a review_id group into one summed review unit."""

    GROUPED_LINES = [
        '{"kind": "pr_review", "prompt_tokens": 1000, "cached_tokens": 0,'
        ' "completion_tokens": 200, "duration_ms": 1000, "review_id": "rev-1"}',
        '{"kind": "pr_review", "prompt_tokens": 500, "cached_tokens": 0,'
        ' "completion_tokens": 100, "duration_ms": 500, "review_id": "rev-1"}',
        '{"kind": "pr_review", "prompt_tokens": 700, "cached_tokens": 0,'
        ' "completion_tokens": 140, "duration_ms": 700, "review_id": "rev-2"}',
    ]
    # rev-1 unit: 0.00014 + 0.00007 = 0.00021; rev-2 unit: 0.000098.
    REV1_COST = 0.00014 + 0.00007
    REV2_COST = (700 * 0.07 + 140 * 0.35) / 1e6

    def test_grouping_sums_costs_tokens_and_durations(self):
        units, unit = report.build_review_units(_jsonl_records(self.GROUPED_LINES))
        self.assertEqual(unit, report.UNIT_REVIEW)
        self.assertEqual(len(units), 2)
        by_review = {u.review_id: u for u in units}
        self.assertAlmostEqual(by_review["rev-1"].cost_usd, self.REV1_COST, places=12)
        self.assertAlmostEqual(by_review["rev-1"].prompt_tokens, 1500)
        self.assertAlmostEqual(by_review["rev-1"].completion_tokens, 300)
        self.assertAlmostEqual(by_review["rev-1"].duration_ms, 1500)
        self.assertAlmostEqual(by_review["rev-2"].cost_usd, self.REV2_COST, places=12)

    def test_duration_omitted_when_any_record_lacks_it(self):
        lines = [
            '{"kind": "pr_review", "prompt_tokens": 100, "cached_tokens": 0,'
            ' "completion_tokens": 10, "duration_ms": 5, "review_id": "rev-1"}',
            '{"kind": "pr_review", "prompt_tokens": 100, "cached_tokens": 0,'
            ' "completion_tokens": 10, "review_id": "rev-1"}',
        ]
        units, _ = report.build_review_units(_jsonl_records(lines))
        self.assertEqual(len(units), 1)
        self.assertIsNone(units[0].duration_ms)

    def test_review_ids_do_not_group_across_kinds(self):
        lines = [
            '{"kind": "pr_review", "prompt_tokens": 100, "cached_tokens": 0,'
            ' "completion_tokens": 10, "review_id": "rev-1"}',
            '{"kind": "audit", "prompt_tokens": 100, "cached_tokens": 0,'
            ' "completion_tokens": 10, "review_id": "rev-1"}',
        ]
        units, _ = report.build_review_units(_jsonl_records(lines))
        self.assertEqual(len(units), 2)

    def test_ungrouped_records_are_per_call_units(self):
        units, unit = report.build_review_units(_jsonl_records(PR_REVIEW_LINES))
        self.assertEqual(unit, report.UNIT_MODEL_CALL)
        self.assertEqual(len(units), 3)

    def test_mixed_scope_labelled_mixed(self):
        lines = list(self.GROUPED_LINES) + [
            '{"kind": "pr_review", "prompt_tokens": 100, "cached_tokens": 0,'
            ' "completion_tokens": 10, "duration_ms": 5}',
        ]
        units, unit = report.build_review_units(_jsonl_records(lines))
        self.assertEqual(unit, report.UNIT_MIXED)
        agg = report.aggregate_usage(units, unit)
        self.assertIsNone(agg["cost_per_1000_reviews_median_usd"])
        self.assertIsNone(agg["cost_per_1000_model_calls_median_usd"])


class MarginUnitTests(unittest.TestCase):
    """The margin section states its unit basis and warns per-call."""

    def test_ungrouped_basis_is_per_call_with_warning(self):
        section = report.build_margin_section(_jsonl_records(PR_REVIEW_LINES))
        self.assertEqual(section["basis"], "pr_review")
        self.assertEqual(section["basis_unit"], report.UNIT_MODEL_CALL)
        # The warning is accurate for median- and mean-based figures
        # alike: a per-call basis does not measure per-review cost and
        # the figures are not comparable to a review quota — no
        # direction claim ("optimistic") is made, because a median of
        # per-call costs has no fixed ordering against per-review
        # costs.
        warning = section["warning"]
        self.assertIn("per model call, not per review", warning)
        self.assertIn("does not measure the cost of one review", warning)
        self.assertIn("not comparable to a review quota", warning)
        self.assertIn("review_id", warning)
        self.assertNotIn("optimistic", warning)
        markdown = report.render_cost_report_markdown(
            report.build_cost_report(
                metering_records=[],
                metering_sources=[],
                metering_malformed_count=0,
                usage_records=_jsonl_records(PR_REVIEW_LINES),
                usage_malformed_count=0,
                usage_clamped_count=0,
            )
        )
        self.assertIn("per model call", markdown)
        self.assertIn("Cost per 1,000 model calls", markdown)
        self.assertIn("does not measure the cost of one review", markdown)
        self.assertIn("not comparable to a review quota", markdown)
        self.assertNotIn("optimistic", markdown)

    def test_grouped_basis_is_per_review_without_warning(self):
        records = _jsonl_records(ReviewUnitTests.GROUPED_LINES)
        section = report.build_margin_section(records)
        self.assertEqual(section["basis_unit"], report.UNIT_REVIEW)
        self.assertIsNone(section["warning"])
        # Unit cost is the median over grouped review units:
        # median([0.000098, 0.00021]) = 0.000154.
        self.assertAlmostEqual(
            section["unit_cost_median_usd"],
            (ReviewUnitTests.REV1_COST + ReviewUnitTests.REV2_COST) / 2,
            places=12,
        )
        markdown = report.render_cost_report_markdown(
            report.build_cost_report(
                metering_records=[],
                metering_sources=[],
                metering_malformed_count=0,
                usage_records=records,
                usage_malformed_count=0,
                usage_clamped_count=0,
            )
        )
        self.assertIn("Cost per 1,000 reviews", markdown)
        self.assertNotIn("Warning: the unit-cost basis is per model call", markdown)
        self.assertNotIn("Cost per 1,000 model calls", markdown)

    def test_mixed_basis_warns(self):
        lines = list(ReviewUnitTests.GROUPED_LINES) + [
            '{"kind": "pr_review", "prompt_tokens": 100, "cached_tokens": 0,'
            ' "completion_tokens": 10, "duration_ms": 5}',
        ]
        section = report.build_margin_section(_jsonl_records(lines))
        self.assertEqual(section["basis_unit"], report.UNIT_MIXED)
        self.assertIn("not comparable to a review quota", section["warning"])
        self.assertNotIn("optimistic", section["warning"])


class TeamAssumptionTests(unittest.TestCase):
    """The team assumption text follows the plan values actually used."""

    CUSTOM_PLANS = {
        "free": {"monthly_price_usd": 0.0, "monthly_reviews": 50},
        "team": {"monthly_price_usd": 123.0, "monthly_reviews": 800},
    }

    def test_custom_team_plan_followed(self):
        section = report.build_margin_section(
            _jsonl_records(PR_REVIEW_LINES), plans=self.CUSTOM_PLANS
        )
        self.assertIn("800 reviews", section["team_assumption"])
        self.assertIn("$123.00/month", section["team_assumption"])
        self.assertNotIn("500 reviews", section["team_assumption"])
        rows = {row["plan"]: row for row in section["rows"]}
        self.assertEqual(rows["team"]["monthly_reviews"], 800)
        self.assertEqual(rows["team"]["monthly_price_usd"], 123.0)

    def test_default_team_plan_still_described(self):
        section = report.build_margin_section(_jsonl_records(PR_REVIEW_LINES))
        self.assertIn("500 reviews", section["team_assumption"])
        self.assertIn("$60.00/month", section["team_assumption"])

    def test_missing_team_plan_stated(self):
        plans = {"free": {"monthly_price_usd": 0.0, "monthly_reviews": 50}}
        section = report.build_margin_section(
            _jsonl_records(PR_REVIEW_LINES), plans=plans
        )
        self.assertIn("No team plan", section["team_assumption"])

    def test_team_assumption_line_breaks_autolinks(self):
        # The team assumption is interpolated into running Markdown,
        # not a table cell, but the autolink pass runs on rendered
        # text wherever it appears: a URL, www authority, or email
        # address in a plan value must be broken up exactly as in a
        # cell.
        plans = {
            "free": {"monthly_price_usd": 0.0, "monthly_reviews": 50},
            "team": {
                "monthly_price_usd": "user@evil.example",
                "monthly_reviews": "www.evil.example",
            },
        }
        markdown = report.render_cost_report_markdown(
            report.build_cost_report(
                metering_records=[],
                metering_sources=[],
                metering_malformed_count=0,
                usage_records=_jsonl_records(PR_REVIEW_LINES),
                usage_malformed_count=0,
                usage_clamped_count=0,
                plans=plans,
            )
        )
        line = [l for l in markdown.splitlines() if "Team assumption:" in l][0]
        self.assertIsNone(re.search(r"(?i)www\.", line))
        self.assertIn("www\\u002E", line)
        self.assertNotIn("@evil", line)
        self.assertIn("\\u0040evil", line)


class SurrogateOutputTests(unittest.TestCase):
    """Lone surrogates in input values never crash the renders.

    Plan names come from the metering records; one carrying a lone
    surrogate cannot be encoded as UTF-8 and must reach the renders
    as a visible placeholder instead of raising on the write.
    """

    def _metering_lines(self, plan):
        return [
            json.dumps({"plan": plan, "input_chars": 120}),
            json.dumps({"plan": "pro", "input_chars": 80}),
        ]

    def test_surrogate_plan_name_renders_placeholders(self):
        parsed = metering.parse_metering_lines(
            self._metering_lines("p\ud800lan")
        )
        self.assertEqual(len(parsed.records), 2)
        report_dict = report.build_cost_report(
            metering_records=parsed.records,
            metering_sources=[{"path": "/tmp/x.jsonl", "origin": "test"}],
            metering_malformed_count=0,
            usage_records=[],
            usage_malformed_count=0,
            usage_clamped_count=0,
        )
        markdown = report.render_cost_report_markdown(report_dict)
        self.assertIn("\\uD800", markdown)
        markdown.encode("utf-8")
        rendered_json = report.render_cost_report_json(report_dict)
        rendered_json.encode("utf-8")
        self.assertIn(json.dumps(parsed.records[0].plan), rendered_json)


class NonDictPlanEntryTests(unittest.TestCase):
    """A plan entry that is not a JSON object degrades to n/a rows."""

    PLANS = {
        "team": "free",
        "number": 42,
        "nothing": None,
        "listing": [500],
    }

    DERIVED_FIELDS = (
        "monthly_price_usd",
        "monthly_reviews",
        "cost_at_full_quota_median_usd",
        "cost_at_full_quota_p95_usd",
        "gross_margin_usd",
        "gross_margin_pct",
        "break_even_reviews",
        "free_plan_cost_exposure_usd",
    )

    def test_non_dict_entries_render_n_a_rows(self):
        # A non-dict plan entry used to crash build_margin_section
        # with an AttributeError; every field derived from it now
        # degrades to the documented None marker.
        section = report.build_margin_section(
            _jsonl_records(PR_REVIEW_LINES), plans=self.PLANS
        )
        self.assertEqual(len(section["rows"]), len(self.PLANS))
        for row in section["rows"]:
            for field in self.DERIVED_FIELDS:
                self.assertIsNone(row[field], (row["plan"], field))
            self.assertIsNone(section["plans"][row["plan"]]["monthly_price_usd"])
            self.assertIsNone(section["plans"][row["plan"]]["monthly_reviews"])
        # The team assumption degrades to "n/a" fields as well.
        self.assertIn("Team plan: n/a reviews", section["team_assumption"])
        self.assertIn("n/a/month", section["team_assumption"])

    def test_non_dict_entries_render_n_a_cells_and_nulls(self):
        report_dict = report.build_cost_report(
            metering_records=[],
            metering_sources=[],
            metering_malformed_count=0,
            usage_records=_jsonl_records(PR_REVIEW_LINES),
            usage_malformed_count=0,
            usage_clamped_count=0,
            plans=self.PLANS,
        )
        markdown = report.render_cost_report_markdown(report_dict)
        # Every data row of the margin table renders "n/a" cells; the
        # missing gross margin percent never claims the free-plan
        # wording (there is no price 0 to justify it).
        for name in sorted(self.PLANS):
            row_line = [
                line
                for line in markdown.splitlines()
                if line.startswith(f"| {name} |")
            ][0]
            self.assertIn("n/a", row_line)
            self.assertNotIn("n/a (free plan)", row_line)
        rendered_json = json.loads(report.render_cost_report_json(report_dict))
        for name in sorted(self.PLANS):
            plan = rendered_json["margin"]["plans"][name]
            self.assertIsNone(plan["monthly_price_usd"])
            self.assertIsNone(plan["monthly_reviews"])


if __name__ == "__main__":
    unittest.main()
