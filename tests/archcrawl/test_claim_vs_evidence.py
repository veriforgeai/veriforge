"""Regression proof for checker 4 (claim vs evidence).

Pre-fix fixture: fixture-set results dressed up as measured precision.
"""

import unittest

from claim_vs_evidence import check_repo, check_text

PRE_FIX = (
    "Measured precision, TypeScript round 4: **8/8 planted bugs "
    "caught, 6/6 clean traps with zero findings**.\n"
)
FIXED = (
    "Fixture results, TypeScript round 4 ([RESULT-round4.md]"
    "(RESULT-round4.md), local model, no pattern-bank material): "
    "**8/8 planted bugs caught, 6/6 clean traps with zero findings**.\n"
)
TRAPS = (
    "The gateway runs 21 precision-first rules across injection and "
    "auth.\n\n"
    "In our dated benchmark audit (/eval), recall improved from 5/6 "
    "to 6/6 with 0 dropped citations.\n"
)
UNPOINTERED = "Our measured precision is 97% across reviews.\n"


class ClaimVsEvidenceTest(unittest.TestCase):
    def test_pre_fix_fixture_label_is_caught(self):
        findings = check_text("fixture.md", PRE_FIX)
        self.assertEqual(len(findings), 1, findings)

    def test_fixed_fixture_label_is_clean(self):
        self.assertEqual(check_text("fixture.md", FIXED), [])

    def test_clean_traps_are_silent(self):
        self.assertEqual(check_text("fixture.md", TRAPS), [])

    def test_unpointered_measured_claim_is_caught(self):
        findings = check_text("fixture.md", UNPOINTERED)
        self.assertEqual(len(findings), 1, findings)

    def test_tandem_regression_cases(self):
        for text in (
            "Benchmark latency is 25 ms.\n",
            "Our measured precision is 97%; snapshot pending.\n",
            "Measured precision is 97% (RESULT-missing.md).\n",
            "Benchmark: 8/8 planted bugs caught (/eval).\n",
            "Measured precision on planted bugs.\n",
            "Benchmarks show 9 out of 10 caught.\n",
        ):
            self.assertEqual(len(check_text("fixture.md", text)), 1, text)

    def test_repository_claims_point_at_evidence(self):
        self.assertEqual(check_repo(), [])


if __name__ == "__main__":
    unittest.main()
