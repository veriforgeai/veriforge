"""Regression proof for checker 1 (docs vs code).

The pre-fix fixture reconstructs the 2026-12-19 workspace-binding miss:
copy claimed a workspace binding endpoint and page that no route backs.
The fixed copy and the clean traps must stay silent.
"""

import unittest

from docs_vs_code import check_repo, check_text, collect_routes

ROUTES = collect_routes()

PRE_FIX = (
    "Bind your workspace first: `POST /v1/open/workspace/bind` links the "
    "browser workspace, then open `/workspace-binding` to review."
)
FIXED = (
    "Paste code in `/workspace` and submit it to `POST /v1/open/reviews` "
    "without an account."
)
TRAPS = (
    "The browser queries https://api.osv.dev/v1/querybatch with package "
    "names only. Account routes live under `/v1/me/*`; poll "
    "`GET /v1/reviews/job-001`, scan with `POST /v1/scan`, and check "
    "`/healthz`. See `/pricing` and `/docs`. Token routes: "
    "`POST /v1/admin/token/rotate`, `/revoke`, `/reload`. Relative "
    "bases such as `/api` are not supported; state lives under `/tmp`."
)


class DocsVsCodeTest(unittest.TestCase):
    def test_pre_fix_workspace_binding_claim_is_caught(self):
        findings = check_text("fixture.md", PRE_FIX, ROUTES)
        self.assertEqual(len(findings), 2, findings)
        self.assertTrue(any("/v1/open/workspace/bind" in f for f in findings))
        self.assertTrue(any("/workspace-binding" in f for f in findings))

    def test_fixed_copy_is_clean(self):
        self.assertEqual(check_text("fixture.md", FIXED, ROUTES), [])

    def test_clean_traps_are_silent(self):
        self.assertEqual(check_text("fixture.md", TRAPS, ROUTES), [])

    def test_nested_missing_page_and_placeholder_claims(self):
        findings = check_text(
            "fixture.md",
            "Open `/workspace/missing` or "
            "https://veriforge.sieralabs.com/workspace/missing today.",
            ROUTES,
        )
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("/workspace/missing", findings[0])
        self.assertEqual(
            check_text("fixture.md", "Poll `GET /v1/reviews/{job_id}`.", ROUTES),
            [],
        )

    def test_negative_example_does_not_suppress_positive_claim(self):
        findings = check_text(
            "fixture.md",
            "`/workspace-binding` is available. Relative bases such as "
            "`/api` are not supported.",
            ROUTES,
        )
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("/workspace-binding", findings[0])

    def test_hosted_api_url_and_nested_negative_example(self):
        findings = check_text(
            "fixture.md",
            "Call https://veriforge.sieralabs.com/v1/missing now. "
            "Relative bases such as `/api/custom` are not supported.",
            ROUTES,
        )
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("/v1/missing", findings[0])

    def test_repository_copy_resolves(self):
        self.assertEqual(check_repo(), [])


if __name__ == "__main__":
    unittest.main()
