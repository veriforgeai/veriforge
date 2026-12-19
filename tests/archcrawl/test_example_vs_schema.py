"""Regression proof for checker 2 (example vs schema).

Pre-fix fixture: the example intro implied every finding carries file,
line, and evidence, while the result contract marks them optional.
"""

import unittest

from example_vs_schema import check_repo, check_text

PRE_FIX = (
    "Example finding output (findings show severity, title, file, "
    "line, and evidence):\n\n```text\nFindings:\n  main.go:12  [high]  "
    "SQL injection risk\n```\n"
)
FIXED = (
    "Example finding output (CLI human mode; findings show severity "
    "and title, with file, line, and the evidence behind the finding "
    "when the result provides them):\n"
)
TRAPS = (
    "Each finding carries `severity`, `title`, and `validated`, plus "
    "optional `file`, `line`, and `evidence`.\n\n"
    "```json\n{\"job_id\":\"job-001\",\"status\":\"completed\","
    "\"findings\":[{\"severity\":\"high\",\"title\":\"Unchecked error\","
    "\"validated\":true}]}\n```\n\n"
    "Scan example with its own finding shape:\n\n"
    "```json\n{\"findings\":[{\"severity\":\"high\",\"line\":7,"
    "\"message\":\"path traversal\"}]}\n```\n"
    "Not every finding has file, line, or evidence.\n"
)
BAD_JSON_EXAMPLE = (
    "```json\n{\"findings\":[{\"severity\":\"high\",\"title\":\"x\","
    "\"validated\":true,\"confidence\":0.9}]}\n```\n"
)


class ExampleVsSchemaTest(unittest.TestCase):
    def test_pre_fix_example_is_caught(self):
        findings = check_text("fixture.md", PRE_FIX)
        self.assertEqual(len(findings), 3, findings)

    def test_fixed_example_is_clean(self):
        self.assertEqual(check_text("fixture.md", FIXED), [])

    def test_clean_traps_are_silent(self):
        self.assertEqual(check_text("fixture.md", TRAPS), [])

    def test_example_outside_contract_is_caught(self):
        findings = check_text("fixture.md", BAD_JSON_EXAMPLE)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("confidence", findings[0])

    def test_repository_examples_match_contract(self):
        self.assertEqual(check_repo(), [])


if __name__ == "__main__":
    unittest.main()
