"""Regression proof for checker 3 (internal anchors and links).

Pre-fix fixture: a card anchor pointing at a section id that does not
exist, plus a markdown anchor with no matching heading.
"""

import unittest

from anchors_links import (
    check_dashboard_text,
    check_markdown_text,
    check_repo,
    dashboard_ids,
    heading_slugs,
)
from archcrawl_common import REPO_ROOT

IDS = dashboard_ids()


class AnchorsLinksTest(unittest.TestCase):
    def test_pre_fix_broken_card_anchor_is_caught(self):
        findings = check_dashboard_text(
            "fixture.ts",
            "const card = { href: '/docs#workspace-binding-card' }",
            IDS,
        )
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("workspace-binding-card", findings[0])

    def test_pre_fix_broken_markdown_anchor_is_caught(self):
        findings = check_markdown_text(
            "fixture.md",
            "# Title\n\nSee [setup](#workspace-binding-setup).\n",
            REPO_ROOT,
        )
        self.assertEqual(len(findings), 1, findings)

    def test_fixed_anchors_are_clean(self):
        self.assertEqual(
            check_dashboard_text(
                "fixture.ts",
                "const card = { href: '/docs#workspace-security' }",
                IDS,
            ),
            [],
        )
        self.assertEqual(
            check_markdown_text(
                "fixture.md",
                "# Title\n\n## Workspace security\n\n"
                "See [setup](#workspace-security) and "
                "[api](docs/api.md#open-public-review).\n",
                REPO_ROOT,
            ),
            [],
        )

    def test_duplicate_heading_suffix_trap(self):
        slugs = heading_slugs("# A\n\n## Setup\n\n## Setup\n")
        self.assertIn("setup", slugs)
        self.assertIn("setup-1", slugs)

    def test_code_examples_and_slug_collisions_are_traps(self):
        text = (
            "# A\n\n## A\n\n## A-1\n\n## _Setup_\n\n"
            "[ok](#a-1-1) [setup](#setup)\n\n"
            "```markdown\n[example](#missing)\n## Not a heading\n```\n\n"
            "Inline `[example](#also-missing)` is literal.\n"
        )
        self.assertEqual(
            check_markdown_text("fixture.md", text, REPO_ROOT), []
        )
        slugs = heading_slugs(text)
        self.assertNotIn("not-a-heading", slugs)

    def test_repository_anchors_resolve(self):
        self.assertEqual(check_repo(), [])


if __name__ == "__main__":
    unittest.main()
