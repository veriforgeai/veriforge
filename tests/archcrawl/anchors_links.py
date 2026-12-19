"""Checker 3: internal anchors and links.

Markdown links in README and docs must point at files that exist, and
their #anchors must match a heading slug in the target file (GitHub
slug rules, including -1 suffixes for duplicate headings). Dashboard
hrefs to /docs#anchor or #anchor must name an id the dashboard code
actually defines.
"""

from __future__ import annotations

import re
from pathlib import Path

from archcrawl_common import REPO_ROOT, read, rel

_MD_LINK = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
_HEADING = re.compile(r"^#{1,6}\s+(.*?)\s*#*\s*$", re.M)
_HREF = re.compile(r"""href:\s*'([^']+)'|href="([^"]+)\"""")


def slugify(heading: str) -> str:
    heading = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", heading)
    heading = heading.replace("`", "").strip().lower()
    heading = re.sub(r"[^\w\- ]", "", heading, flags=re.UNICODE)
    return heading.replace(" ", "-")


def heading_slugs(text: str) -> set[str]:
    slugs: set[str] = set()
    counts: dict[str, int] = {}
    in_fence = False
    for line in text.splitlines():
        if line.strip().startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        match = _HEADING.match(line)
        if not match:
            continue
        slug = slugify(match.group(1))
        seen = counts.get(slug, 0)
        counts[slug] = seen + 1
        slugs.add(slug if seen == 0 else f"{slug}-{seen}")
    return slugs


def check_markdown_text(
    name: str, text: str, base: Path, root: Path = REPO_ROOT
) -> list[str]:
    findings: list[str] = []
    for target in _MD_LINK.findall(text):
        if target.startswith(("http://", "https://", "mailto:")):
            continue
        if target in ("...", "..") or "<" in target or ">" in target:
            continue  # illustrative placeholder, not a link claim
        path_part, _, anchor = target.partition("#")
        target_path = (base / path_part).resolve() if path_part else None
        if path_part:
            try:
                target_path.relative_to(root.resolve())
            except ValueError:
                continue
            if not target_path.exists():
                findings.append(f"{name}: link target {target} does not exist")
                continue
        if anchor and (target_path is None or target_path.suffix == ".md"):
            target_text = read(target_path) if target_path else text
            if anchor not in heading_slugs(target_text):
                findings.append(
                    f"{name}: anchor #{anchor} not found in "
                    f"{path_part or name}"
                )
    return findings


def dashboard_ids(root: Path = REPO_ROOT) -> set[str]:
    ids: set[str] = set()
    for path in (root / "apps/dashboard/src").glob("*.ts"):
        if path.name.endswith(".test.ts"):
            continue
        text = read(path)
        ids.update(re.findall(r"\bid:\s*'([a-z0-9-]+)'", text))
        ids.update(re.findall(r"\.id\s*=\s*'([a-z0-9-]+)'", text))
        ids.update(re.findall(r'\bid="([a-z0-9-]+)"', text))
    return ids


def check_dashboard_text(name: str, text: str, ids: set[str]) -> list[str]:
    findings: list[str] = []
    for single, double in _HREF.findall(text):
        href = single or double
        if "#" not in href:
            continue
        page, _, anchor = href.partition("#")
        if page and page not in ("/docs", ""):
            continue  # anchors on other pages are owned by those pages
        if anchor and anchor not in ids:
            findings.append(
                f"{name}: dashboard anchor #{anchor} has no matching id"
            )
    return findings


def check_repo(root: Path = REPO_ROOT) -> list[str]:
    findings: list[str] = []
    markdown = [root / "README.md", *sorted((root / "docs").glob("*.md"))]
    for path in markdown:
        findings.extend(
            check_markdown_text(rel(path, root), read(path), path.parent, root)
        )
    ids = dashboard_ids(root)
    for path in sorted((root / "apps/dashboard/src").glob("*.ts")):
        if path.name.endswith(".test.ts"):
            continue
        findings.extend(check_dashboard_text(rel(path, root), read(path), ids))
    return findings
