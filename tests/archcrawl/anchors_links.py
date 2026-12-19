"""Checker 3: internal anchors and links.

Markdown links in README and docs must point at files that exist, and
their #anchors must match a heading slug in the target file (GitHub
slug rules, including -1 suffixes for duplicate headings). Dashboard
hrefs to /docs#anchor or #anchor must name an id the dashboard code
actually defines. Links inside fenced code and inline code spans are
literal text, not rendered links, and are ignored.
"""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import unquote

from archcrawl_common import REPO_ROOT, read, rel

_HREF = re.compile(r"""href\s*[:=]\s*['"`]([^'"`]+)['"`]""")
_SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
_FENCE = re.compile(r"^\s{0,3}(?:[-*+]\s+|\d+[.)]\s+|>\s*)?(`{3,}|~{3,})(.*)$")
_ATX = re.compile(r"^\s{0,3}(?:>\s*)?#{1,6}\s+(.*?)\s*#*\s*$")
_SETEXT = re.compile(r"^\s{0,3}(?:>\s*)?(=+|-+)\s*$")


def slugify(heading: str) -> str:
    # Rendered heading text: links keep their label, code spans keep
    # their literal text (underscores included), emphasis markup goes.
    heading = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", heading)
    parts = re.split(r"(`[^`]*`)", heading)
    rendered = "".join(
        part[1:-1] if part.startswith("`") else re.sub(r"[*_~]", "", part)
        for part in parts
    )
    rendered = rendered.strip().lower()
    rendered = re.sub(r"[^\w\- ]", "", rendered, flags=re.UNICODE)
    return rendered.replace(" ", "-")


def _fence_state(line: str, state: tuple[str, int] | None):
    """Return (is_fence_line, new_state) tracking char and length."""
    match = _FENCE.match(line)
    if not match:
        return False, state
    marker, rest = match.group(1), match.group(2)
    if state is None:
        return True, (marker[0], len(marker))
    char, length = state
    if marker[0] == char and len(marker) >= length and not rest.strip():
        return True, None
    return False, state


def heading_slugs(text: str) -> set[str]:
    slugs: set[str] = set()
    state: tuple[str, int] | None = None
    previous = ""
    for raw in text.lstrip("\ufeff").splitlines():
        is_fence, state = _fence_state(raw, state)
        if is_fence or state is not None:
            previous = ""
            continue
        heading = None
        match = _ATX.match(raw)
        if match:
            heading = match.group(1)
        elif _SETEXT.match(raw) and previous.strip():
            heading = previous.strip()
        previous = raw
        if heading is None:
            continue
        base = slugify(heading)
        slug, suffix = base, 0
        while slug in slugs:
            suffix += 1
            slug = f"{base}-{suffix}"
        slugs.add(slug)
    return slugs


def _strip_code(text: str) -> str:
    lines, state = [], None
    for raw in text.splitlines():
        is_fence, state = _fence_state(raw, state)
        if is_fence or state is not None:
            lines.append("")
        else:
            lines.append(re.sub(r"`[^`]*`", "", raw))
    return "\n".join(lines)


def _link_targets(text: str) -> list[str]:
    """Extract markdown link destinations, balancing parentheses."""
    targets: list[str] = []
    for match in re.finditer(r"!?\[[^\]]*\]\(", text):
        i = match.end()
        while i < len(text) and text[i] in " \t\n":
            i += 1
        if i < len(text) and text[i] == "<":
            end = text.find(">", i)
            if end != -1:
                targets.append(text[i + 1 : end])
            continue
        depth, start = 0, i
        while i < len(text):
            char = text[i]
            if char == "(":
                depth += 1
            elif char == ")":
                if depth == 0:
                    break
                depth -= 1
            elif char in " \t\n" and depth == 0:
                break
            i += 1
        if i > start:
            targets.append(text[start:i])
    return targets


def check_markdown_text(
    name: str, text: str, base: Path, root: Path = REPO_ROOT
) -> list[str]:
    findings: list[str] = []
    for target in _link_targets(_strip_code(text)):
        if _SCHEME.match(target):
            continue
        if target in ("...", ".."):
            continue  # illustrative placeholder, not a link claim
        path_part, _, anchor = target.partition("#")
        path_part, anchor = unquote(path_part), unquote(anchor)
        if path_part.startswith("/"):
            target_path = (root / path_part.lstrip("/")).resolve()
        elif path_part:
            target_path = (base / path_part).resolve()
        else:
            target_path = None
        if path_part:
            try:
                target_path.relative_to(root.resolve())
            except ValueError:
                findings.append(
                    f"{name}: link target {target} escapes the repository"
                )
                continue
            if not target_path.exists():
                findings.append(f"{name}: link target {target} does not exist")
                continue
        if anchor and (
            target_path is None
            or target_path.suffix.lower() in (".md", ".markdown")
        ):
            target_text = read(target_path) if target_path else text
            if anchor not in heading_slugs(target_text):
                findings.append(
                    f"{name}: anchor #{anchor} not found in "
                    f"{path_part or name}"
                )
    return findings


def _dashboard_sources(root: Path) -> list[Path]:
    src = root / "apps/dashboard/src"
    return sorted(
        p
        for p in src.rglob("*")
        if p.suffix in (".ts", ".tsx") and not p.name.endswith((".test.ts", ".test.tsx"))
    )


def dashboard_ids(root: Path = REPO_ROOT) -> set[str]:
    ids: set[str] = set()
    for path in _dashboard_sources(root):
        text = read(path)
        ids.update(re.findall(r"\bid:\s*'([a-z0-9-]+)'", text))
        ids.update(re.findall(r"\.id\s*=\s*'([a-z0-9-]+)'", text))
        ids.update(re.findall(r'\bid="([a-z0-9-]+)"', text))
    return ids


def check_dashboard_text(name: str, text: str, ids: set[str]) -> list[str]:
    findings: list[str] = []
    for href in _HREF.findall(text):
        if "#" not in href or "${" in href:
            continue  # dynamic template href, resolved at runtime
        page, _, anchor = href.partition("#")
        if page.rstrip("/") not in ("/docs", "docs", "./docs", ""):
            continue  # anchors on other pages are owned by those pages
        if anchor and anchor not in ids:
            findings.append(
                f"{name}: dashboard anchor #{anchor} has no matching id"
            )
    return findings


def check_repo(root: Path = REPO_ROOT) -> list[str]:
    findings: list[str] = []
    markdown = [root / "README.md", *sorted((root / "docs").rglob("*.md"))]
    for path in markdown:
        findings.extend(
            check_markdown_text(rel(path, root), read(path), path.parent, root)
        )
    ids = dashboard_ids(root)
    for path in _dashboard_sources(root):
        findings.extend(check_dashboard_text(rel(path, root), read(path), ids))
    return findings
