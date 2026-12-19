"""Shared helpers for the deterministic architecture-crawl checkers.

Each checker is a plain unittest module in this directory. They compare
public claims (README, docs, landing, pricing, dashboard copy) against
the code and contracts that must back them, with no model in the loop.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

# Public copy surfaces every checker may read. Test files are excluded:
# fixtures there intentionally contain broken claims.
PUBLIC_SURFACES = (
    "README.md",
    "apps/dashboard/src/landing.ts",
    "apps/dashboard/src/docs-page.ts",
    "apps/dashboard/src/pricing-page.ts",
)


def public_surface_paths(root: Path = REPO_ROOT) -> list[Path]:
    paths = [root / name for name in PUBLIC_SURFACES]
    docs_dir = root / "docs"
    if not docs_dir.is_dir():
        raise FileNotFoundError(f"docs directory missing: {docs_dir}")
    paths.extend(sorted(docs_dir.glob("*.md")))
    missing = [str(p) for p in paths if not p.is_file()]
    if missing:
        raise FileNotFoundError(f"public surfaces missing: {missing}")
    return paths


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8-sig")


def rel(path: Path, root: Path = REPO_ROOT) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


def paragraphs(text: str) -> list[str]:
    """Split copy into paragraphs; TS string literals stay whole lines."""
    return [p.strip() for p in re.split(r"\n\s*\n", text) if p.strip()]
