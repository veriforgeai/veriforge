"""Checker 1: docs-vs-code.

Every endpoint or page claim in README, docs, landing, and pricing copy
must resolve to a real route in code: Go platform handlers, the Rust
gateway, the Python AI service, dashboard SPA routes, or nginx locations.
An unresolved claim is a finding. External URLs (for example the OSV.dev
API the browser calls) are not Veriforge routes and are ignored.
"""

from __future__ import annotations

import re
from pathlib import Path

from archcrawl_common import REPO_ROOT, public_surface_paths, read, rel

METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
_CLAIM_METHOD = re.compile(
    r"\b(GET|POST|PUT|PATCH|DELETE)\s+(/v1/[A-Za-z0-9_/{}/.*-]+|/healthz|/readyz|/metrics)"
    r"(?![A-Za-z0-9_/{}/.*-])"
)
_CLAIM_BARE_API = re.compile(r"`(/v1/[A-Za-z0-9_/{}/.*-]+)`|href:\s*'(/v1/[^']+)'")
_CLAIM_PAGE = re.compile(
    r"`(/[A-Za-z][A-Za-z0-9_-]*(?:/[A-Za-z0-9][A-Za-z0-9_-]*)*)`"
    r"|href:\s*'(/[A-Za-z][A-Za-z0-9_-]*(?:/[A-Za-z0-9][A-Za-z0-9_-]*)*)'"
    r"|https://veriforge\.sieralabs\.com(/[A-Za-z0-9_/{}/.-]+)"
)
_GO_ROUTE = re.compile(r'"(GET|POST|PUT|PATCH|DELETE) (/[^"]*)"')
_RUST_ROUTE = re.compile(r'\.route\("(/[^"]+)",\s*(get|post|put|patch|delete)\(')
_PY_ROUTE = re.compile(r'self\.path\s*(?:==|!=)\s*"(/[^"]+)"')
_SPA_ROUTE = re.compile(r"pathname === '(/[^']*)'")
_SPA_ROUTE_TABLE = re.compile(r"\['(/[^']*)', \{ page:")
_NGINX_ROUTE = re.compile(r"location\s+(?:=\s+|\^~\s+)?(/[^\s{]+)\s*\{")


def normalize(path: str) -> str:
    path = path.split("?")[0].split("#")[0].rstrip(".,;:)")
    path = re.sub(r"\{[^}]+\}", "{}", path)
    path = re.sub(r":[A-Za-z_][A-Za-z0-9_]*", "{}", path)
    if len(path) > 1:
        path = path.rstrip("/")
    return path or "/"


def collect_routes(root: Path = REPO_ROOT) -> set[tuple[str, str]]:
    """Return {(method, normalized_path)}; method "" means any method."""
    routes: set[tuple[str, str]] = set()
    go_dir = root / "services/platform-go"
    for path in go_dir.rglob("*.go"):
        if path.name.endswith("_test.go") or "seed" in path.relative_to(go_dir).parts:
            continue
        for method, route in _GO_ROUTE.findall(read(path)):
            routes.add((method, normalize(route)))
    rust = root / "services/security-rust/src/main.rs"
    if rust.is_file():
        for route, method in _RUST_ROUTE.findall(read(rust)):
            routes.add((method.upper(), normalize(route)))
    py = root / "services/ai-python/server.py"
    if py.is_file():
        for route in _PY_ROUTE.findall(read(py)):
            routes.add(("", normalize(route)))
    dash = root / "apps/dashboard/src"
    for path in dash.glob("*.ts"):
        if path.name.endswith(".test.ts"):
            continue
        text = read(path)
        for route in _SPA_ROUTE.findall(text) + _SPA_ROUTE_TABLE.findall(text):
            routes.add(("", normalize(route)))
    nginx = root / "apps/dashboard/nginx.conf"
    if nginx.is_file():
        for route in _NGINX_ROUTE.findall(read(nginx)):
            if route.startswith("@"):
                continue
            routes.add(("", normalize(route)))
    routes.add(("", "/"))
    return routes


def _segments_match(claim: str, route: str) -> bool:
    claim_parts = [p for p in claim.split("/") if p]
    route_parts = [p for p in route.split("/") if p]
    if claim.endswith("/*"):
        prefix = claim_parts[:-1]
        return len(route_parts) > len(prefix) and all(
            r in ("{}", "*") or c in ("{}", "*") or c == r
            for c, r in zip(prefix, route_parts)
        )
    if len(claim_parts) != len(route_parts):
        return False
    return all(r in ("{}", "*") or c in ("{}", "*") or c == r for c, r in zip(claim_parts, route_parts))


def resolves(method: str, claim: str, routes: set[tuple[str, str]]) -> bool:
    claim = normalize(claim)
    return any(
        (not method or not route_method or route_method == method)
        and _segments_match(claim, route)
        for route_method, route in routes
    )


def check_text(name: str, text: str, routes: set[tuple[str, str]]) -> list[str]:
    findings: list[str] = []
    seen: set[tuple[str, str]] = set()
    claims: list[tuple[str, str]] = []
    claims.extend((m, p) for m, p in _CLAIM_METHOD.findall(text))
    for bare, href in _CLAIM_BARE_API.findall(text):
        claims.append(("", bare or href))
    route_paths = {route for _, route in routes}
    for match in _CLAIM_PAGE.finditer(text):
        page = next((g for g in match.groups() if g), None)
        if not page:
            continue
        after = text[match.end() : match.end() + 60].lower().split(".")[0]
        before = text[max(0, match.start() - 40) : match.start()].lower()
        if "such as" in before and (
            "not supported" in after or "does not exist" in after
        ):
            continue  # intentional negative example, not a claim
        if page.startswith("/v1/"):
            # Hosted API URL claim; backtick/method duplicates dedupe.
            claims.append(("", page))
            continue
        if re.fullmatch(r"/v\d+", page) or page.split("/")[1] in {
            "tmp", "root", "etc", "usr", "var", "home", "opt",
        }:
            continue  # API version prefix or filesystem path
        if "/" in page[1:]:
            # Full-path page claim: check the whole path, not its parent.
            claims.append(("", page))
            continue
        # Not page claims: API version prefixes, filesystem roots, route
        # suffix shorthand after a full route on the same line (for
        # example "`POST /v1/admin/token/rotate`, `/revoke`"), and
        # negative examples ("relative bases such as `/api` are not
        # supported").
        line_start = text.rfind("\n", 0, match.start()) + 1
        before_on_line = text[line_start : match.start()]
        shorthand = any(
            normalize(full.rsplit("/", 1)[0] + page) in route_paths
            for full in re.findall(r"/v1/[A-Za-z0-9_/{}/.-]+", before_on_line)
        )
        if shorthand and before_on_line.rstrip().endswith(","):
            continue
        claims.append(("", page))
    for method, claim in claims:
        key = (method, normalize(claim))
        if key in seen:
            continue
        seen.add(key)
        if not resolves(method, claim, routes):
            label = f"{method} {claim}" if method else claim
            findings.append(f"{name}: claim {label} does not resolve to a real route")
    return findings


def check_repo(root: Path = REPO_ROOT) -> list[str]:
    routes = collect_routes(root)
    findings: list[str] = []
    for path in public_surface_paths(root):
        findings.extend(check_text(rel(path, root), read(path), routes))
    return findings
