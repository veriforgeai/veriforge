"""Checker 2: example vs schema.

Documented output examples are validated against the result contract
schema, and prose must not present optional finding fields (file, line,
evidence) as always present. The contract marks only severity, title,
and validated as required on a finding.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from archcrawl_common import REPO_ROOT, public_surface_paths, read, rel

_JSON_FENCE = re.compile(r"```json\n(.*?)```", re.S)
_MANDATORY = re.compile(
    r"\b(?:each|every|all)\s+findings?\s+"
    r"(?:carries|carry|has|have|includes|include|shows|show|contains|contain)\b"
    r"([^.\n]*)",
    re.I,
)
_EXAMPLE_INTRO = re.compile(
    r"\bfindings?\s+(?:show|shows|display|displays|list|lists)\b([^:\n]*)", re.I
)
_QUALIFIERS = ("optional", "when ", "if ", "may ", "might ", "provided")


def finding_contract(root: Path = REPO_ROOT) -> tuple[set[str], set[str], set[str]]:
    schema = json.loads(read(root / "contracts/review-result.schema.json"))
    finding = schema["properties"]["findings"]["items"]
    required = set(finding["required"])
    optional = set(finding["properties"]) - required
    return required, optional, set(finding["properties"])


def _optional_presented_mandatory(
    name: str, clause: str, optional: set[str]
) -> list[str]:
    findings = []
    lowered = clause.lower()
    for field in sorted(optional):
        match = re.search(rf"\b{re.escape(field)}\b", lowered)
        if not match:
            continue
        before = lowered[: match.start()]
        if any(q in before for q in _QUALIFIERS):
            continue
        # A qualifier after the field list ("... when the result
        # provides them") also makes the presentation honest.
        if any(q in lowered[match.end() :] for q in ("when ", "if provided")):
            continue
        findings.append(
            f"{name}: optional finding field '{field}' presented as "
            "always present"
        )
    return findings


def check_text(name: str, text: str, root: Path = REPO_ROOT) -> list[str]:
    required, optional, known = finding_contract(root)
    findings: list[str] = []
    for pattern in (_MANDATORY, _EXAMPLE_INTRO):
        for clause in pattern.findall(text):
            findings.extend(_optional_presented_mandatory(name, clause, optional))
    for block in _JSON_FENCE.findall(text):
        try:
            value = json.loads(block)
        except json.JSONDecodeError:
            continue  # illustrative fragments are not output examples
        if not isinstance(value, dict) or not isinstance(
            value.get("findings"), list
        ):
            continue
        # Other endpoints (for example POST /v1/scan) document their
        # own finding shape; only review-result examples are checked
        # against this contract.
        looks_like_review = "job_id" in value or "status" in value or any(
            isinstance(f, dict)
            and {"title", "validated", "evidence"} & set(f)
            for f in value["findings"]
        )
        if not looks_like_review:
            continue
        for finding in value["findings"]:
            if not isinstance(finding, dict):
                findings.append(f"{name}: documented finding is not an object")
                continue
            unknown = set(finding) - known
            if unknown:
                findings.append(
                    f"{name}: documented finding has fields outside the "
                    f"result contract: {sorted(unknown)}"
                )
            missing = required - set(finding)
            if missing:
                findings.append(
                    f"{name}: documented finding omits required fields: "
                    f"{sorted(missing)}"
                )
    return findings


def check_repo(root: Path = REPO_ROOT) -> list[str]:
    findings: list[str] = []
    for path in public_surface_paths(root):
        if path.suffix != ".md":
            continue
        findings.extend(check_text(rel(path, root), read(path), root))
    return findings
