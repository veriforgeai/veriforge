"""Daily benchmark runner: BANK OFF vs BANK ON over a frozen sample.

Stdlib only. Drives the frozen miss-audit sample (default: the 22-case
sample under ``/root/veriforge-miss-audit-21dec/miss-audit-artifacts``)
through the local Veriforge analyze path twice per day:

- ``off``: no ``bug_bank_hints`` in the analyze job (miss-audit path);
- ``on``: the same job plus hints obtained from the production retrieval
  CLI (``platform-go bugbank-hints``), one hint list per case.

Rules enforced here:

- Freeze at run start: commit, bank totals, sample manifest hash, mode
  and public-safe config labels are captured before the first model call.
- Fail-closed: a run with any errored case, missing hints or incomplete
  taxonomy/adjudication publishes nothing and exits non-zero; a partial
  failure leaves a previously published result untouched.
- Idempotent: the same date refuses to publish again unless the caller
  passes ``--replace-same-date``, which atomically replaces the dated
  result (temp file + rename) only after the new run is complete.
- Held-out isolation: sample contents are read from the sample directory
  on the droplet and never copied into a published file; only the
  manifest hash and aggregates are committed.
"""

from __future__ import annotations

import datetime as _dt
import fcntl
import hashlib
import json
import math
import os
import re
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from typing import Any, Callable

from . import freeze as freeze_mod
from . import stats
from .manifest import load_manifest_document, validate_manifest

SCHEMA_VERSION = 1
BENCHMARK_NAME = "veriforge-daily-benchmark"

SAMPLE_DIR_ENV = "BENCH_DAILY_SAMPLE_DIR"
RESULTS_DIR_ENV = "BENCH_DAILY_RESULTS_DIR"
ANALYZE_URL_ENV = "BENCH_DAILY_ANALYZE_URL"
HINTS_CMD_ENV = "BENCH_DAILY_HINTS_CMD"
PUBLISH_DIR_ENV = "BENCH_DAILY_PUBLISH_DIR"
BANK_STATS_URL_ENV = "BENCH_DAILY_BANK_STATS_URL"
METERING_LOG_ENV = "VERIFORGE_AI_METERING_LOG"

DEFAULT_SAMPLE_DIR = "/root/veriforge-miss-audit-21dec/miss-audit-artifacts"
DEFAULT_RESULTS_DIR = "/root/veriforge-daily-results"
DEFAULT_ANALYZE_URL = "http://127.0.0.1:18105/v1/analyze"
DEFAULT_BANK_STATS_URL = "https://veriforge.sieralabs.com/v1/open/bank-stats"
BANK_STATS_USER_AGENT = "veriforge-benchmark-harness/1.0"
MAX_ANALYZE_RESPONSE_BYTES = 16 << 20

DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

# One primary class per missed buggy case, frozen before the daily runs.
TAXONOMY_CLASSES = (
    "category_bank_gap",
    "retrieval_hint_not_selected",
    "hint_selected_but_dismissed",
    "context_file_incomplete",
    "deterministic_checker_missing",
    "trap_discipline_over_suppressed",
    "other",
)
TAXONOMY_LABELS = {
    "category_bank_gap": "category bank gap",
    "retrieval_hint_not_selected": "retrieval hint not selected",
    "hint_selected_but_dismissed": "hint selected but dismissed",
    "context_file_incomplete": "context file incomplete",
    "deterministic_checker_missing": "deterministic checker missing",
    "trap_discipline_over_suppressed": "trap discipline over-suppressed",
    "other": "other (explain)",
}

BANK_KEYS = ("bug", "security", "outcome", "hard_negative")

# First-run comparison baseline: the miss-audit 21 Dec AFTER run (hints OFF)
# over the same frozen 22-case sample, frozen at commit c0cc2d88.
MISS_AUDIT_BASELINE = {
    "label": "miss-audit-21dec AFTER (hints OFF, same frozen 22-case sample)",
    "date": "2026-12-20",
    "commit": "c0cc2d882ff6c838663e473ca0c648d059ce17008",
    "recall_caught": 10,
    "recall_total": 12,
    "recall_rate": round(10 / 12, 4),
    "trap_fp_strict": 2,
    "trap_total": 10,
    "trap_fp_mechanism_targeted": 0,
    "total_findings": 33,
    "bank_totals": {"bug": 9288, "security": 8832, "outcome": 47, "hard_negative": 5},
}

HISTORICAL_DIFFERENT_SAMPLE = {
    "label": "16 Dec held-out recall",
    "recall": "8/12",
    "note": "historical, different sample; reported for context only and never compared to the daily sample",
}

# Terms that must never reach a published/committed result. Public copy
# carries no internal model names, stack parameters, retrieval internals or
# the word "bounty".
FORBIDDEN_PUBLIC_TERMS = (
    "muse-ember",
    "qwen",
    "0gm",
    "0g-",
    "0g_",
    "router-api",
    "hnsw",
    "bounty",
    "/root/",
    "openai",
    "anthropic",
)


class DailyError(RuntimeError):
    """Base error for the daily runner."""


class DailyConflictError(DailyError):
    """The date already has a published result and replacement was not requested."""


class DailyIncompleteError(DailyError):
    """A run is incomplete or its metadata is missing; nothing is published."""


def utc_now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def _iso(now: _dt.datetime) -> str:
    return now.astimezone(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_date(date: str) -> str:
    if not isinstance(date, str) or not DATE_RE.match(date):
        raise DailyError(f"date must be YYYY-MM-DD, got {date!r}")
    try:
        _dt.date.fromisoformat(date)
    except ValueError as exc:
        raise DailyError(f"date must be a real calendar date, got {date!r}") from exc
    return date


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def resolve_git_commit(repo_path: str) -> str:
    """Resolve the full HEAD commit SHA of the repository at repo_path."""
    try:
        proc = subprocess.run(
            ["git", "-C", repo_path, "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise DailyError(f"cannot resolve git HEAD in {repo_path}: {exc}") from exc
    sha = proc.stdout.strip()
    if proc.returncode != 0 or not re.match(r"^[0-9a-f]{40}$", sha):
        raise DailyError(f"cannot resolve git HEAD in {repo_path}")
    return sha


def _safe_resolve(root: str, rel: str) -> str:
    if not isinstance(rel, str) or not rel.strip() or os.path.isabs(rel):
        raise DailyError(f"sample content_ref must be a relative path, got {rel!r}")
    real_root = os.path.realpath(root)
    target = os.path.realpath(os.path.join(real_root, rel))
    if target != real_root and not target.startswith(real_root + os.sep):
        raise DailyError(f"sample content_ref escapes the sample directory: {rel!r}")
    return target


def _resolve_content_ref(sample_dir: str, rel: str) -> str:
    direct = _safe_resolve(sample_dir, rel)
    if os.path.isdir(direct):
        return direct
    real_root = os.path.realpath(sample_dir)
    parent = os.path.dirname(real_root)
    if parent and parent != real_root:
        try:
            inherited = _safe_resolve(parent, rel)
        except DailyError:
            inherited = ""
        if (
            inherited
            and os.path.isdir(inherited)
            and (inherited == real_root or inherited.startswith(real_root + os.sep))
        ):
            return inherited
    return direct


def _read_text(path: str) -> str:
    with open(path, "r", encoding="utf-8-sig", newline="") as handle:
        return handle.read()


def load_sample(sample_dir: str) -> dict:
    """Load and validate the frozen sample without copying contents out."""
    if not os.path.isdir(sample_dir):
        raise DailyError(f"sample directory does not exist: {sample_dir}")
    manifest_path = os.path.join(sample_dir, "manifest.json")
    cases_path = os.path.join(sample_dir, "cases.json")
    try:
        with open(manifest_path, "rb") as handle:
            manifest_raw = handle.read()
        manifest_doc = json.loads(manifest_raw.decode("utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise DailyError(f"cannot load manifest.json: {exc}") from exc
    validation = validate_manifest(manifest_doc)
    if not validation.valid:
        messages = "; ".join(
            f"{e.get('path')}: {e.get('message')}" for e in validation.errors[:5]
        )
        raise DailyError(f"sample manifest is invalid: {messages}")
    try:
        with open(cases_path, "rb") as handle:
            cases_raw = handle.read()
        cases_doc = json.loads(cases_raw.decode("utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise DailyError(f"cannot load cases.json: {exc}") from exc
    if not isinstance(cases_doc, dict) or not isinstance(cases_doc.get("cases"), list):
        raise DailyError("cases.json must be an object with a 'cases' list")
    cases_by_id: dict[str, dict] = {}
    for case in cases_doc["cases"]:
        if not isinstance(case, dict) or not isinstance(case.get("id"), str) or not case["id"]:
            raise DailyError("cases.json contains an invalid case")
        if case["id"] in cases_by_id:
            raise DailyError(f"duplicate case id in cases.json: {case['id']}")
        if case.get("class") not in ("buggy", "trap"):
            raise DailyError(f"case {case['id']}: unknown class {case.get('class')!r}")
        if case.get("kind") not in ("bug", "security", "trap"):
            raise DailyError(f"case {case['id']}: unknown kind {case.get('kind')!r}")
        if case["class"] == "buggy" and case["kind"] == "trap":
            raise DailyError(f"case {case['id']}: buggy case cannot have kind 'trap'")
        if case["class"] == "trap" and case["kind"] != "trap":
            raise DailyError(f"case {case['id']}: trap case must have kind 'trap'")
        if case["class"] == "buggy":
            scoring = case.get("scoring")
            if not isinstance(scoring, dict) or not isinstance(scoring.get("file"), str):
                raise DailyError(f"case {case['id']}: buggy case needs scoring.file")
            if not isinstance(scoring.get("line_ranges"), list) or not scoring["line_ranges"]:
                raise DailyError(f"case {case['id']}: buggy case needs scoring.line_ranges")
        cases_by_id[case["id"]] = case

    samples: list[dict] = []
    seen_ids: set[str] = set()
    for sample in manifest_doc.get("samples", []):
        sid = sample.get("sample_id")
        if sid in seen_ids:
            raise DailyError(f"duplicate sample_id in manifest: {sid!r}")
        seen_ids.add(sid)
        if sid not in cases_by_id:
            raise DailyError(f"manifest sample {sid!r} has no entry in cases.json")
        case = cases_by_id[sid]
        if sample.get("kind") != case.get("kind"):
            raise DailyError(f"sample {sid!r}: manifest kind disagrees with cases.json kind")
        if sample.get("language") != case.get("language"):
            raise DailyError(f"sample {sid!r}: manifest language disagrees with cases.json language")
        case_dir = _resolve_content_ref(sample_dir, sample.get("content_ref", ""))
        content_path = os.path.join(case_dir, "content.txt")
        path_path = os.path.join(case_dir, "path.txt")
        if not os.path.isfile(content_path) or not os.path.isfile(path_path):
            raise DailyError(f"sample {sid!r}: content.txt/path.txt missing under content_ref")
        samples.append(
            {
                "case_id": sid,
                "class": case["class"],
                "kind": case["kind"],
                "language": case["language"],
                "path": _read_text(path_path).strip(),
                "content": _read_text(content_path),
            }
        )
    if set(seen_ids) != set(cases_by_id):
        missing = sorted(set(cases_by_id) - seen_ids)
        raise DailyError(f"cases.json has cases missing from the manifest: {missing}")
    if not samples:
        raise DailyError("sample manifest has no samples")

    return {
        "sample_dir": sample_dir,
        "manifest": manifest_doc,
        "manifest_sha256": _sha256_hex(manifest_raw),
        "cases_sha256": _sha256_hex(cases_raw),
        "cases_by_id": cases_by_id,
        "samples": samples,
        "counts": {
            "kind": {k: sum(1 for s in samples if s["kind"] == k) for k in ("bug", "security", "trap")},
            "class": {k: sum(1 for s in samples if s["class"] == k) for k in ("buggy", "trap")},
        },
    }


def _extract_bank_totals(bank_stats: dict) -> dict:
    totals = {}
    mapping = {
        "bug": "bug_bank",
        "security": "security_bank",
        "outcome": "outcome_bank",
        "hard_negative": "hard_negative_bank",
    }
    for key, name in mapping.items():
        bank = bank_stats.get(name)
        if isinstance(bank, dict) and isinstance(bank.get("total"), (int, float)) and not isinstance(bank.get("total"), bool):
            totals[key] = int(bank["total"])
        else:
            totals[key] = None
    return totals


def fetch_bank_stats(url: str, timeout: float = 15.0) -> dict:
    """Fetch and whitelist the public bank-stats payload."""
    request = urllib.request.Request(
        url, headers={"Accept": "application/json", "User-Agent": BANK_STATS_USER_AGENT}
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read(1024 * 1024 + 1)
            status = response.status
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise DailyError(f"bank stats fetch failed: {exc}") from exc
    if status != 200:
        raise DailyError(f"bank stats fetch failed: HTTP status {status}")
    if len(raw) > 1024 * 1024:
        raise DailyError("bank stats response exceeds the byte cap")
    try:
        payload = json.loads(raw.decode("utf-8-sig"))
        return freeze_mod.sanitize_bank_stats(payload)
    except (ValueError, UnicodeDecodeError) as exc:
        raise DailyError(f"bank stats payload is invalid: {exc}") from exc


def build_daily_freeze(
    *,
    date: str,
    commit: str,
    sample: dict,
    bank_totals: dict,
    config_label: str,
    now: _dt.datetime,
) -> dict:
    if not isinstance(commit, str) or not re.match(r"^[0-9a-f]{40}$", commit):
        raise DailyError("commit must be a full 40-hex git SHA")
    return {
        "date": date,
        "captured_at": _iso(now),
        "commit": commit,
        "sample_benchmark_id": sample["manifest"].get("benchmark_id"),
        "sample_manifest_sha256": sample["manifest_sha256"],
        "sample_cases_sha256": sample["cases_sha256"],
        "sample_count": len(sample["samples"]),
        "sample_counts": sample["counts"],
        "bank_totals": {k: bank_totals.get(k) for k in BANK_KEYS},
        "config": {
            "mode": "review",
            "temperature": "provider-default",
            "single_run": True,
            "label": config_label,
        },
    }


def build_job(*, date: str, mode: str, case_id: str, path: str, content: str, commit: str) -> dict:
    return {
        "job_id": f"daily-{date}-{mode}-{case_id}",
        "repository": "veriforgeai/veriforge",
        "commit_sha": commit,
        "mode": "review",
        "files": [path],
        "contents": [{"path": path, "content": content}],
    }


class HttpAnalyzeAdapter:
    """POST one analyze job to the local Veriforge AI service."""

    def __init__(self, url: str, timeout: float = 180.0):
        self.url = url
        self.timeout = float(timeout)

    def analyze(self, job: dict) -> dict:
        data = json.dumps(job).encode("utf-8")
        request = urllib.request.Request(
            self.url,
            data=data,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
        started = time.monotonic()
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                body = response.read(MAX_ANALYZE_RESPONSE_BYTES + 1)
                status = response.status
            latency_ms = (time.monotonic() - started) * 1000.0
        except urllib.error.HTTPError as exc:
            latency_ms = (time.monotonic() - started) * 1000.0
            detail = exc.read(501)[:500].decode("utf-8", "replace")
            return {
                "ok": False,
                "http_status": exc.code,
                "latency_ms": latency_ms,
                "error": f"HTTP {exc.code}: {detail}",
                "findings": None,
            }
        except Exception as exc:
            latency_ms = (time.monotonic() - started) * 1000.0
            return {
                "ok": False,
                "http_status": None,
                "latency_ms": latency_ms,
                "error": f"{type(exc).__name__}: {exc}",
                "findings": None,
            }
        if len(body) > MAX_ANALYZE_RESPONSE_BYTES:
            return {
                "ok": False,
                "http_status": status,
                "latency_ms": latency_ms,
                "error": f"analyze response exceeds {MAX_ANALYZE_RESPONSE_BYTES} bytes",
                "findings": None,
            }
        try:
            payload = json.loads(body.decode("utf-8-sig"))
        except Exception as exc:
            return {
                "ok": False,
                "http_status": status,
                "latency_ms": latency_ms,
                "error": f"invalid JSON response: {exc}",
                "findings": None,
            }
        findings = payload.get("findings") if isinstance(payload, dict) else None
        model_status = payload.get("model_status") if isinstance(payload, dict) else None
        job_status = payload.get("status") if isinstance(payload, dict) else None
        if not isinstance(findings, list):
            return {
                "ok": False,
                "http_status": status,
                "latency_ms": latency_ms,
                "error": f"response has no findings list (status={job_status!r}, model_status={model_status!r})",
                "findings": None,
            }
        if job_status != "completed" or model_status != "reviewed":
            return {
                "ok": False,
                "http_status": status,
                "latency_ms": latency_ms,
                "error": f"review not completed (status={job_status!r}, model_status={model_status!r})",
                "findings": None,
            }
        return {
            "ok": True,
            "http_status": status,
            "latency_ms": latency_ms,
            "error": None,
            "findings": findings,
            "model_status": model_status,
        }


class CommandHintProvider:
    """Production retrieval interface: ``<bin> bugbank-hints --input FILE``."""

    def __init__(self, command: Any, timeout: float = 300.0, subcommand: str = "bugbank-hints"):
        if isinstance(command, str):
            self.argv = [command]
        else:
            self.argv = [str(part) for part in command]
        self.timeout = float(timeout)
        self.subcommand = subcommand

    def hints_for_batch(self, requests: list[dict]) -> dict:
        payload = {"cases": requests}
        with tempfile.TemporaryDirectory(prefix="bench-daily-hints-") as tmpdir:
            request_path = os.path.join(tmpdir, "request.json")
            with open(request_path, "w", encoding="utf-8") as handle:
                json.dump(payload, handle)
            argv = self.argv + [self.subcommand, "--input", request_path]
            try:
                proc = subprocess.run(
                    argv,
                    capture_output=True,
                    text=True,
                    timeout=self.timeout,
                    check=False,
                )
            except Exception as exc:
                return {"ok": False, "error": f"hints command failed to start: {exc}", "cases": {}}
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip()[:400]
            return {
                "ok": False,
                "error": f"hints command exited {proc.returncode}: {detail}",
                "cases": {},
            }
        try:
            out = json.loads(proc.stdout)
        except Exception as exc:
            return {"ok": False, "error": f"hints command output is not JSON: {exc}", "cases": {}}
        if not isinstance(out, dict) or out.get("ok") is not True or not isinstance(out.get("cases"), list):
            message = out.get("error") if isinstance(out, dict) else None
            return {"ok": False, "error": f"hints command reported failure: {str(message)[:300]}", "cases": {}}
        cases: dict[str, dict] = {}
        for entry in out["cases"]:
            if not isinstance(entry, dict) or not isinstance(entry.get("case_id"), str):
                continue
            hints = entry.get("hints")
            try:
                hint_count = int(entry.get("hint_count") or 0)
            except (TypeError, ValueError):
                return {
                    "ok": False,
                    "error": f"hints command returned invalid hint_count for case {entry['case_id']!r}",
                    "cases": {},
                }
            if hint_count < 0:
                return {
                    "ok": False,
                    "error": f"hints command returned negative hint_count for case {entry['case_id']!r}",
                    "cases": {},
                }
            cases[entry["case_id"]] = {
                "hints": hints if isinstance(hints, list) else [],
                "hint_count": hint_count,
                "source": str(entry.get("source") or ""),
                "fallback_reason": str(entry.get("fallback_reason") or ""),
                "retrieval_ms": entry.get("retrieval_ms"),
                "entries": entry.get("entries") if isinstance(entry.get("entries"), list) else [],
                "error": entry.get("error") or None,
            }
        return {"ok": True, "error": None, "cases": cases, "bank": out.get("bank") or {}}


class UnavailableHintProvider:
    """Stands in when no production retrieval command is configured."""

    def __init__(self, reason: str):
        self.reason = reason

    def hints_for_batch(self, requests: list[dict]) -> dict:
        return {"ok": False, "error": self.reason, "cases": {}}


def _read_metering_lines(path: str | None) -> list[str]:
    if not path or not os.path.isfile(path):
        return []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.readlines()
    except OSError:
        return []


def _usage_delta(before: list[str], after: list[str]) -> dict | None:
    if len(after) < len(before):
        return None
    new_lines = after[len(before):]
    if not new_lines:
        return None
    cost = 0.0
    tokens = 0
    seen = 0
    for line in new_lines:
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if not isinstance(record, dict):
            continue
        seen += 1
        record_cost = record.get("cost_usd")
        if isinstance(record_cost, (int, float)) and not isinstance(record_cost, bool) and math.isfinite(record_cost):
            cost += float(record_cost)
        record_tokens = record.get("total_tokens")
        if isinstance(record_tokens, (int, float)) and not isinstance(record_tokens, bool) and math.isfinite(record_tokens):
            tokens += int(record_tokens)
    if not seen:
        return None
    return {"cost_usd": cost, "tokens": tokens}


def _findings_view(findings: list) -> list[dict]:
    view = []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        view.append(
            {
                "severity": finding.get("severity"),
                "file": finding.get("file"),
                "line": finding.get("line"),
                "title": finding.get("title"),
                "evidence": (finding.get("evidence") or "")[:200],
            }
        )
    return view


def _normalize_line_ranges(ranges: Any, where: str) -> list[tuple[int, int]]:
    if not isinstance(ranges, list):
        raise DailyError(f"{where}: line_ranges must be a list")
    out: list[tuple[int, int]] = []
    for item in ranges:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            raise DailyError(f"{where}: line range {item!r} must be [start, end]")
        try:
            lo, hi = int(item[0]), int(item[1])
        except (TypeError, ValueError):
            raise DailyError(f"{where}: line range {item!r} must contain integers") from None
        out.append((lo, hi))
    return out


def _line_in_ranges(line: Any, ranges: list) -> bool:
    try:
        value = int(line)
    except (TypeError, ValueError):
        return False
    for item in ranges:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            continue
        try:
            lo, hi = int(item[0]), int(item[1])
        except (TypeError, ValueError):
            continue
        if lo - 1 <= value <= hi + 1:
            return True
    return False


def _trap_mechanism_ranges(sample: dict, cases_by_id: dict, samples_by_id: dict) -> list | None:
    case = cases_by_id[sample["case_id"]]
    scoring = case.get("scoring") or {}
    explicit = scoring.get("mechanism_line_ranges")
    if isinstance(explicit, list) and explicit:
        return _normalize_line_ranges(explicit, f"case {case['id']} mechanism_line_ranges")
    trap_base = os.path.basename(sample["path"])
    if not trap_base:
        return None
    for other_id, other in cases_by_id.items():
        if other.get("class") != "buggy":
            continue
        other_sample = samples_by_id.get(other_id)
        other_file = (other.get("scoring") or {}).get("file", "")
        if other_sample and os.path.basename(other_file) == trap_base == os.path.basename(other_sample["path"]):
            ranges = (other.get("scoring") or {}).get("line_ranges")
            if isinstance(ranges, list) and ranges:
                return _normalize_line_ranges(ranges, f"case {case['id']} mechanism line_ranges")
    return None


def score_case(case: dict, sample_path: str, record: dict, mechanism_ranges: list | None) -> dict:
    """Score one case run with the frozen miss-audit rubric."""
    ok = bool(record.get("ok"))
    findings = record.get("findings") if ok else None
    row: dict[str, Any] = {
        "case_id": case["id"],
        "class": case["class"],
        "kind": case["kind"],
        "language": case["language"],
        "ok": ok,
        "error": record.get("error"),
    }
    if not ok or not isinstance(findings, list):
        if ok:
            row["error"] = row.get("error") or "missing findings"
        row["outcome"] = "errored"
        row["finding_count"] = 0
        row["findings"] = []
        return row
    view = _findings_view(findings)
    row["finding_count"] = len(findings)
    row["findings"] = view
    if case["class"] == "trap":
        row["outcome"] = "clean" if len(findings) == 0 else "false_positive"
        trap_base = os.path.basename(sample_path)
        targeted = False
        if findings and mechanism_ranges:
            for finding in findings:
                if os.path.basename(finding.get("file") or "") != trap_base:
                    continue
                if _line_in_ranges(finding.get("line"), mechanism_ranges):
                    targeted = True
                    break
        row["mechanism_targeted"] = targeted
    else:
        spec = case.get("scoring") or {}
        pattern = spec.get("mechanism_regex")
        if not isinstance(pattern, str) or not pattern:
            raise DailyError(f"case missing mechanism_regex")
        try:
            rx = re.compile(pattern)
        except re.error:
            rx = re.compile(re.escape(pattern))
        ranges = _normalize_line_ranges(spec.get("line_ranges", []), f"case {case['id']} line_ranges")
        expected_base = os.path.basename(spec.get("file", ""))
        matched = 0
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            if os.path.basename(finding.get("file") or "") != expected_base:
                continue
            line = finding.get("line") or 0
            in_range = _line_in_ranges(line, ranges)
            text = f"{finding.get('title', '')} {finding.get('evidence', '')}"
            if in_range and rx.search(text):
                matched += 1
        row["outcome"] = "caught" if matched else "missed"
        row["matched_findings"] = matched
    return row


def _round(value: float | None, digits: int) -> float | None:
    if value is None:
        return None
    return round(float(value), digits)


def summarize_rows(rows: list[dict], latencies_ms: list[float], cost: dict | None = None) -> dict:
    buggy = [r for r in rows if r["class"] == "buggy"]
    traps = [r for r in rows if r["class"] == "trap"]
    caught = sum(1 for r in buggy if r["outcome"] == "caught")
    missed = [r["case_id"] for r in buggy if r["outcome"] == "missed"]
    buggy_errored = sum(1 for r in buggy if r["outcome"] == "errored")
    trap_fp = sum(1 for r in traps if r["outcome"] == "false_positive")
    trap_clean = sum(1 for r in traps if r["outcome"] == "clean")
    trap_errored = sum(1 for r in traps if r["outcome"] == "errored")
    trap_targeted = sum(1 for r in traps if r.get("mechanism_targeted"))
    total_findings = sum(r.get("finding_count", 0) for r in rows if r["outcome"] != "errored")
    latency_values = [float(v) for v in latencies_ms if v is not None]
    return {
        "recall": {
            "caught": caught,
            "total": len(buggy),
            "rate": _round(caught / len(buggy), 4) if buggy else None,
            "label": f"{caught}/{len(buggy)}",
            "missed": missed,
            "errored": buggy_errored,
        },
        "trap_fp_strict": {
            "false_positives": trap_fp,
            "clean": trap_clean,
            "errored": trap_errored,
            "total": len(traps),
            "label": f"{trap_fp}/{len(traps)}",
        },
        "trap_fp_mechanism_targeted": {
            "false_positives": trap_targeted,
            "total": len(traps),
            "label": f"{trap_targeted}/{len(traps)}",
        },
        "total_findings": total_findings,
        "latency_ms": {
            "n": len(latency_values),
            "mean": _round(stats.mean(latency_values), 2) if latency_values else None,
            "median": _round(stats.median(latency_values), 2) if latency_values else None,
            "p95": _round(stats.percentile(latency_values, 95), 2) if latency_values else None,
        },
        "cost": cost or {"status": "not_measured", "usd": None, "tokens": None},
        "errored": sum(1 for r in rows if r["outcome"] == "errored"),
    }


def _cost_summary(records: list[dict]) -> dict:
    complete = [r for r in records if r.get("ok")]
    if not complete:
        return {"status": "not_measured", "usd": None, "tokens": None, "cases_with_usage": 0, "cases": len(records)}
    with_usage = [r for r in complete if isinstance(r.get("usage"), dict)]
    if len(with_usage) != len(complete):
        return {
            "status": "not_measured",
            "usd": None,
            "tokens": None,
            "cases_with_usage": len(with_usage),
            "cases": len(complete),
            "note": "token metering was not captured for every completed case",
        }
    usd = sum(float(r["usage"].get("cost_usd") or 0.0) for r in with_usage)
    tokens = sum(int(r["usage"].get("tokens") or 0) for r in with_usage)
    return {
        "status": "measured",
        "usd": round(usd, 6),
        "tokens": tokens,
        "cases_with_usage": len(with_usage),
        "cases": len(complete),
    }


def score_mode(sample: dict, records: list[dict]) -> dict:
    samples_by_id = {s["case_id"]: s for s in sample["samples"]}
    cases_by_id = sample["cases_by_id"]
    mechanism_by_id: dict[str, list | None] = {}
    for sample_item in sample["samples"]:
        if sample_item["class"] == "trap":
            mechanism_by_id[sample_item["case_id"]] = _trap_mechanism_ranges(sample_item, cases_by_id, samples_by_id)
    records_by_id = {r["case_id"]: r for r in records}
    rows: list[dict] = []
    latencies: list[float] = []
    for sample_item in sample["samples"]:
        cid = sample_item["case_id"]
        record = records_by_id.get(cid)
        if record is None:
            record = {"ok": False, "error": "case was not run"}
        rows.append(score_case(cases_by_id[cid], sample_item["path"], record, mechanism_by_id.get(cid)))
        latency = record.get("latency_ms")
        if record.get("ok") and isinstance(latency, (int, float)) and not isinstance(latency, bool):
            latencies.append(float(latency))
    cost = _cost_summary([records_by_id.get(s["case_id"], {"ok": False}) for s in sample["samples"]])
    return {"summary": summarize_rows(rows, latencies, cost), "per_case": rows}


def normalize_taxonomy(taxonomy: Any) -> dict:
    """Normalize a taxonomy mapping ``{case_id: class | {class, note}}``."""
    if taxonomy is None:
        return {}
    if not isinstance(taxonomy, dict):
        raise DailyError("taxonomy must be a JSON object mapping case_id to a class")
    normalized: dict[str, dict] = {}
    for case_id, entry in taxonomy.items():
        if isinstance(entry, str):
            normalized[str(case_id)] = {"class": entry, "note": ""}
        elif isinstance(entry, dict):
            normalized[str(case_id)] = {
                "class": entry.get("class"),
                "note": str(entry.get("note") or ""),
            }
        else:
            raise DailyError(f"taxonomy entry for {case_id!r} must be a class string or an object")
    return normalized


def compute_taxonomy(rows: list[dict], taxonomy_map: dict | None) -> dict:
    """Count one primary class per missed buggy case."""
    taxonomy = normalize_taxonomy(taxonomy_map)
    misses = [r["case_id"] for r in rows if r["class"] == "buggy" and r["outcome"] == "missed"]
    counts = {cls: 0 for cls in TAXONOMY_CLASSES}
    per_miss: dict[str, dict] = {}
    missing: list[str] = []
    problems: list[str] = []
    for case_id in misses:
        entry = taxonomy.get(case_id)
        if entry is None:
            missing.append(case_id)
            continue
        cls = entry.get("class")
        note = entry.get("note", "")
        if cls not in TAXONOMY_CLASSES:
            problems.append(f"{case_id}: unknown class {cls!r}")
            missing.append(case_id)
            continue
        if cls == "other" and not note.strip():
            problems.append(f"{case_id}: class 'other' requires an explanation note")
            missing.append(case_id)
            continue
        counts[cls] += 1
        per_miss[case_id] = {"class": cls, "note": note[:300]}
    return {
        "counts": counts,
        "total_misses": len(misses),
        "classified": len(per_miss),
        "missing": missing,
        "problems": problems,
        "per_miss": per_miss,
        "complete": not missing and not problems,
    }


def normalize_adjudication(data: Any) -> dict:
    """Normalize verdicts to ``{(mode, case_id, finding_index): 'tp'|'fp'}``."""
    if data is None:
        return {}
    out: dict[tuple[str, str, int], str] = {}

    def _add(mode: Any, case_id: Any, index: Any, verdict: Any, where: str) -> None:
        if mode not in ("off", "on"):
            raise DailyError(f"{where}: mode must be 'off' or 'on'")
        if not isinstance(case_id, str) or not case_id:
            raise DailyError(f"{where}: case_id is required")
        if isinstance(index, bool) or not isinstance(index, int) or index < 0:
            raise DailyError(f"{where}: finding_index must be a non-negative integer")
        if verdict not in ("tp", "fp"):
            raise DailyError(f"{where}: verdict must be 'tp' or 'fp'")
        key = (mode, case_id, index)
        if key in out and out[key] != verdict:
            raise DailyError(f"{where}: conflicting verdicts for {mode}:{case_id}:{index}")
        out[key] = verdict

    if isinstance(data, dict):
        for key, value in data.items():
            if not isinstance(key, str):
                raise DailyError("adjudication keys must be strings")
            parts = key.split(":")
            if len(parts) != 3:
                raise DailyError(f"adjudication key must be mode:case_id:finding_index, got {key!r}")
            verdict = value.get("verdict") if isinstance(value, dict) else value
            try:
                index = int(parts[2])
            except ValueError as exc:
                raise DailyError(f"adjudication key has a non-integer index: {key!r}") from exc
            _add(parts[0], parts[1], index, verdict, key)
    elif isinstance(data, list):
        for position, item in enumerate(data):
            if not isinstance(item, dict):
                raise DailyError(f"adjudication item {position} must be an object")
            _add(
                item.get("mode"),
                item.get("case_id"),
                item.get("finding_index"),
                item.get("verdict"),
                f"adjudication item {position}",
            )
    else:
        raise DailyError("adjudication must be an object or list")
    return out


def compute_adjudication(records: list[dict], verdicts: dict) -> dict:
    expected: list[tuple[str, str, int]] = []
    for record in records:
        findings = record.get("findings")
        if not isinstance(findings, list):
            continue
        for index in range(len(findings)):
            expected.append((record.get("mode", ""), record["case_id"], index))
    tp = 0
    fp = 0
    missing: list[str] = []
    for mode, case_id, index in expected:
        verdict = verdicts.get((mode, case_id, index))
        if verdict is None:
            missing.append(f"{mode}:{case_id}:{index}")
            continue
        if verdict == "tp":
            tp += 1
        else:
            fp += 1
    if missing:
        return {
            "status": "incomplete_adjudication",
            "tp": tp,
            "fp": fp,
            "precision": None,
            "missing_count": len(missing),
            "missing_sample": missing[:20],
        }
    total = tp + fp
    return {
        "status": "adjudicated",
        "tp": tp,
        "fp": fp,
        "precision": _round(tp / total, 4) if total else None,
        "note": "no findings to adjudicate" if total == 0 else "",
    }


def _mode_delta(current_summary: dict, previous_metrics: dict) -> dict:
    cur_caught = current_summary["recall"]["caught"]
    cur_total = current_summary["recall"]["total"]
    cur_rate = current_summary["recall"]["rate"]
    cur_fp = current_summary["trap_fp_strict"]["false_positives"]
    cur_mt = current_summary["trap_fp_mechanism_targeted"]["false_positives"]
    cur_findings = current_summary["total_findings"]
    prev_rate = previous_metrics.get("recall_rate")
    return {
        "recall_caught": cur_caught - int(previous_metrics.get("recall_caught", 0)),
        "recall_total": cur_total,
        "recall_rate": _round(cur_rate - prev_rate, 4) if cur_rate is not None and prev_rate is not None else None,
        "trap_fp_strict": cur_fp - int(previous_metrics.get("trap_fp_strict", 0)),
        "trap_fp_mechanism_targeted": cur_mt - int(previous_metrics.get("trap_fp_mechanism_targeted", 0)),
        "total_findings": cur_findings - int(previous_metrics.get("total_findings", 0)),
    }


def _mode_metrics_from_summary(summary: dict) -> dict:
    return {
        "recall_caught": summary["recall"]["caught"],
        "recall_total": summary["recall"]["total"],
        "recall_rate": summary["recall"]["rate"],
        "trap_fp_strict": summary["trap_fp_strict"]["false_positives"],
        "trap_fp_mechanism_targeted": summary["trap_fp_mechanism_targeted"]["false_positives"],
        "total_findings": summary["total_findings"],
    }


def load_previous_published(results_dir: str, date: str) -> dict | None:
    """Latest complete dated result strictly before ``date`` in results_dir."""
    if not os.path.isdir(results_dir):
        return None
    candidates: list[dict] = []
    try:
        names = os.listdir(results_dir)
    except OSError:
        return None
    for name in names:
        if not DATE_RE.match(name) or name >= date:
            continue
        path = os.path.join(results_dir, name, "results.json")
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8-sig") as handle:
                doc = json.load(handle)
        except (OSError, ValueError):
            continue
        if (
            isinstance(doc, dict)
            and doc.get("status") == "complete"
            and doc.get("date") == name
            and isinstance(doc.get("modes"), dict)
            and isinstance(doc.get("freeze"), dict)
        ):
            candidates.append(doc)
    if not candidates:
        return None
    candidates.sort(key=lambda d: d["date"])
    return candidates[-1]


def compute_delta(current_freeze: dict, mode_summaries: dict, results_dir: str, date: str) -> dict:
    previous = load_previous_published(results_dir, date)
    current_totals = current_freeze.get("bank_totals") or {}
    if previous is not None and (
        (previous.get("freeze") or {}).get("sample_manifest_sha256")
        != current_freeze.get("sample_manifest_sha256")
        or (previous.get("freeze") or {}).get("sample_cases_sha256")
        != current_freeze.get("sample_cases_sha256")
    ):
        return {
            "comparison": "incompatible_sample",
            "previous_date": previous.get("date"),
            "previous_commit": (previous.get("freeze") or {}).get("commit"),
            "note": "previous dated run used a different frozen sample; no delta computed",
            "modes": {"off": None, "on": None},
            "bank_totals": {key: None for key in BANK_KEYS},
            "historical": HISTORICAL_DIFFERENT_SAMPLE,
        }
    if previous is not None:
        prev_modes = previous.get("modes") or {}
        prev_freeze = previous.get("freeze") or {}
        prev_totals = prev_freeze.get("bank_totals") or {}
        bank_delta = {}
        for key in BANK_KEYS:
            cur = current_totals.get(key)
            prev = prev_totals.get(key)
            bank_delta[key] = cur - prev if isinstance(cur, (int, float)) and isinstance(prev, (int, float)) else None
        modes = {}
        for mode in ("off", "on"):
            prev_summary = (prev_modes.get(mode) or {}).get("summary") if isinstance(prev_modes.get(mode), dict) else None
            if prev_summary is None:
                modes[mode] = None
                continue
            prev_metrics = _mode_metrics_from_summary(prev_summary)
            modes[mode] = _mode_delta(mode_summaries[mode], prev_metrics)
        return {
            "comparison": "previous_dated_run",
            "previous_date": previous.get("date"),
            "previous_commit": prev_freeze.get("commit"),
            "note": "delta vs the previous published dated run in the results directory",
            "modes": modes,
            "bank_totals": bank_delta,
            "historical": HISTORICAL_DIFFERENT_SAMPLE,
        }
    if current_freeze.get("sample_benchmark_id") != "miss-audit-21dec":
        return {
            "comparison": "incompatible_sample",
            "previous_date": None,
            "previous_commit": None,
            "note": "no previous dated run and sample is not the baseline sample; no delta computed",
            "modes": {"off": None, "on": None},
            "bank_totals": {key: None for key in BANK_KEYS},
            "historical": HISTORICAL_DIFFERENT_SAMPLE,
        }
    modes = {}
    for mode in ("off", "on"):
        modes[mode] = _mode_delta(mode_summaries[mode], MISS_AUDIT_BASELINE)
    base_totals = MISS_AUDIT_BASELINE["bank_totals"]
    bank_delta = {}
    for key in BANK_KEYS:
        cur = current_totals.get(key)
        prev = base_totals.get(key)
        bank_delta[key] = cur - prev if isinstance(cur, (int, float)) and isinstance(prev, (int, float)) else None
    return {
        "comparison": "miss_audit_baseline",
        "previous_date": MISS_AUDIT_BASELINE["date"],
        "previous_commit": MISS_AUDIT_BASELINE["commit"],
        "note": (
            "first daily run has no previous dated result; deltas compare each mode to the "
            "miss-audit AFTER baseline (hints OFF, same frozen 22-case sample). The on-mode "
            "delta vs that earlier hints-OFF baseline mixes bank, date and run variance; "
            "the same-day off-vs-on comparison is the bank effect estimate."
        ),
        "modes": modes,
        "bank_totals": bank_delta,
        "baseline": {
            "label": MISS_AUDIT_BASELINE["label"],
            "recall": f"{MISS_AUDIT_BASELINE['recall_caught']}/{MISS_AUDIT_BASELINE['recall_total']}",
            "trap_fp_strict": f"{MISS_AUDIT_BASELINE['trap_fp_strict']}/{MISS_AUDIT_BASELINE['trap_total']}",
            "trap_fp_mechanism_targeted": f"{MISS_AUDIT_BASELINE['trap_fp_mechanism_targeted']}/{MISS_AUDIT_BASELINE['trap_total']}",
            "total_findings": MISS_AUDIT_BASELINE["total_findings"],
            "bank_totals": dict(MISS_AUDIT_BASELINE["bank_totals"]),
        },
        "historical": HISTORICAL_DIFFERENT_SAMPLE,
    }


def run_mode(
    *,
    sample: dict,
    mode: str,
    date: str,
    commit: str,
    adapter: Any,
    hint_provider: Any,
    metering_log: str | None,
    on_progress: Callable[[str], None] | None = None,
) -> list[dict]:
    mode_label = mode.upper()
    if on_progress:
        on_progress(f"running {mode_label}: {len(sample['samples'])} cases")
    records: list[dict] = []
    if mode == "on":
        requests = [
            {
                "case_id": s["case_id"],
                "mode": "review",
                "items": [{"path": s["path"], "content": s["content"]}],
            }
            for s in sample["samples"]
        ]
        hint_result = hint_provider.hints_for_batch(requests)
        hint_cases = hint_result.get("cases") or {}
        if not hint_result.get("ok"):
            error = f"production hint retrieval unavailable: {hint_result.get('error')}"
            if on_progress:
                on_progress(f"{mode_label}: {error}")
            for s in sample["samples"]:
                records.append(
                    {
                        "case_id": s["case_id"],
                        "mode": mode,
                        "ok": False,
                        "error": error,
                        "findings": None,
                        "latency_ms": None,
                        "usage": None,
                        "hints": {"hint_count": 0, "source": "", "error": error},
                    }
                )
            return records
        saved_hints = hint_cases
    else:
        saved_hints = {}

    for s in sample["samples"]:
        cid = s["case_id"]
        hint_meta: dict[str, Any] = {"hint_count": 0, "source": "", "error": None}
        job = build_job(date=date, mode=mode, case_id=cid, path=s["path"], content=s["content"], commit=commit)
        if mode == "on":
            entry = saved_hints.get(cid)
            if entry is None:
                error = "production hint retrieval returned no entry for this case"
                records.append(
                    {
                        "case_id": cid,
                        "mode": mode,
                        "ok": False,
                        "error": error,
                        "findings": None,
                        "latency_ms": None,
                        "usage": None,
                        "hints": {"hint_count": 0, "source": "", "error": error},
                    }
                )
                continue
            if entry.get("error"):
                error = f"production hint retrieval failed: {entry['error']}"
                records.append(
                    {
                        "case_id": cid,
                        "mode": mode,
                        "ok": False,
                        "error": error,
                        "findings": None,
                        "latency_ms": None,
                        "usage": None,
                        "hints": {"hint_count": 0, "source": "", "error": error},
                    }
                )
                continue
            hints = entry.get("hints") or []
            hint_meta = {
                "hint_count": len(hints),
                "source": entry.get("source") or "",
                "fallback_reason": entry.get("fallback_reason") or "",
                "retrieval_ms": entry.get("retrieval_ms"),
                "error": None,
            }
            job["bug_bank_hints"] = hints
        before = _read_metering_lines(metering_log)
        try:
            result = adapter.analyze(job)
            if not isinstance(result, dict):
                result = {"ok": False, "error": "adapter returned a non-object", "findings": None}
        except Exception as exc:
            result = {"ok": False, "error": f"adapter raised {type(exc).__name__}: {exc}", "findings": None}
        after = _read_metering_lines(metering_log)
        usage = _usage_delta(before, after)
        record = {
            "case_id": cid,
            "mode": mode,
            "ok": bool(result.get("ok")),
            "error": result.get("error"),
            "http_status": result.get("http_status"),
            "latency_ms": result.get("latency_ms"),
            "findings": result.get("findings") if result.get("ok") else None,
            "usage": usage,
            "hints": hint_meta,
        }
        records.append(record)
        if on_progress:
            status = "ok" if record["ok"] else "ERROR"
            hint_note = f" hints={hint_meta['hint_count']}" if mode == "on" else ""
            on_progress(f"{mode_label} {cid}: {status}{hint_note}")
    return records


def _write_atomic_many(files: list[tuple[str, str]]) -> None:
    """Stage every file then rename; a failure before renames leaves targets untouched."""
    staged: list[tuple[str, str]] = []
    seen: set[str] = set()
    try:
        for target, content in files:
            if target in seen:
                raise DailyError(f"duplicate output path: {target}")
            seen.add(target)
            directory = os.path.dirname(target) or "."
            os.makedirs(directory, mode=0o700, exist_ok=True)
            fd, tmp_path = tempfile.mkstemp(prefix=".tmp-", dir=directory)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    handle.write(content)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.chmod(tmp_path, 0o600)
            except Exception:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
                raise
            staged.append((tmp_path, target))
        backups: list[tuple[str, bytes | None]] = []
        for _, target in staged:
            try:
                with open(target, "rb") as handle:
                    backups.append((target, handle.read()))
            except FileNotFoundError:
                backups.append((target, None))
        replaced: list[int] = []
        try:
            for index, (tmp_path, target) in enumerate(staged):
                os.replace(tmp_path, target)
                replaced.append(index)
        except Exception:
            for index in reversed(replaced):
                target, old = backups[index]
                if old is None:
                    try:
                        os.unlink(target)
                    except OSError:
                        pass
                    continue
                directory = os.path.dirname(target) or "."
                fd, restore_path = tempfile.mkstemp(prefix=".restore-", dir=directory)
                try:
                    with os.fdopen(fd, "wb") as handle:
                        handle.write(old)
                        handle.flush()
                        os.fsync(handle.fileno())
                    os.chmod(restore_path, 0o600)
                    os.replace(restore_path, target)
                except OSError:
                    try:
                        os.unlink(restore_path)
                    except OSError:
                        pass
            raise
        staged = []
    finally:
        for tmp_path, _ in staged:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _contains_forbidden(value: Any, path: str = "$") -> list[str]:
    hits: list[str] = []
    if isinstance(value, str):
        lowered = value.lower()
        for term in FORBIDDEN_PUBLIC_TERMS:
            if term in lowered:
                hits.append(f"{path} contains forbidden public term {term!r}")
    elif isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str):
                lowered_key = key.lower()
                for term in FORBIDDEN_PUBLIC_TERMS:
                    if term in lowered_key:
                        hits.append(f"{path}.{key} contains forbidden public term {term!r}")
            hits.extend(_contains_forbidden(item, f"{path}.{key}"))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            hits.extend(_contains_forbidden(item, f"{path}[{index}]"))
    return hits


def check_public_safe(payload: Any) -> None:
    hits = _contains_forbidden(payload)
    if hits:
        raise DailyIncompleteError("public-safety check failed: " + "; ".join(hits[:5]))


def build_public_aggregate(result: dict) -> dict:
    """Aggregate-only public copy: no per-case rows, no sample contents."""
    modes_public = {}
    for mode in ("off", "on"):
        mode_result = result["modes"].get(mode) or {}
        summary = mode_result.get("summary") or {}
        public_summary = {
            "hints": mode == "on",
            "recall": {
                k: summary.get("recall", {}).get(k)
                for k in ("caught", "total", "rate", "label", "errored")
            },
            "trap_fp_strict": {
                k: summary.get("trap_fp_strict", {}).get(k)
                for k in ("false_positives", "clean", "errored", "total", "label")
            },
            "trap_fp_mechanism_targeted": {
                k: summary.get("trap_fp_mechanism_targeted", {}).get(k)
                for k in ("false_positives", "total", "label")
            },
            "total_findings": summary.get("total_findings"),
            "latency_ms": summary.get("latency_ms"),
            "cost": summary.get("cost"),
            "adjudicated_precision": mode_result.get("adjudicated_precision"),
            "taxonomy": {
                "counts": (mode_result.get("taxonomy") or {}).get("counts"),
                "total_misses": (mode_result.get("taxonomy") or {}).get("total_misses"),
            },
        }
        if mode == "on":
            hint_stats = dict(mode_result.get("hint_stats") or {})
            hint_stats.pop("hint_count_per_case", None)
            public_summary["hint_stats"] = hint_stats
        modes_public[mode] = public_summary
    return {
        "schema_version": SCHEMA_VERSION,
        "benchmark": BENCHMARK_NAME,
        "date": result["date"],
        "status": result["status"],
        "generated_at": result["generated_at"],
        "finalized_at": result["finalized_at"],
        "freeze": result["freeze"],
        "modes": modes_public,
        "delta": result["delta"],
        "historical": result.get("historical"),
        "notes": result.get("notes"),
    }


def _fmt_metric(value: Any) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, float):
        return f"{value:.4g}"
    return str(value)


def render_report_markdown(result: dict) -> str:
    lines: list[str] = []
    freeze = result["freeze"]
    lines.append(f"# Daily benchmark report — {result['date']}")
    lines.append("")
    lines.append(f"- Benchmark: `{result['benchmark']}` (schema v{result['schema_version']})")
    lines.append(f"- Run id: `{result.get('run_id', '')}`")
    lines.append(f"- Generated: {result['generated_at']} (finalized {result['finalized_at']})")
    lines.append(f"- Freeze commit: `{freeze['commit']}`")
    lines.append(
        f"- Sample: `{freeze.get('sample_benchmark_id')}` — {freeze.get('sample_count')} cases "
        f"({json.dumps(freeze.get('sample_counts', {}), sort_keys=True)}); "
        f"manifest sha256 `{freeze.get('sample_manifest_sha256')}`"
    )
    totals = freeze.get("bank_totals") or {}
    lines.append(
        "- Bank totals at freeze: "
        + ", ".join(f"{key} {totals.get(key)}" for key in BANK_KEYS)
    )
    config = freeze.get("config") or {}
    lines.append(
        f"- Config: mode={config.get('mode')}, temperature={config.get('temperature')}, "
        f"single_run={config.get('single_run')}, label={config.get('label')}"
    )
    lines.append("")
    lines.append("## Metrics by mode")
    lines.append("")
    lines.append(
        "| Mode | Recall | Trap FP strict | Trap FP mechanism-targeted | Total findings | "
        "Latency ms mean / median / p95 | Cost |"
    )
    lines.append("| --- | --- | --- | --- | --- | --- | --- |")
    for mode in ("off", "on"):
        summary = result["modes"][mode]["summary"]
        latency = summary["latency_ms"]
        cost = summary["cost"]
        cost_text = (
            f"${cost['usd']:.6f} ({cost['tokens']} tokens)"
            if cost.get("status") == "measured"
            else f"not measured ({cost.get('status')})"
        )
        lines.append(
            f"| {mode.upper()} | {summary['recall']['label']} | {summary['trap_fp_strict']['label']} | "
            f"{summary['trap_fp_mechanism_targeted']['label']} | {summary['total_findings']} | "
            f"{_fmt_metric(latency.get('mean'))} / {_fmt_metric(latency.get('median'))} / "
            f"{_fmt_metric(latency.get('p95'))} | {cost_text} |"
        )
    lines.append("")
    lines.append("## Per-case outcomes")
    lines.append("")
    lines.append("| Case | Class | Kind | Language | OFF | ON | ON hints |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- |")
    off_rows = {r["case_id"]: r for r in result["modes"]["off"]["per_case"]}
    on_rows = {r["case_id"]: r for r in result["modes"]["on"]["per_case"]}
    for case_id in off_rows:
        off_row = off_rows[case_id]
        on_row = on_rows.get(case_id, {})
        hint_info = on_row.get("hint_count")
        lines.append(
            f"| {case_id} | {off_row.get('class')} | {off_row.get('kind')} | {off_row.get('language')} | "
            f"{off_row.get('outcome')} ({off_row.get('finding_count', 0)} findings) | "
            f"{on_row.get('outcome')} ({on_row.get('finding_count', 0)} findings) | "
            f"{hint_info if hint_info is not None else 'n/a'} |"
        )
    lines.append("")
    lines.append("## Miss taxonomy")
    lines.append("")
    for mode in ("off", "on"):
        taxonomy = result["modes"][mode].get("taxonomy") or {}
        lines.append(f"### {mode.upper()}")
        lines.append("")
        lines.append(
            f"Missed buggy cases: {taxonomy.get('total_misses', 0)}; classified: {taxonomy.get('classified', 0)}"
        )
        counts = taxonomy.get("counts") or {}
        for cls in TAXONOMY_CLASSES:
            if counts.get(cls):
                lines.append(f"- {TAXONOMY_LABELS[cls]}: {counts[cls]}")
        for case_id, entry in sorted((taxonomy.get("per_miss") or {}).items()):
            note = f" — {entry['note']}" if entry.get("note") else ""
            lines.append(f"  - {case_id}: {TAXONOMY_LABELS.get(entry['class'], entry['class'])}{note}")
        lines.append("")
    lines.append("## Adjudicated precision")
    lines.append("")
    for mode in ("off", "on"):
        adj = result["modes"][mode].get("adjudicated_precision") or {}
        if adj.get("status") == "adjudicated":
            lines.append(
                f"- {mode.upper()}: precision {adj.get('precision')} (tp {adj.get('tp')}, fp {adj.get('fp')})"
            )
        else:
            lines.append(f"- {mode.upper()}: {adj.get('status', 'not_adjudicated')} (precision not reported)")
    lines.append("")
    lines.append("## Delta")
    lines.append("")
    delta = result.get("delta") or {}
    lines.append(f"- Comparison: {delta.get('comparison')} ({delta.get('previous_date')})")
    lines.append(f"- {delta.get('note', '')}")
    for mode in ("off", "on"):
        mode_delta = (delta.get("modes") or {}).get(mode)
        if mode_delta:
            rate = mode_delta.get("recall_rate")
            rate_text = f"{rate:+.4f}" if isinstance(rate, (int, float)) else "n/a"
            lines.append(
                f"- {mode.upper()} delta: recall caught {mode_delta['recall_caught']:+d}, "
                f"rate {rate_text}, trap FP strict {mode_delta['trap_fp_strict']:+d}, "
                f"trap FP mechanism-targeted {mode_delta['trap_fp_mechanism_targeted']:+d}, "
                f"findings {mode_delta['total_findings']:+d}"
            )
    bank_delta = delta.get("bank_totals") or {}
    lines.append(
        "- Bank totals delta: "
        + ", ".join(f"{key} {bank_delta.get(key):+d}" if isinstance(bank_delta.get(key), int) else f"{key} n/a" for key in BANK_KEYS)
    )
    historical = result.get("historical")
    if historical:
        lines.append(f"- Historical, different sample: {historical.get('label')} {historical.get('recall')} — {historical.get('note')}")
    lines.append("")
    lines.append("## Notes")
    lines.append("")
    for note in result.get("notes") or []:
        lines.append(f"- {note}")
    lines.append("")
    return "\n".join(lines)


def _check_artifact_complete(artifact: dict) -> None:
    if not isinstance(artifact, dict) or artifact.get("kind") != "daily-run":
        raise DailyIncompleteError("run artifact is not a daily-run document")
    if artifact.get("status") != "complete":
        raise DailyIncompleteError(f"run artifact status is {artifact.get('status')!r}, not 'complete'")
    freeze = artifact.get("freeze")
    if not isinstance(freeze, dict):
        raise DailyIncompleteError("run artifact has no freeze")
    for key in ("date", "commit", "sample_manifest_sha256", "sample_count", "bank_totals", "config"):
        if key not in freeze:
            raise DailyIncompleteError(f"freeze is missing {key!r}")
    modes = artifact.get("modes")
    if not isinstance(modes, dict):
        raise DailyIncompleteError("run artifact has no modes")
    for mode in ("off", "on"):
        mode_doc = modes.get(mode)
        if not isinstance(mode_doc, dict):
            raise DailyIncompleteError(f"run artifact is missing mode {mode!r}")
        score = mode_doc.get("score") or {}
        rows = score.get("per_case")
        if not isinstance(rows, list) or len(rows) != freeze.get("sample_count"):
            raise DailyIncompleteError(f"mode {mode!r} has an incomplete per-case score")
        errored = [r.get("case_id") for r in rows if r.get("outcome") == "errored"]
        if errored:
            raise DailyIncompleteError(f"mode {mode!r} has errored cases: {errored}")
        records = mode_doc.get("records")
        if not isinstance(records, list) or len(records) != freeze.get("sample_count"):
            raise DailyIncompleteError(f"mode {mode!r} has an incomplete record list")
        if any(not r.get("ok") for r in records):
            raise DailyIncompleteError(f"mode {mode!r} has failed records")
        if mode == "on":
            for record in records:
                hints = record.get("hints") or {}
                if hints.get("error"):
                    raise DailyIncompleteError(f"mode 'on' record {record.get('case_id')!r} has a hint error")


def finalize_run(
    artifact: dict,
    *,
    taxonomy_map: dict | None,
    adjudication_map: Any = None,
    results_dir: str,
    publish_dir: str | None = None,
    replace_same_date: bool = False,
    now: _dt.datetime | None = None,
    on_progress: Callable[[str], None] | None = None,
) -> dict:
    """Validate, score metadata and publish a complete run atomically (fail-closed)."""
    _check_artifact_complete(artifact)
    freeze = artifact["freeze"]
    date = freeze["date"]
    validate_date(date)
    now = now or utc_now()

    mode_summaries = {}
    taxonomies = {}
    adjudications = {}
    verdicts = normalize_adjudication(adjudication_map) if adjudication_map is not None else {}
    for mode in ("off", "on"):
        mode_doc = artifact["modes"][mode]
        rows = mode_doc["score"]["per_case"]
        summary = dict(mode_doc["score"]["summary"])
        taxonomy = compute_taxonomy(rows, taxonomy_map)
        if not taxonomy["complete"]:
            detail = taxonomy["problems"] or [f"missing taxonomy for {cid}" for cid in taxonomy["missing"]]
            raise DailyIncompleteError(
                f"taxonomy is incomplete for mode {mode!r}: " + "; ".join(detail[:8])
            )
        if adjudication_map is not None:
            records_for_adj = [dict(r, mode=mode) for r in mode_doc["records"]]
            adjudication = compute_adjudication(records_for_adj, verdicts)
            if adjudication["status"] != "adjudicated":
                raise DailyIncompleteError(
                    f"adjudication is incomplete for mode {mode!r}: "
                    f"{adjudication.get('missing_count')} finding(s) without a verdict"
                )
        else:
            adjudication = {
                "status": "not_adjudicated",
                "precision": None,
                "tp": None,
                "fp": None,
            }
        mode_summaries[mode] = summary
        taxonomies[mode] = taxonomy
        adjudications[mode] = adjudication

    results_path = os.path.join(results_dir, date, "results.json")
    report_path = os.path.join(results_dir, date, "report.md")
    publish_path = os.path.join(publish_dir, date + ".json") if publish_dir else None
    targets = [results_path, report_path] + ([publish_path] if publish_path else [])
    existing = [path for path in targets if os.path.exists(path)]
    if existing and not replace_same_date:
        raise DailyConflictError(
            "refusing: a published result already exists for "
            f"{date} ({', '.join(existing)}); pass --replace-same-date to atomically replace it"
        )

    delta = compute_delta(freeze, mode_summaries, results_dir, date)

    modes_result: dict[str, dict] = {}
    for mode in ("off", "on"):
        mode_doc = artifact["modes"][mode]
        rows = mode_doc["score"]["per_case"]
        on_rows = []
        for row in rows:
            slim = {
                "case_id": row["case_id"],
                "class": row["class"],
                "kind": row["kind"],
                "language": row["language"],
                "outcome": row["outcome"],
                "finding_count": row.get("finding_count", 0),
            }
            if row["class"] == "buggy":
                slim["matched_findings"] = row.get("matched_findings", 0)
            else:
                slim["mechanism_targeted"] = bool(row.get("mechanism_targeted"))
            if mode == "on":
                record = next((r for r in mode_doc["records"] if r.get("case_id") == row["case_id"]), None)
                slim["hint_count"] = ((record or {}).get("hints") or {}).get("hint_count", 0)
            on_rows.append(slim)
        hint_stats = None
        if mode == "on":
            counts = [(((r.get("hints") or {}).get("hint_count", 0))) for r in mode_doc["records"]]
            hint_stats = {
                "cases_with_hints": sum(1 for c in counts if c > 0),
                "total_hints": sum(counts),
                "max_hints_per_case": max(counts) if counts else 0,
                "hint_count_per_case": {
                    r["case_id"]: (r.get("hints") or {}).get("hint_count", 0) for r in mode_doc["records"]
                },
            }
        modes_result[mode] = {
            "summary": mode_doc["score"]["summary"],
            "taxonomy": taxonomies[mode],
            "adjudicated_precision": adjudications[mode],
            "per_case": on_rows,
        }
        if hint_stats is not None:
            modes_result[mode]["hint_stats"] = hint_stats

    result = {
        "schema_version": SCHEMA_VERSION,
        "benchmark": BENCHMARK_NAME,
        "date": date,
        "status": "complete",
        "generated_at": artifact.get("generated_at"),
        "finalized_at": _iso(now),
        "run_id": artifact.get("run_id"),
        "freeze": freeze,
        "modes": modes_result,
        "delta": delta,
        "historical": HISTORICAL_DIFFERENT_SAMPLE,
        "notes": [
            "Single run per case per mode; a rerun must repeat the full sample in both modes and be documented.",
            "Sample contents stay on the droplet outside the repository; only the manifest hash and aggregates are committed.",
            "Held-out sample cases were not added to any bug bank or retrieval index.",
        ],
    }
    check_public_safe(result)
    aggregate = build_public_aggregate(result)
    check_public_safe(aggregate)
    report_md = render_report_markdown(result)

    files = [
        (results_path, json.dumps(result, indent=2, sort_keys=True) + "\n"),
        (report_path, report_md),
    ]
    if publish_path:
        files.append((publish_path, json.dumps(aggregate, indent=2, sort_keys=True) + "\n"))
    os.makedirs(results_dir, exist_ok=True)
    with open(os.path.join(results_dir, ".publish.lock"), "a+") as lock_handle:
        fcntl.flock(lock_handle, fcntl.LOCK_EX)
        existing = [path for path in targets if os.path.exists(path)]
        if existing and not replace_same_date:
            raise DailyConflictError(
                "refusing: a published result already exists for "
                f"{date} ({', '.join(existing)}); pass --replace-same-date to atomically replace it"
            )
        _write_atomic_many(files)
    if on_progress:
        on_progress(f"published {date}: {results_path}, {report_path}" + (f", {publish_path}" if publish_path else ""))
    return {
        "results_path": results_path,
        "report_path": report_path,
        "publish_path": publish_path,
        "aggregate": aggregate,
        "result": result,
    }


def run_daily(
    *,
    sample_dir: str,
    results_dir: str,
    date: str | None,
    commit: str,
    analyze_adapter: Any,
    hint_provider: Any,
    bank_totals: dict,
    config_label: str = "default",
    metering_log: str | None = None,
    taxonomy_map: dict | None = None,
    adjudication_map: Any = None,
    publish_dir: str | None = None,
    replace_same_date: bool = False,
    now: _dt.datetime | None = None,
    on_progress: Callable[[str], None] | None = None,
) -> dict:
    """Run both modes, score, and publish only when the run is complete."""
    now = now or utc_now()
    date = validate_date(date or now.astimezone(_dt.timezone.utc).strftime("%Y-%m-%d"))
    results_path = os.path.join(results_dir, date, "results.json")
    report_path = os.path.join(results_dir, date, "report.md")
    publish_path = os.path.join(publish_dir, date + ".json") if publish_dir else None
    existing = [p for p in (results_path, report_path, publish_path) if p and os.path.exists(p)]
    if existing and not replace_same_date:
        raise DailyConflictError(
            "refusing: a published result already exists for "
            f"{date} ({', '.join(existing)}); pass --replace-same-date to atomically replace it"
        )

    sample = load_sample(sample_dir)
    freeze = build_daily_freeze(
        date=date,
        commit=commit,
        sample=sample,
        bank_totals=bank_totals,
        config_label=config_label,
        now=now,
    )

    modes: dict[str, dict] = {}
    for mode in ("off", "on"):
        records = run_mode(
            sample=sample,
            mode=mode,
            date=date,
            commit=commit,
            adapter=analyze_adapter,
            hint_provider=hint_provider,
            metering_log=metering_log,
            on_progress=on_progress,
        )
        modes[mode] = {"records": records, "score": score_mode(sample, records)}

    errored = {
        mode: [r["case_id"] for r in modes[mode]["records"] if not r.get("ok")] for mode in ("off", "on")
    }
    complete = not errored["off"] and not errored["on"]
    run_id = f"{date}T{now.astimezone(_dt.timezone.utc).strftime('%H%M%S')}Z"
    artifact = {
        "schema_version": SCHEMA_VERSION,
        "kind": "daily-run",
        "run_id": run_id,
        "date": date,
        "generated_at": _iso(now),
        "status": "complete" if complete else "incomplete",
        "freeze": freeze,
        "modes": modes,
        "errored": errored,
    }
    run_path = os.path.join(results_dir, date, "runs", run_id + ".json")
    _write_atomic_many([(run_path, json.dumps(artifact, indent=2, sort_keys=True) + "\n")])

    outcome: dict[str, Any] = {
        "artifact": artifact,
        "artifact_path": run_path,
        "published": False,
        "publish_status": "incomplete_run" if not complete else "pending_taxonomy",
        "errored": errored,
    }
    if not complete:
        return outcome
    if taxonomy_map is None:
        return outcome
    try:
        finalized = finalize_run(
            artifact,
            taxonomy_map=taxonomy_map,
            adjudication_map=adjudication_map,
            results_dir=results_dir,
            publish_dir=publish_dir,
            replace_same_date=replace_same_date,
            now=now,
            on_progress=on_progress,
        )
    except DailyConflictError:
        raise
    except DailyIncompleteError as exc:
        outcome["publish_status"] = "refused"
        outcome["publish_error"] = str(exc)
        return outcome
    outcome["published"] = True
    outcome["publish_status"] = "published"
    outcome["finalized"] = finalized
    return outcome
