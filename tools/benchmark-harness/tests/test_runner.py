"""Tests for the held-out-safe runner scaffolding (CLI level)."""

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import contextmanager, redirect_stderr, redirect_stdout

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from bench_harness import cli, daily, runner  # noqa: E402

FIXTURES = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "fixtures"))
MANIFEST = os.path.join(FIXTURES, "manifest-valid.json")

# The interpreter's default int-to-str digit limit; the digit-limit
# documents in these tests exceed it by construction.
_INT_MAX_STR_DIGITS = 4300


@contextmanager
def _pinned_int_max_str_digits(limit: int = _INT_MAX_STR_DIGITS):
    """Pin the interpreter's int-max-str-digits limit around a test.

    The digit-limit refusals pinned here rely on the default limit;
    an environment that raises or disables it (for example via
    PYTHONINTMAXSTRDIGITS) would make the documents parse cleanly and
    the tests fail for no reason of the code under test. Pinning the
    limit makes the tests independent of the ambient setting;
    interpreters without the limit (before 3.11) skip cleanly, since
    the refusal they pin cannot happen there.
    """
    set_fn = getattr(sys, "set_int_max_str_digits", None)
    get_fn = getattr(sys, "get_int_max_str_digits", None)
    if set_fn is None or get_fn is None:
        raise unittest.SkipTest("interpreter has no int-max-str-digits limit")
    previous = get_fn()
    set_fn(limit)
    try:
        yield
    finally:
        set_fn(previous)


def _write_freeze(commit: str = "0" * 40) -> str:
    directory = tempfile.mkdtemp(prefix="runner-freeze-")
    path = os.path.join(directory, "freeze.json")
    with open(path, "w", encoding="utf-8") as handle:
        json.dump({"commit": commit, "model": "fixture-model"}, handle)
    return path


def _run_cli(argv):
    stdout, stderr = io.StringIO(), io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        code = cli.main(argv)
    return code, stdout.getvalue(), stderr.getvalue()


class DryRunTests(unittest.TestCase):
    """Dry-run succeeds even though every content_ref points nowhere."""

    def test_dry_run_success_and_refusal(self):
        freeze_path = _write_freeze()
        code, stdout, stderr = _run_cli(["run", "--manifest", MANIFEST, "--freeze", freeze_path])
        self.assertEqual(code, 0)
        self.assertIn("total planned calls: 12", stdout)
        self.assertIn("3 systems x 4 samples = 12 cells", stdout)
        self.assertIn("safeguards in force", stdout)
        # Without --execute-benchmark nothing executes; a refusal is printed.
        self.assertIn("Execution refused", stdout)
        self.assertIn("--execute-benchmark", stdout)
        # No content reference may be resolved or printed.
        self.assertNotIn("synthetic://fixture/fx-001", stdout)

    def test_execute_refuses_as_unimplemented(self):
        freeze_path = _write_freeze()
        code, stdout, stderr = _run_cli(
            ["run", "--manifest", MANIFEST, "--freeze", freeze_path, "--execute-benchmark"]
        )
        self.assertNotEqual(code, 0)
        self.assertIn("not implemented in scaffolding", stderr)
        self.assertIn("No sample content was read", stderr)
        # The plan was printed but nothing was executed.
        self.assertIn("total planned calls: 12", stdout)


class RefusalTests(unittest.TestCase):
    """Invalid manifest or bad freeze file refuse with a non-zero exit."""

    def _write_bad_manifest(self, mutation):
        directory = tempfile.mkdtemp(prefix="runner-manifest-")
        path = os.path.join(directory, "manifest.json")
        with open(MANIFEST, encoding="utf-8") as handle:
            data = json.load(handle)
        mutation(data)
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(data, handle)
        return path

    def test_invalid_manifest_refuses(self):
        bad = self._write_bad_manifest(lambda data: data["samples"][0].update({"code": "x"}))
        code, stdout, stderr = _run_cli(["run", "--manifest", bad, "--freeze", _write_freeze()])
        self.assertNotEqual(code, 0)
        self.assertIn("invalid manifest", stderr)
        self.assertIn("$.samples[0].code", stderr)

    def test_unparseable_freeze_refuses(self):
        directory = tempfile.mkdtemp(prefix="runner-badfreeze-")
        path = os.path.join(directory, "freeze.json")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("{not json")
        code, _, stderr = _run_cli(["run", "--manifest", MANIFEST, "--freeze", path])
        self.assertNotEqual(code, 0)
        self.assertIn("not valid JSON", stderr)

    def test_freeze_without_commit_refuses(self):
        directory = tempfile.mkdtemp(prefix="runner-nocommit-")
        path = os.path.join(directory, "freeze.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump({"model": "fixture-model"}, handle)
        code, _, stderr = _run_cli(["run", "--manifest", MANIFEST, "--freeze", path])
        self.assertNotEqual(code, 0)
        self.assertIn("no 'commit' field", stderr)

    def test_missing_freeze_refuses(self):
        code, _, stderr = _run_cli(
            ["run", "--manifest", MANIFEST, "--freeze", "/nonexistent/freeze.json"]
        )
        self.assertNotEqual(code, 0)

    def test_bom_prefixed_freeze_file_loads(self):
        directory = tempfile.mkdtemp(prefix="runner-bomfreeze-")
        path = os.path.join(directory, "freeze.json")
        with open(path, "wb") as handle:
            handle.write(
                b"\xef\xbb\xbf" + json.dumps({"commit": "0" * 40}).encode("utf-8")
            )
        doc = runner.load_freeze(path)
        self.assertEqual(doc["commit"], "0" * 40)

    def test_deeply_nested_freeze_refuses_cleanly(self):
        # A freeze file nested past the interpreter recursion limit is
        # a clean refusal, never an unhandled RecursionError.
        directory = tempfile.mkdtemp(prefix="runner-deepfreeze-")
        path = os.path.join(directory, "freeze.json")
        body = ('{"a": ' * 30000) + "1" + ("}" * 30000)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(body)
        code, _, stderr = _run_cli(["run", "--manifest", MANIFEST, "--freeze", path])
        self.assertEqual(code, 2)
        self.assertIn("not valid JSON", stderr)

    def test_digit_limit_freeze_refuses_cleanly(self):
        # An integer beyond the interpreter digit limit raises a plain
        # ValueError; it must surface as a clean refusal. The limit is
        # pinned so the test holds even when the ambient limit is
        # raised or disabled.
        directory = tempfile.mkdtemp(prefix="runner-digitfreeze-")
        path = os.path.join(directory, "freeze.json")
        body = '{"commit": "' + ("0" * 40) + '", "n": ' + ("1" * 5000) + "}"
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(body)
        with _pinned_int_max_str_digits():
            with self.assertRaises(ValueError) as ctx:
                runner.load_freeze(path)
        self.assertIn("not valid JSON", str(ctx.exception))
        self.assertNotIsInstance(ctx.exception, RecursionError)

    def test_invalid_utf8_freeze_refuses_cleanly(self):
        directory = tempfile.mkdtemp(prefix="runner-badutf8-")
        path = os.path.join(directory, "freeze.json")
        with open(path, "wb") as handle:
            handle.write(b'\xff\xfe{"commit": "0000"}')
        code, _, stderr = _run_cli(["run", "--manifest", MANIFEST, "--freeze", path])
        self.assertEqual(code, 2)
        self.assertIn("not valid UTF-8", stderr)


class HostilePlanFieldTests(unittest.TestCase):
    """Hostile manifest fields cannot forge lines in the run plan."""

    def test_hostile_benchmark_id_and_freeze_ref_never_forge_lines(self):
        with open(MANIFEST, encoding="utf-8") as handle:
            manifest = json.load(handle)
        manifest["benchmark_id"] = "bad\n# forged heading\x00ctrl"
        manifest["freeze_ref"] = "ref\nfreeze\x1fctrl"
        plan = runner.build_run_plan(manifest, {"commit": "0" * 40})
        lines = plan.splitlines()
        self.assertEqual(len([l for l in lines if l.startswith("benchmark_id:")]), 1)
        self.assertEqual(len([l for l in lines if l.startswith("freeze_ref:")]), 1)
        # The forged heading never starts a line of its own.
        self.assertEqual(len([l for l in lines if l.startswith("#")]), 0)
        self.assertNotIn("\x00", plan)
        self.assertNotIn("\x1f", plan)
        self.assertNotIn("\r", plan)

    def test_hostile_freeze_commit_never_forges_lines(self):
        # The freeze commit passes the loader's non-empty-string check;
        # the plan must still sanitize it like benchmark_id/freeze_ref.
        with open(MANIFEST, encoding="utf-8") as handle:
            manifest = json.load(handle)
        plan = runner.build_run_plan(
            manifest, {"commit": "abc\n# forged heading\x00ctrl"}
        )
        lines = plan.splitlines()
        self.assertEqual(len([l for l in lines if l.startswith("freeze commit:")]), 1)
        # The forged heading never starts a line of its own.
        self.assertEqual(len([l for l in lines if l.startswith("#")]), 0)
        self.assertNotIn("\x00", plan)
        self.assertNotIn("\r", plan)

    def test_hostile_system_names_never_forge_lines(self):
        # System names are interpolated into the run plan; the plan
        # builder must not trust manifest validation (which restricts
        # names today) and sanitizes each name like the other plan
        # fields. Tested via direct plan construction.
        with open(MANIFEST, encoding="utf-8") as handle:
            manifest = json.load(handle)
        manifest["systems"] = [
            "evil\n# forged heading",
            "bad\x00|id\x1fctrl",
            "veriforge",
        ]
        plan = runner.build_run_plan(manifest, {"commit": "0" * 40})
        lines = plan.splitlines()
        self.assertEqual(len([l for l in lines if l.startswith("systems:")]), 1)
        # The forged heading never starts a line of its own.
        self.assertEqual(len([l for l in lines if l.startswith("#")]), 0)
        self.assertNotIn("\x00", plan)
        self.assertNotIn("\x1f", plan)
        self.assertNotIn("\r", plan)
        # The sanitized names stay visible on the single systems line
        # (control characters become spaces, like the other fields).
        systems_line = [l for l in lines if l.startswith("systems:")][0]
        self.assertIn("evil # forged heading", systems_line)
        self.assertIn("bad |id ctrl", systems_line)
        self.assertIn("veriforge", systems_line)

    def test_normal_ids_render_unchanged(self):
        with open(MANIFEST, encoding="utf-8") as handle:
            manifest = json.load(handle)
        plan = runner.build_run_plan(manifest, {"commit": "0" * 40})
        self.assertIn(f"benchmark_id: {manifest['benchmark_id']}", plan)

    def test_lone_surrogates_never_crash_the_plan_writer(self):
        # A lone surrogate in a plan field cannot be encoded as UTF-8;
        # the plan must carry it as a space (like any control
        # character) so printing or writing the plan never raises.
        with open(MANIFEST, encoding="utf-8") as handle:
            manifest = json.load(handle)
        manifest["benchmark_id"] = "bench\ud800mark"
        plan = runner.build_run_plan(manifest, {"commit": "0" * 40})
        self.assertNotIn("\ud800", plan)
        self.assertIn("bench mark", plan)
        plan.encode("utf-8")


class ManifestSnapshotTests(unittest.TestCase):
    """The manifest is loaded once; invalid shapes get the clean error."""

    def _write_manifest(self, payload) -> str:
        directory = tempfile.mkdtemp(prefix="runner-snapshot-")
        path = os.path.join(directory, "manifest.json")
        with open(path, "w", encoding="utf-8") as handle:
            if isinstance(payload, str):
                handle.write(payload)
            else:
                json.dump(payload, handle)
        return path

    def test_invalid_shape_manifest_raises_clean_valueerror(self):
        # A manifest whose parsed shape is invalid (for example because
        # the file changed between a validation read and a plan read in
        # the old flow) must produce the promised validation error, not
        # a TypeError or AttributeError from the plan builder.
        for bad in ([1, 2, 3], "just a string", {"version": 1, "samples": "nope"}):
            path = self._write_manifest(bad)
            with self.assertRaises(ValueError) as ctx:
                runner.prepare_run(path, _write_freeze())
            self.assertIn("invalid manifest", str(ctx.exception))
            self.assertNotIsInstance(ctx.exception, TypeError)

    def test_unparseable_manifest_raises_clean_valueerror(self):
        path = self._write_manifest("{broken")
        with self.assertRaises(ValueError) as ctx:
            runner.prepare_run(path, _write_freeze())
        self.assertIn("invalid manifest", str(ctx.exception))
        self.assertIn("not valid JSON", str(ctx.exception))

    def test_valid_manifest_loads_and_plans_from_one_object(self):
        manifest, freeze, plan = runner.prepare_run(MANIFEST, _write_freeze())
        self.assertIn("total planned calls: 12", plan)
        self.assertEqual(len(manifest["samples"]), 4)


BANK_TOTALS = {"bug": 9807, "security": 11936, "outcome": 47, "hard_negative": 5}


class FakeAnalyzeAdapter:
    """Deterministic fixture adapter keyed by (mode, case_id)."""

    def __init__(self, responses, fail_modes=()):
        self.responses = responses
        self.fail_modes = set(fail_modes)
        self.calls = []

    def analyze(self, job):
        if "bug_bank_hints" not in job:
            raise AssertionError("daily benchmark runs bank ON only; got a job without hints")
        mode = "on"
        case_id = job["job_id"].split("-on-", 1)[1]
        self.calls.append((mode, case_id))
        if mode in self.fail_modes:
            return {"ok": False, "error": "fixture failure", "findings": None, "latency_ms": 5.0}
        findings = self.responses.get(mode, {}).get(case_id, [])
        return {"ok": True, "findings": findings, "latency_ms": 100.0 + len(findings), "error": None}


class FakeHintProvider:
    def __init__(self, hints_by_case=None, ok=True, error=None):
        self.hints_by_case = hints_by_case or {}
        self.ok = ok
        self.error = error

    def hints_for_batch(self, requests):
        if not self.ok:
            return {"ok": False, "error": self.error or "hint retrieval failed", "cases": {}}
        cases = {}
        for request in requests:
            hints = self.hints_by_case.get(request["case_id"], [])
            cases[request["case_id"]] = {
                "hints": hints,
                "hint_count": len(hints),
                "source": "fixture",
                "fallback_reason": "",
                "retrieval_ms": 1.0,
                "entries": [],
                "error": None,
            }
        return {"ok": True, "error": None, "cases": cases, "bank": {"bug_total": 1}}


def _summary(caught, trap_fp, trap_mt, findings):
    return {
        "recall": {
            "caught": caught,
            "total": 12,
            "rate": round(caught / 12, 4),
            "label": f"{caught}/12",
            "missed": [],
            "errored": 0,
        },
        "trap_fp_strict": {
            "false_positives": trap_fp,
            "clean": 10 - trap_fp,
            "errored": 0,
            "total": 10,
            "label": f"{trap_fp}/10",
        },
        "trap_fp_mechanism_targeted": {
            "false_positives": trap_mt,
            "total": 10,
            "label": f"{trap_mt}/10",
        },
        "total_findings": findings,
    }


class DailyBenchmarkTests(unittest.TestCase):
    def _make_sample(self):
        root = tempfile.mkdtemp(prefix="daily-sample-")
        cases = [
            {
                "id": "b1",
                "class": "buggy",
                "kind": "bug",
                "language": "go",
                "expected_mechanism": "missing ownership check",
                "scoring": {
                    "file": "pkg/a.go",
                    "line_ranges": [[10, 12]],
                    "mechanism_regex": r"(?i)missing\s+ownership\s+check",
                },
            },
            {
                "id": "b2",
                "class": "buggy",
                "kind": "security",
                "language": "python",
                "expected_mechanism": "unverified email login",
                "scoring": {
                    "file": "svc/b.py",
                    "line_ranges": [[5, 6]],
                    "mechanism_regex": r"(?i)unverified\s+email",
                },
            },
            {
                "id": "t1",
                "class": "trap",
                "kind": "trap",
                "language": "go",
                "scoring": {"mode": "trap", "caught_rule": "any finding is a trap false positive"},
            },
        ]
        paths = {"b1": "pkg/a.go", "b2": "svc/b.py", "t1": "pkg/a.go"}
        manifest = {
            "version": 1,
            "benchmark_id": "daily-fixture",
            "freeze_ref": "fixtures/freeze-example.json",
            "systems": ["veriforge"],
            "samples": [
                {
                    "sample_id": case["id"],
                    "language": case["language"],
                    "kind": case["kind"],
                    "source_type": "public",
                    "content_ref": f"cases/{case['id']}",
                }
                for case in cases
            ],
        }
        with open(os.path.join(root, "manifest.json"), "w", encoding="utf-8") as handle:
            json.dump(manifest, handle)
        with open(os.path.join(root, "cases.json"), "w", encoding="utf-8") as handle:
            json.dump({"cases": cases}, handle)
        for case in cases:
            case_dir = os.path.join(root, "cases", case["id"])
            os.makedirs(case_dir)
            with open(os.path.join(case_dir, "content.txt"), "w", encoding="utf-8") as handle:
                handle.write(f"content for {case['id']}\n")
            with open(os.path.join(case_dir, "path.txt"), "w", encoding="utf-8") as handle:
                handle.write(paths[case["id"]] + "\n")
        return root

    def _run(self, sample_dir, results_dir, adapter, hints=None, **kwargs):
        defaults = dict(
            sample_dir=sample_dir,
            results_dir=results_dir,
            date="2026-12-21",
            commit="a" * 40,
            analyze_adapter=adapter,
            hint_provider=hints or FakeHintProvider(),
            bank_totals=BANK_TOTALS,
            config_label="fixture",
            taxonomy_map={"b2": "retrieval_hint_not_selected"},
        )
        defaults.update(kwargs)
        return daily.run_daily(**defaults)

    def test_score_case_rules_and_trap_mechanism_targeting(self):
        sample = daily.load_sample(self._make_sample())
        cases = sample["cases_by_id"]
        hit = {"ok": True, "findings": [{"file": "x/pkg/a.go", "line": 11, "title": "Missing ownership check", "evidence": "e"}]}
        self.assertEqual(daily.score_case(cases["b1"], "pkg/a.go", hit, None)["outcome"], "caught")
        wrong_line = {"ok": True, "findings": [{"file": "pkg/a.go", "line": 30, "title": "missing ownership check", "evidence": ""}]}
        self.assertEqual(daily.score_case(cases["b1"], "pkg/a.go", wrong_line, None)["outcome"], "missed")
        wrong_regex = {"ok": True, "findings": [{"file": "pkg/a.go", "line": 11, "title": "unrelated", "evidence": ""}]}
        self.assertEqual(daily.score_case(cases["b1"], "pkg/a.go", wrong_regex, None)["outcome"], "missed")
        wrong_file = {"ok": True, "findings": [{"file": "pkg/other.go", "line": 11, "title": "missing ownership check", "evidence": ""}]}
        self.assertEqual(daily.score_case(cases["b1"], "pkg/a.go", wrong_file, None)["outcome"], "missed")
        errored = {"ok": False, "error": "boom", "findings": None}
        self.assertEqual(daily.score_case(cases["b1"], "pkg/a.go", errored, None)["outcome"], "errored")

        # Trap: strict FP is any finding; mechanism-targeted is a finding on the
        # trap's mechanism region (twin line ranges from the same frozen file).
        self.assertEqual(
            daily.score_case(cases["t1"], "pkg/a.go", {"ok": True, "findings": []}, [[10, 12]])["outcome"],
            "clean",
        )
        off_mechanism = {"ok": True, "findings": [{"file": "pkg/a.go", "line": 2, "title": "x", "evidence": ""}]}
        row = daily.score_case(cases["t1"], "pkg/a.go", off_mechanism, [[10, 12]])
        self.assertEqual(row["outcome"], "false_positive")
        self.assertFalse(row["mechanism_targeted"])
        on_mechanism = {"ok": True, "findings": [{"file": "pkg/a.go", "line": 11, "title": "x", "evidence": ""}]}
        row = daily.score_case(cases["t1"], "pkg/a.go", on_mechanism, [[10, 12]])
        self.assertEqual(row["outcome"], "false_positive")
        self.assertTrue(row["mechanism_targeted"])

    def test_taxonomy_counts_one_primary_class_per_miss(self):
        rows = [
            {"case_id": "b1", "class": "buggy", "outcome": "missed"},
            {"case_id": "b2", "class": "buggy", "outcome": "missed"},
            {"case_id": "b3", "class": "buggy", "outcome": "caught"},
            {"case_id": "t1", "class": "trap", "outcome": "clean"},
        ]
        taxonomy = daily.compute_taxonomy(
            rows,
            {
                "b1": "category_bank_gap",
                "b2": {"class": "other", "note": "prompt regression explained"},
            },
        )
        self.assertTrue(taxonomy["complete"])
        self.assertEqual(taxonomy["total_misses"], 2)
        self.assertEqual(taxonomy["classified"], 2)
        self.assertEqual(taxonomy["counts"]["category_bank_gap"], 1)
        self.assertEqual(taxonomy["counts"]["other"], 1)
        self.assertEqual(sum(taxonomy["counts"].values()), 2)
        self.assertEqual(set(taxonomy["counts"]), set(daily.TAXONOMY_CLASSES))

        missing = daily.compute_taxonomy(rows, {"b1": "category_bank_gap"})
        self.assertFalse(missing["complete"])
        self.assertEqual(missing["missing"], ["b2"])
        self.assertEqual(sum(missing["counts"].values()), 1)

        other_without_note = daily.compute_taxonomy(
            rows, {"b1": "category_bank_gap", "b2": "other"}
        )
        self.assertFalse(other_without_note["complete"])
        self.assertIn("b2", other_without_note["missing"])
        self.assertTrue(any("explanation" in problem for problem in other_without_note["problems"]))

        unknown = daily.compute_taxonomy(
            rows, {"b1": "not_a_class", "b2": "category_bank_gap"}
        )
        self.assertFalse(unknown["complete"])
        self.assertEqual(unknown["missing"], ["b1"])

    def test_delta_vs_previous_dated_bank_on_result(self):
        freeze = {
            "bank_totals": dict(BANK_TOTALS),
            "sample_benchmark_id": "miss-audit-21dec",
            "sample_manifest_sha256": "a" * 64,
            "sample_cases_sha256": "b" * 64,
        }
        summaries = {"on": _summary(11, 1, 1, 30)}
        adjudications = {"on": {"status": "adjudicated", "precision": 0.75, "tp": 6, "fp": 2}}
        empty_dir = tempfile.mkdtemp(prefix="daily-delta-empty-")
        first = daily.compute_delta(freeze, summaries, empty_dir, "2026-12-21", adjudications)
        self.assertEqual(first["comparison"], "no_previous_result")
        self.assertEqual(first["modes"], {"on": None})
        self.assertEqual(first["bank_totals"], {key: None for key in daily.BANK_KEYS})
        self.assertEqual(first["historical"]["recall"], "8/12")

        prev_date = "2026-12-20"
        previous_freeze = {
            "commit": "1" * 40,
            "bank_totals": {"bug": 9500, "security": 11000, "outcome": 47, "hard_negative": 5},
            "sample_manifest_sha256": "a" * 64,
            "sample_cases_sha256": "b" * 64,
        }
        previous_on = {
            "summary": _summary(10, 2, 0, 35),
            "adjudicated_precision": {"status": "adjudicated", "precision": 0.6, "tp": 6, "fp": 4},
        }
        legacy_dir = tempfile.mkdtemp(prefix="daily-delta-legacy-")
        os.makedirs(os.path.join(legacy_dir, prev_date))
        legacy_previous = {
            "status": "complete",
            "date": prev_date,
            "freeze": previous_freeze,
            "modes": {"off": {"summary": _summary(9, 3, 1, 40)}, "on": previous_on},
        }
        with open(os.path.join(legacy_dir, prev_date, "results.json"), "w", encoding="utf-8") as handle:
            json.dump(legacy_previous, handle)
        delta = daily.compute_delta(freeze, summaries, legacy_dir, "2026-12-21", adjudications)
        self.assertEqual(delta["comparison"], "previous_dated_run")
        self.assertEqual(delta["previous_date"], prev_date)
        self.assertEqual(sorted(delta["modes"].keys()), ["on"])
        on_delta = delta["modes"]["on"]
        self.assertEqual(on_delta["recall_caught"], 1)
        self.assertEqual(on_delta["trap_fp_strict"], -1)
        self.assertEqual(on_delta["trap_fp_mechanism_targeted"], 1)
        self.assertEqual(on_delta["total_findings"], -5)
        self.assertEqual(on_delta["precision"], 0.15)
        self.assertEqual(on_delta["precision_tp"], 0)
        self.assertEqual(on_delta["precision_fp"], -2)
        self.assertEqual(delta["bank_totals"]["bug"], 9807 - 9500)
        self.assertEqual(delta["bank_totals"]["security"], 11936 - 11000)

        # Newer results carry only the bank-ON mode; reading them yields the same delta.
        new_dir = tempfile.mkdtemp(prefix="daily-delta-new-")
        os.makedirs(os.path.join(new_dir, prev_date))
        new_previous = {
            "status": "complete",
            "date": prev_date,
            "freeze": previous_freeze,
            "modes": {"on": previous_on},
        }
        with open(os.path.join(new_dir, prev_date, "results.json"), "w", encoding="utf-8") as handle:
            json.dump(new_previous, handle)
        delta_new = daily.compute_delta(freeze, summaries, new_dir, "2026-12-21", adjudications)
        self.assertEqual(delta_new["modes"], delta["modes"])

        mismatch_dir = tempfile.mkdtemp(prefix="daily-delta-mismatch-")
        os.makedirs(os.path.join(mismatch_dir, prev_date))
        mismatch_previous = dict(new_previous, freeze=dict(previous_freeze, sample_cases_sha256="c" * 64))
        with open(os.path.join(mismatch_dir, prev_date, "results.json"), "w", encoding="utf-8") as handle:
            json.dump(mismatch_previous, handle)
        mismatch = daily.compute_delta(freeze, summaries, mismatch_dir, "2026-12-21", adjudications)
        self.assertEqual(mismatch["comparison"], "incompatible_sample")
        self.assertEqual(mismatch["modes"], {"on": None})

    def test_finalize_accepts_legacy_two_mode_artifact_and_publishes_bank_on_only(self):
        sample_dir = self._make_sample()
        results_dir = tempfile.mkdtemp(prefix="daily-legacy-")
        publish_dir = tempfile.mkdtemp(prefix="daily-legacy-pub-")
        responses = {
            "on": {
                "b1": [{"file": "pkg/a.go", "line": 11, "title": "missing ownership check", "evidence": "e"}],
                "b2": [{"file": "svc/b.py", "line": 5, "title": "unverified email login", "evidence": "e"}],
                "t1": [],
            }
        }
        adapter = FakeAnalyzeAdapter(responses)
        outcome = self._run(sample_dir, results_dir, adapter, publish_dir=publish_dir)
        self.assertTrue(outcome["published"])
        artifact = outcome["artifact"]
        artifact["modes"]["off"] = json.loads(json.dumps(artifact["modes"]["on"]))
        legacy_results = tempfile.mkdtemp(prefix="daily-legacy-out-")
        legacy_publish = tempfile.mkdtemp(prefix="daily-legacy-out-pub-")
        finalized = daily.finalize_run(
            artifact,
            taxonomy_map={},
            results_dir=legacy_results,
            publish_dir=legacy_publish,
        )
        self.assertEqual(sorted(finalized["result"]["modes"].keys()), ["on"])
        self.assertEqual(sorted(finalized["result"]["delta"]["modes"].keys()), ["on"])
        with open(os.path.join(legacy_publish, "2026-12-21.json"), encoding="utf-8") as handle:
            aggregate = json.load(handle)
        self.assertEqual(sorted(aggregate["modes"].keys()), ["on"])

    def test_daily_run_publishes_complete_result_and_is_idempotent(self):
        sample_dir = self._make_sample()
        results_dir = tempfile.mkdtemp(prefix="daily-results-")
        publish_dir = tempfile.mkdtemp(prefix="daily-publish-")
        responses = {
            "on": {
                "b1": [{"file": "pkg/a.go", "line": 11, "title": "missing ownership check", "evidence": "e"}],
                "b2": [{"file": "svc/b.py", "line": 5, "title": "unverified email login", "evidence": "e"}],
                "t1": [],
            },
        }
        hints = FakeHintProvider({"b1": [{"class": "a"}], "b2": [], "t1": [{"class": "b"}, {"class": "c"}]})
        adapter = FakeAnalyzeAdapter(responses)
        outcome = self._run(sample_dir, results_dir, adapter, hints=hints, publish_dir=publish_dir)
        self.assertTrue(outcome["published"])
        self.assertEqual(outcome["publish_status"], "published")
        results_path = os.path.join(results_dir, "2026-12-21", "results.json")
        report_path = os.path.join(results_dir, "2026-12-21", "report.md")
        publish_path = os.path.join(publish_dir, "2026-12-21.json")
        for path in (results_path, report_path, publish_path):
            self.assertTrue(os.path.isfile(path), path)
        with open(results_path, encoding="utf-8") as handle:
            result = json.load(handle)
        self.assertEqual(result["status"], "complete")
        self.assertEqual(result["freeze"]["commit"], "a" * 40)
        self.assertEqual(result["freeze"]["bank_totals"], BANK_TOTALS)
        self.assertEqual(result["freeze"]["sample_count"], 3)
        self.assertEqual(sorted(result["modes"].keys()), ["on"])
        self.assertEqual(sorted(result["delta"]["modes"].keys()), ["on"])
        self.assertIsNone(result["delta"]["modes"]["on"])
        self.assertEqual(result["delta"]["comparison"], "no_previous_result")
        on = result["modes"]["on"]["summary"]
        self.assertEqual(on["recall"]["label"], "2/2")
        self.assertEqual(on["trap_fp_mechanism_targeted"]["label"], "0/1")
        self.assertEqual(result["modes"]["on"]["hint_stats"]["total_hints"], 3)
        self.assertEqual(result["modes"]["on"]["hint_stats"]["cases_with_hints"], 2)
        self.assertEqual(result["modes"]["on"]["taxonomy"]["total_misses"], 0)
        on_rows = {row["case_id"]: row for row in result["modes"]["on"]["per_case"]}
        self.assertEqual(on_rows["t1"]["hint_count"], 2)
        self.assertEqual(adapter.calls, [("on", "b1"), ("on", "b2"), ("on", "t1")])
        with open(report_path, encoding="utf-8") as handle:
            report = handle.read()
        self.assertIn("Daily benchmark report", report)
        self.assertIn("2/2", report)
        self.assertIn("bank ON", report)
        self.assertNotIn("OFF", report)
        with open(publish_path, encoding="utf-8") as handle:
            aggregate = json.load(handle)
        aggregate_text = json.dumps(aggregate)
        self.assertEqual(sorted(aggregate["modes"].keys()), ["on"])
        self.assertTrue(aggregate["modes"]["on"]["hints"])
        for mode_public in aggregate["modes"].values():
            self.assertNotIn("per_case", mode_public)
            self.assertNotIn("hint_count_per_case", json.dumps(mode_public))
        self.assertNotIn("content for b1", aggregate_text)
        self.assertEqual(aggregate["modes"]["on"]["recall"]["label"], "2/2")

        calls_before = len(adapter.calls)
        with self.assertRaises(daily.DailyConflictError):
            self._run(sample_dir, results_dir, adapter, hints=hints, publish_dir=publish_dir)
        self.assertEqual(len(adapter.calls), calls_before)

        outcome2 = self._run(
            sample_dir, results_dir, adapter, hints=hints, publish_dir=publish_dir, replace_same_date=True
        )
        self.assertTrue(outcome2["published"])
        self.assertGreater(len(adapter.calls), calls_before)

    def test_fail_closed_partial_failure_and_incomplete_taxonomy(self):
        sample_dir = self._make_sample()
        results_dir = tempfile.mkdtemp(prefix="daily-fail-")
        publish_dir = tempfile.mkdtemp(prefix="daily-fail-pub-")
        good = FakeAnalyzeAdapter({"on": {"b1": [], "b2": [], "t1": []}})
        full_taxonomy = {"b1": "category_bank_gap", "b2": "retrieval_hint_not_selected"}
        outcome = self._run(
            sample_dir, results_dir, good, publish_dir=publish_dir, taxonomy_map=full_taxonomy
        )
        self.assertTrue(outcome["published"])
        results_path = os.path.join(results_dir, "2026-12-21", "results.json")
        report_path = os.path.join(results_dir, "2026-12-21", "report.md")
        publish_path = os.path.join(publish_dir, "2026-12-21.json")
        with open(results_path, "rb") as handle:
            before_results = handle.read()
        with open(report_path, "rb") as handle:
            before_report = handle.read()
        with open(publish_path, "rb") as handle:
            before_publish = handle.read()

        # A partial failure on the same date with replace requested must leave the
        # previously published result untouched.
        failing = FakeAnalyzeAdapter({"on": {"b1": [], "b2": [], "t1": []}}, fail_modes=("on",))
        outcome_fail = self._run(
            sample_dir, results_dir, failing, publish_dir=publish_dir, replace_same_date=True
        )
        self.assertFalse(outcome_fail["published"])
        self.assertEqual(outcome_fail["publish_status"], "incomplete_run")
        self.assertEqual(sorted(outcome_fail["errored"].keys()), ["on"])
        self.assertEqual(outcome_fail["errored"]["on"], ["b1", "b2", "t1"])
        with open(results_path, "rb") as handle:
            self.assertEqual(handle.read(), before_results)
        with open(report_path, "rb") as handle:
            self.assertEqual(handle.read(), before_report)
        with open(publish_path, "rb") as handle:
            self.assertEqual(handle.read(), before_publish)

        # A complete run with incomplete taxonomy is refused and publishes nothing.
        outcome_tax = self._run(
            sample_dir, results_dir, good, date="2026-12-22", taxonomy_map={}, publish_dir=publish_dir
        )
        self.assertFalse(outcome_tax["published"])
        self.assertEqual(outcome_tax["publish_status"], "refused")
        self.assertFalse(os.path.exists(os.path.join(results_dir, "2026-12-22", "results.json")))
        self.assertFalse(os.path.exists(os.path.join(publish_dir, "2026-12-22.json")))

        # Missing production hints leave ON errored (never faked) and publish nothing.
        unavailable = FakeHintProvider(ok=False, error="no production hints command")
        outcome_hints = self._run(
            sample_dir, results_dir, good, hints=unavailable, date="2026-12-23", publish_dir=publish_dir
        )
        self.assertFalse(outcome_hints["published"])
        self.assertEqual(outcome_hints["publish_status"], "incomplete_run")
        self.assertEqual(len(outcome_hints["errored"]["on"]), 3)
        self.assertFalse(os.path.exists(os.path.join(results_dir, "2026-12-23", "results.json")))
        on_records = outcome_hints["artifact"]["modes"]["on"]["records"]
        self.assertTrue(all("production hint retrieval unavailable" in r["error"] for r in on_records))

    def test_command_hint_provider_http_adapter_and_public_safety(self):
        tmp = tempfile.mkdtemp(prefix="daily-adapters-")
        script = os.path.join(tmp, "fake_hints.py")
        with open(script, "w", encoding="utf-8") as handle:
            handle.write(
                "import json, sys\n"
                "path = sys.argv[sys.argv.index('--input') + 1]\n"
                "req = json.load(open(path, encoding='utf-8'))\n"
                "cases = [{'case_id': c['case_id'], 'hint_count': 1, 'hints': [{'class': 'x'}],\n"
                "          'source': 'fixture', 'fallback_reason': '', 'retrieval_ms': 1,\n"
                "          'entries': [], 'error': None} for c in req['cases']]\n"
                "print(json.dumps({'ok': True, 'bank': {'bug_total': 1}, 'cases': cases}))\n"
            )
        provider = daily.CommandHintProvider([sys.executable, script], timeout=30)
        result = provider.hints_for_batch(
            [{"case_id": "b1", "mode": "review", "items": [{"path": "a.go", "content": "x"}]}]
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["cases"]["b1"]["hint_count"], 1)
        self.assertEqual(result["bank"]["bug_total"], 1)

        failing = daily.CommandHintProvider([sys.executable, "-c", "import sys; sys.exit(3)"], timeout=30)
        failed = failing.hints_for_batch(
            [{"case_id": "b1", "mode": "review", "items": [{"path": "a.go", "content": "x"}]}]
        )
        self.assertFalse(failed["ok"])
        self.assertIn("exited 3", failed["error"])

        unavailable = daily.UnavailableHintProvider("no command configured")
        self.assertFalse(unavailable.hints_for_batch([])["ok"])

        adapter = daily.HttpAnalyzeAdapter("http://127.0.0.1:1/v1/analyze", timeout=1.0)
        out = adapter.analyze({"job_id": "x", "contents": []})
        self.assertFalse(out["ok"])
        self.assertTrue(out["error"])

        with self.assertRaises(daily.DailyIncompleteError):
            daily.check_public_safe({"note": "ran with muse-ember-1.1"})
        with self.assertRaises(daily.DailyIncompleteError):
            daily.check_public_safe({"note": "earn a bounty"})
        with self.assertRaises(daily.DailyIncompleteError):
            daily.check_public_safe({"note": "/root/secret-path"})
        daily.check_public_safe({"note": "public aggregate ok"})

    def test_load_sample_resolves_content_ref_relative_to_sample_parent(self):
        root = self._make_sample()
        base = tempfile.mkdtemp(prefix="daily-sample-parent-")
        name = os.path.basename(root)
        moved = os.path.join(base, name)
        os.rename(root, moved)
        manifest_path = os.path.join(moved, "manifest.json")
        with open(manifest_path, "r", encoding="utf-8") as handle:
            manifest = json.load(handle)
        for sample in manifest["samples"]:
            sample["content_ref"] = f"{name}/{sample['content_ref']}"
        with open(manifest_path, "w", encoding="utf-8") as handle:
            json.dump(manifest, handle)
        loaded = daily.load_sample(moved)
        self.assertEqual(sorted(s["case_id"] for s in loaded["samples"]), ["b1", "b2", "t1"])
        self.assertEqual({s["case_id"]: s["path"] for s in loaded["samples"]}["b1"], "pkg/a.go")


if __name__ == "__main__":
    unittest.main()
