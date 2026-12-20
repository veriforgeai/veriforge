"""Tests for the held-out-safe runner scaffolding (CLI level)."""

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import contextmanager, redirect_stderr, redirect_stdout

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from bench_harness import cli, runner  # noqa: E402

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


if __name__ == "__main__":
    unittest.main()
