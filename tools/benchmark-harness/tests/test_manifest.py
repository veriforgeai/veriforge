"""Tests for the hand-rolled manifest validator."""

import copy
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import contextmanager, redirect_stderr, redirect_stdout

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from bench_harness import cli, manifest  # noqa: E402

FIXTURES = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "fixtures"))

# The interpreter's default int-to-str digit limit; the digit-limit
# documents in these tests exceed it by construction.
_INT_MAX_STR_DIGITS = 4300


@contextmanager
def _pinned_int_max_str_digits(limit: int = _INT_MAX_STR_DIGITS):
    """Pin the interpreter's int-max-str-digits limit around a test.

    The digit-limit refusals pinned here rely on the default limit; an
    environment that raises or disables it (for example via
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


def _valid_manifest() -> dict:
    with open(os.path.join(FIXTURES, "manifest-valid.json"), encoding="utf-8") as handle:
        return json.load(handle)


class ValidManifestTests(unittest.TestCase):
    """The valid fixture passes, with counts, without opening content_refs."""

    def test_valid_fixture(self):
        result = manifest.validate_manifest_file(
            os.path.join(FIXTURES, "manifest-valid.json")
        )
        self.assertTrue(result.valid, result.errors)
        self.assertEqual(result.error_paths(), [])
        self.assertEqual(
            result.counts["language"], {"python": 2, "go": 1, "rust": 1}
        )
        self.assertEqual(result.counts["kind"], {"bug": 1, "security": 1, "trap": 1, "clean": 1})
        self.assertEqual(result.counts["source_type"], {"synthetic": 4})

    def test_content_ref_needs_no_real_file(self):
        # content_ref points nowhere; validation must succeed anyway.
        data = _valid_manifest()
        for sample in data["samples"]:
            sample["content_ref"] = "/nonexistent/path/xyz"
        result = manifest.validate_manifest(data)
        self.assertTrue(result.valid, result.errors)


class InvalidManifestTests(unittest.TestCase):
    """Each rule fails with the right JSON path."""

    def _assert_invalid(self, mutate, expected_path):
        data = _valid_manifest()
        mutate(data)
        result = manifest.validate_manifest(data)
        self.assertFalse(result.valid)
        self.assertIn(expected_path, result.error_paths())

    def test_duplicate_sample_id(self):
        def mutate(data):
            data["samples"][1]["sample_id"] = data["samples"][0]["sample_id"]

        self._assert_invalid(mutate, "$.samples[1].sample_id")

    def test_inline_code_key_rejected(self):
        def mutate(data):
            data["samples"][0]["code"] = "print('inlined')"

        self._assert_invalid(mutate, "$.samples[0].code")

    def test_inline_body_key_rejected(self):
        def mutate(data):
            data["samples"][2]["body"] = "inlined"

        self._assert_invalid(mutate, "$.samples[2].body")

    def test_unknown_sample_key(self):
        self._assert_invalid(
            lambda data: data["samples"][0].update({"whatever": 1}),
            "$.samples[0].whatever",
        )

    def test_unknown_top_level_key(self):
        self._assert_invalid(
            lambda data: data.update({"extra": True}), "$.extra"
        )

    def test_bad_kind(self):
        self._assert_invalid(
            lambda data: data["samples"][0].update({"kind": "smell"}),
            "$.samples[0].kind",
        )

    def test_bad_source_type(self):
        self._assert_invalid(
            lambda data: data["samples"][0].update({"source_type": "scraped"}),
            "$.samples[0].source_type",
        )

    def test_duplicate_system(self):
        def mutate(data):
            data["systems"] = ["veriforge", "veriforge"]

        self._assert_invalid(mutate, "$.systems[1]")

    def test_unknown_system(self):
        self._assert_invalid(
            lambda data: data.update({"systems": ["veriforge", "someone_else"]}),
            "$.systems[1]",
        )

    def test_wrong_version(self):
        result = manifest.validate_manifest({"version": 2})
        self.assertFalse(result.valid)
        self.assertIn("$.version", result.error_paths())

    def test_missing_top_level_field(self):
        data = _valid_manifest()
        del data["freeze_ref"]
        result = manifest.validate_manifest(data)
        self.assertFalse(result.valid)
        self.assertIn("$.freeze_ref", result.error_paths())

    def test_unparseable_file_is_invalid_not_crash(self):
        import tempfile

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False
        ) as handle:
            handle.write("{broken")
            path = handle.name
        try:
            result = manifest.validate_manifest_file(path)
        finally:
            os.unlink(path)
        self.assertFalse(result.valid)

    def test_bom_prefixed_manifest_is_valid(self):
        import tempfile

        with open(
            os.path.join(FIXTURES, "manifest-valid.json"), "rb"
        ) as handle:
            raw = handle.read()
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as handle:
            handle.write(b"\xef\xbb\xbf" + raw)
            path = handle.name
        try:
            result = manifest.validate_manifest_file(path)
        finally:
            os.unlink(path)
        self.assertTrue(result.valid, result.errors)

    def test_invalid_utf8_manifest_is_invalid_not_crash(self):
        import tempfile

        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as handle:
            handle.write(b'\xff\xfe{"version": 1}')
            path = handle.name
        try:
            result = manifest.validate_manifest_file(path)
        finally:
            os.unlink(path)
        self.assertFalse(result.valid)
        self.assertIn("not valid UTF-8", result.errors[0]["message"])

    def test_validator_does_not_mutate_input(self):
        data = _valid_manifest()
        snapshot = copy.deepcopy(data)
        manifest.validate_manifest(data)
        self.assertEqual(data, snapshot)


class ErrorPathSanitizationTests(unittest.TestCase):
    """Raw JSON keys never forge lines in printed error paths."""

    def test_top_level_key_controls_become_placeholders(self):
        data = _valid_manifest()
        data["evil\nkey\x00"] = 1
        result = manifest.validate_manifest(data)
        self.assertFalse(result.valid)
        error = [e for e in result.errors if "unknown top-level" in e["message"]][0]
        self.assertEqual(error["path"], "$.evil\\u000Akey\\u0000")
        # Every error path stays single-line, so a hostile key can
        # never forge log lines when the path is printed.
        for e in result.errors:
            self.assertNotIn("\n", e["path"])
            self.assertNotIn("\x00", e["path"])

    def test_sample_key_line_separators_become_placeholders(self):
        data = _valid_manifest()
        data["samples"][0]["bad\u2028key"] = 1
        result = manifest.validate_manifest(data)
        self.assertFalse(result.valid)
        error = [e for e in result.errors if "unknown sample field" in e["message"]][0]
        self.assertEqual(error["path"], "$.samples[0].bad\\u2028key")
        self.assertNotIn("\u2028", error["path"])
        self.assertNotIn("\u2029", error["path"])

    def test_normal_keys_render_unchanged(self):
        data = _valid_manifest()
        data["extra"] = 1
        result = manifest.validate_manifest(data)
        error = [e for e in result.errors if "unknown top-level" in e["message"]][0]
        self.assertEqual(error["path"], "$.extra")


class PlaceholderInjectivityTests(unittest.TestCase):
    """A literal backslash can never collide with a generated placeholder."""

    def test_literal_backslash_u_text_vs_real_control(self):
        # An id containing the literal text \u0001 must render
        # differently from an id containing a real U+0001, so two
        # distinct ids can never be confused after rendering.
        literal = manifest.render_control_placeholders("id" + "\\u0001" + "text")
        real = manifest.render_control_placeholders("id\x01text")
        self.assertEqual(real, "id\\u0001text")
        self.assertEqual(literal, "id" + 2 * "\\" + "u0001text")
        self.assertNotEqual(literal, real)

    def test_mapping_stays_injective(self):
        values = [
            "plain",
            "x\u0001y",
            "x\x01y",
            "back\\slash",
            "back\\\\slash",
            "a\rb\nc",
            "a\r\nb",
            "u2028:\u2028x",
        ]
        rendered = {manifest.render_control_placeholders(v) for v in values}
        self.assertEqual(len(rendered), len(set(values)))
        # Every rendered form is single-line.
        for value in values:
            rendered_value = manifest.render_control_placeholders(value)
            self.assertNotIn("\n", rendered_value)
            self.assertNotIn("\r", rendered_value)

    def test_plain_values_render_unchanged(self):
        for value in ("", "plain-id", "with spaces", "dots.and/slashes"):
            self.assertEqual(manifest.render_control_placeholders(value), value)


def _write_temp_bytes(data: bytes) -> str:
    directory = tempfile.mkdtemp(prefix="manifest-loader-")
    path = os.path.join(directory, "manifest.json")
    with open(path, "wb") as handle:
        handle.write(data)
    return path


class HostileDocumentLoaderTests(unittest.TestCase):
    """Whole-file loaders convert hostile JSON to clean errors."""

    DEPTH = 30000

    def test_deeply_nested_document_raises_clean_valueerror(self):
        # A document nested past the interpreter recursion limit is a
        # clean ValueError, never an unhandled RecursionError.
        doc = ('{"a": ' * self.DEPTH) + "1" + ("}" * self.DEPTH)
        path = _write_temp_bytes(doc.encode("utf-8"))
        with self.assertRaises(ValueError) as ctx:
            manifest.load_manifest_document(path)
        self.assertIn("not valid JSON", str(ctx.exception))
        self.assertNotIsInstance(ctx.exception, RecursionError)

    def test_deeply_nested_document_is_invalid_not_crash(self):
        doc = ('{"a": ' * self.DEPTH) + "1" + ("}" * self.DEPTH)
        path = _write_temp_bytes(doc.encode("utf-8"))
        result = manifest.validate_manifest_file(path)
        self.assertFalse(result.valid)
        self.assertIn("not valid JSON", result.errors[0]["message"])
        self.assertNotIn("\n", result.errors[0]["message"])

    def test_digit_limit_integer_raises_clean_valueerror(self):
        # An integer beyond the interpreter digit limit raises a plain
        # ValueError (not a JSONDecodeError); it must surface as a
        # clean invalid-JSON error, never a crash.
        doc = '{"version": ' + ("1" * 5000) + "}"
        path = _write_temp_bytes(doc.encode("utf-8"))
        with _pinned_int_max_str_digits():
            with self.assertRaises(ValueError) as ctx:
                manifest.load_manifest_document(path)
        self.assertIn("not valid JSON", str(ctx.exception))

    def test_digit_limit_integer_is_invalid_not_crash(self):
        doc = '{"version": ' + ("1" * 5000) + "}"
        path = _write_temp_bytes(doc.encode("utf-8"))
        with _pinned_int_max_str_digits():
            result = manifest.validate_manifest_file(path)
        self.assertFalse(result.valid)
        self.assertIn("not valid JSON", result.errors[0]["message"])


class HostileErrorMessageTests(unittest.TestCase):
    """User-controlled values in error messages are single-line."""

    def test_duplicate_sample_id_message_is_single_line(self):
        data = _valid_manifest()
        hostile_id = "evil\nFAKE: id\x00"
        data["samples"][0]["sample_id"] = hostile_id
        data["samples"][1]["sample_id"] = hostile_id
        result = manifest.validate_manifest(data)
        self.assertFalse(result.valid)
        messages = [e["message"] for e in result.errors if "duplicate" in e["message"]]
        self.assertTrue(messages)
        for message in messages:
            self.assertNotIn("\n", message)
            self.assertNotIn("\x00", message)
            self.assertIn("\\u000A", message)

    def test_cli_count_lines_sanitize_hostile_language_keys(self):
        # Language values are free-form manifest strings; a hostile
        # language must not forge a stdout line via the count output.
        data = _valid_manifest()
        data["samples"][0]["language"] = "evil\nFAKE: pwned"
        directory = tempfile.mkdtemp(prefix="manifest-counts-")
        path = os.path.join(directory, "manifest.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(data, handle)
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = cli.main(["validate-manifest", "--manifest", path])
        self.assertEqual(code, 0)
        out = stdout.getvalue()
        self.assertNotIn("\nFAKE", out)
        counts_lines = [l for l in out.splitlines() if l.startswith("count by language")]
        self.assertEqual(len(counts_lines), 1)
        self.assertIn("\\u000A", counts_lines[0])
        self.assertIn("FAKE", counts_lines[0])

    def test_cli_manifest_path_never_forges_output_lines(self):
        # The manifest path is caller-supplied; a newline in it must
        # not forge a status line on stdout.
        directory = tempfile.mkdtemp(prefix="manifest-path-")
        path = os.path.join(directory, "evil\nFAKE: valid.json")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("{broken")
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = cli.main(["validate-manifest", "--manifest", path])
        self.assertEqual(code, 2)
        outline = stdout.getvalue()
        status_line = outline.splitlines()[0]
        # The newline in the path became a visible placeholder, so the
        # FAKE text stays inside the single status line.
        self.assertNotIn("\nFAKE", outline)
        self.assertIn("\\u000A", status_line)
        self.assertIn("FAKE", status_line)

    def test_cli_error_output_is_single_line(self):
        # The final error backstop renders any exception message as
        # one line with visible placeholders.
        path = os.path.join(
            tempfile.mkdtemp(prefix="manifest-missing-"), "evil\nFAKE: secret.json"
        )
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = cli.main(["validate-manifest", "--manifest", path])
        self.assertEqual(code, 2)
        message = stderr.getvalue()
        # One line only, with the hostile path unable to forge lines.
        self.assertEqual(len(message.splitlines()), 1)
        self.assertIn("cannot read manifest", message)


class LoneSurrogateTests(unittest.TestCase):
    """Lone surrogates render as placeholders; output stays encodable.

    A JSON string may carry a lone surrogate (``"\\ud800"``), which no
    UTF-8 writer can encode: every sanitizer must neutralize it like a
    control character, or the value crashes the output writer later.
    """

    def test_sanitize_single_line_replaces_lone_surrogates(self):
        cleaned = manifest.sanitize_single_line("a\ud800b\udfffc")
        self.assertEqual(cleaned, "a b c")
        # The result always encodes as UTF-8.
        cleaned.encode("utf-8")

    def test_render_placeholders_for_lone_surrogates(self):
        rendered = manifest.render_control_placeholders("a\ud800b\udfffc")
        self.assertEqual(rendered, "a\\uD800b\\uDFFFc")
        rendered.encode("utf-8")

    def test_literal_backslash_u_text_vs_real_surrogate(self):
        # A literal ``\uD800`` text sequence must render differently
        # from a real lone surrogate, so distinct values stay
        # distinct and cannot collide with a generated placeholder.
        literal = manifest.render_control_placeholders("id" + "\\uD800" + "text")
        real = manifest.render_control_placeholders("id\ud800text")
        self.assertEqual(real, "id\\uD800text")
        self.assertEqual(literal, "id" + 2 * "\\" + "uD800text")
        self.assertNotEqual(literal, real)

    def test_surrogate_keys_render_as_placeholders_in_error_paths(self):
        data = _valid_manifest()
        data["evil\ud800key"] = 1
        result = manifest.validate_manifest(data)
        self.assertFalse(result.valid)
        error = [e for e in result.errors if "unknown top-level" in e["message"]][0]
        self.assertEqual(error["path"], "$.evil\\uD800key")
        # Every printed path stays encodable as UTF-8.
        for e in result.errors:
            e["path"].encode("utf-8")
            e["message"].encode("utf-8")

    def test_surrogate_manifest_validates_and_prints_end_to_end(self):
        # A manifest whose ids carry lone surrogates is valid; the
        # validate-manifest CLI run must print placeholder text that a
        # UTF-8 stdout (or file) can carry without raising.
        data = _valid_manifest()
        data["benchmark_id"] = "bench\ud800mark"
        data["samples"][0]["sample_id"] = "fx\ud800-001"
        data["samples"][0]["language"] = "py\ud800"
        path = _write_temp_bytes(json.dumps(data).encode("utf-8"))
        result = manifest.validate_manifest_file(path)
        self.assertTrue(result.valid, result.errors)
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = cli.main(["validate-manifest", "--manifest", path])
        self.assertEqual(code, 0)
        text = stdout.getvalue()
        self.assertEqual(stderr.getvalue(), "")
        self.assertIn("\\uD800", text)
        # The printed report always encodes as UTF-8.
        text.encode("utf-8")


if __name__ == "__main__":
    unittest.main()
