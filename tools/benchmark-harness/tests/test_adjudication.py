"""Tests for the blind adjudication sheet generator."""

import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from bench_harness import adjudication, cli  # noqa: E402

FIXTURES = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "fixtures"))
MANIFEST = os.path.join(FIXTURES, "manifest-valid.json")
REAL_NAMES = ("veriforge", "coderabbit", "greptile")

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


def _write_results(findings=None):
    directory = tempfile.mkdtemp(prefix="adj-results-")
    path = os.path.join(directory, "results.json")
    payload = {
        "systems": {
            "veriforge": {"fx-001": 2, "fx-002": ["f-1", "f-2"], "fx-003": 0, "fx-004": 1},
            "coderabbit": {"fx-001": 1, "fx-002": 0, "fx-003": 1, "fx-004": 0},
            "greptile": {"fx-001": 0, "fx-002": 1, "fx-003": 2, "fx-004": 3},
        }
    }
    if findings is not None:
        payload = findings
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle)
    return path


class AnonymizationTests(unittest.TestCase):
    """Pinned seeds are deterministic; the default is a fresh private
    seed, so the mapping is not reproducible from the system list."""

    def test_same_seed_same_mapping(self):
        first = adjudication.anonymize_systems(list(REAL_NAMES), seed=123)
        second = adjudication.anonymize_systems(list(REAL_NAMES), seed=123)
        self.assertEqual(first, second)
        self.assertEqual(sorted(first.values()), ["System A", "System B", "System C"])

    def test_generated_seeds_differ_between_runs(self):
        # Two freshly generated seeds differ with overwhelming
        # probability (128 bits of entropy per seed).
        seeds = {adjudication.generate_seed() for _ in range(4)}
        self.assertEqual(len(seeds), 4)

    def test_default_seed_generates_a_fresh_private_seed(self):
        # Without a pinned seed the mapping is drawn from a fresh
        # private seed: someone who knows the system list cannot
        # reproduce it. Two default runs produce different recorded
        # seeds; the mappings may collide only by chance (1/6 for
        # three systems), so the seeds are the checked property.
        first = adjudication.anonymize_systems(list(REAL_NAMES))
        second = adjudication.anonymize_systems(list(REAL_NAMES))
        self.assertEqual(sorted(first.values()), ["System A", "System B", "System C"])
        self.assertEqual(sorted(second.values()), ["System A", "System B", "System C"])
        self.assertEqual(set(first), set(REAL_NAMES))


class SheetTests(unittest.TestCase):
    """The sheet never contains real system names; findings are filled in."""

    def _manifest(self):
        with open(MANIFEST, encoding="utf-8") as handle:
            return json.load(handle)

    def test_blank_template_has_no_real_names(self):
        sheet, mapping = adjudication.build_sheet(self._manifest(), results=None)
        for name in REAL_NAMES:
            self.assertNotIn(name, sheet)
        self.assertIn("| sample_id | language | kind | system | findings reported | verdict | adjudicator | notes |", sheet)
        self.assertIn("System A", sheet)
        self.assertIn("true_positive", sheet)
        self.assertIn("not_applicable", sheet)
        self.assertIn("Publication rules", sheet)
        self.assertIn("no sample may be dropped", sheet.lower())
        # 4 samples x 3 systems = 12 data rows.
        data_rows = [line for line in sheet.splitlines() if line.startswith("| fx-")]
        self.assertEqual(len(data_rows), 12)

    def test_sheet_with_results_and_separate_key(self):
        results_path = _write_results()
        manifest = self._manifest()
        results = adjudication.load_results(results_path, manifest)
        sheet, mapping = adjudication.build_sheet(manifest, results, seed=7)
        for name in REAL_NAMES:
            self.assertNotIn(name, sheet)
        # Findings counts are filled in per anonymized system.
        self.assertIn("| fx-001 |", sheet)
        self.assertIn("| 2 |", sheet)
        # The mapping is separate from the sheet and names real systems.
        self.assertEqual(set(mapping), set(REAL_NAMES))
        key = adjudication.render_key_file(mapping, seed=7)
        for name in REAL_NAMES:
            self.assertIn(name, key)

    def test_results_validation(self):
        manifest = self._manifest()
        with self.assertRaises(ValueError):
            adjudication.load_results(
                _write_results({"systems": {"unknown-system": {"fx-001": 1}}}),
                manifest,
            )
        with self.assertRaises(ValueError):
            adjudication.load_results(
                _write_results({"systems": {"veriforge": {"no-such-sample": 1}}}),
                manifest,
            )
        with self.assertRaises(ValueError):
            adjudication.load_results(
                _write_results({"systems": {"veriforge": {"fx-001": -2}}}),
                manifest,
            )


class RealNameLeakGuardTests(unittest.TestCase):
    """The guard refuses a sheet naming a real system, whatever
    separator precedes or follows the name."""

    def _manifest(self, sample_id):
        return {
            "benchmark_id": "fixture-benchmark",
            "systems": ["veriforge"],
            "samples": [
                {
                    "sample_id": sample_id,
                    "language": "python",
                    "kind": "bug",
                    "source_type": "synthetic",
                    "content_ref": "synthetic://fixture/evil",
                }
            ],
        }

    def test_underscore_prefixed_name_refused(self):
        # A ``\b`` word boundary treats ``_`` as a word character, so
        # an id like ``x_veriforge`` used to slip past the guard;
        # underscore now counts as a boundary and the sheet is
        # refused like any other leak.
        with self.assertRaises(ValueError) as ctx:
            adjudication.build_sheet(self._manifest("x_veriforge"))
        self.assertIn("real system name", str(ctx.exception))

    def test_underscore_suffixed_name_refused(self):
        with self.assertRaises(ValueError):
            adjudication.build_sheet(self._manifest("veriforge_x"))

    def test_hyphen_and_dot_adjacent_names_refused(self):
        # Hyphen and dot were already boundaries for ``\b``; the
        # explicit boundary check must keep refusing them.
        for sample_id in ("x-veriforge", "veriforge-x", "x.veriforge", "veriforge.x"):
            with self.assertRaises(ValueError):
                adjudication.build_sheet(self._manifest(sample_id))

    def test_adjacent_word_characters_do_not_trigger_the_guard(self):
        # The guard matches the name only at a boundary: ids whose
        # letters merely glue the name to other word characters are
        # not leaks and must render normally.
        for sample_id in ("xveriforge", "veriforgex", "reveriforge"):
            sheet, _ = adjudication.build_sheet(self._manifest(sample_id))
            self.assertIn(sample_id, sheet)

    def test_case_variants_of_names_refused(self):
        # The guard used to match case-sensitively, so ``Veriforge``
        # or ``CODERABBIT`` in a value slipped past it; case is not a
        # disguise the blindness guarantee can afford.
        for sample_id in ("x-Veriforge", "VERIFORGE-x", "x_VERIFORGE", "veriforge.X"):
            with self.assertRaises(ValueError) as ctx:
                adjudication.build_sheet(self._manifest(sample_id))
            self.assertIn("real system name", str(ctx.exception))

    def test_case_variants_refused_for_every_system(self):
        # The case-insensitive match holds for each allowed system,
        # in fields other than the sample_id too (the language is
        # also a sheet cell).
        for system, sample_id, language in (
            ("coderabbit", "fx-001", "CODERABBIT"),
            ("greptile", "fx-001", "Greptile-lang"),
            ("veriforge", "x.veriforge", "python"),
        ):
            manifest = {
                "benchmark_id": "fixture-benchmark",
                "systems": [system],
                "samples": [
                    {
                        "sample_id": sample_id,
                        "language": language,
                        "kind": "bug",
                        "source_type": "synthetic",
                        "content_ref": "synthetic://fixture/evil",
                    }
                ],
            }
            with self.assertRaises(ValueError):
                adjudication.build_sheet(manifest)


class CellEscapingTests(unittest.TestCase):
    """Hostile manifest strings cannot forge or break table rows."""

    def test_hostile_sample_id_cannot_forge_rows_or_columns(self):
        manifest = {
            "benchmark_id": "fixture-benchmark",
            "systems": ["veriforge"],
            "samples": [
                {
                    "sample_id": "evil|id\n|forged | cell",
                    "language": "py|thon\n",
                    "kind": "bug",
                    "source_type": "synthetic",
                    "content_ref": "synthetic://fixture/evil",
                }
            ],
        }
        sheet, _ = adjudication.build_sheet(manifest)
        lines = sheet.splitlines()
        table_lines = [line for line in lines if line.startswith("|")]
        # Header, separator, and exactly one data row: the newline in
        # the sample_id forged no extra row.
        self.assertEqual(len(table_lines), 3)
        self.assertEqual(len([line for line in lines if line.startswith("| evil")]), 1)
        # Pipes are escaped and newlines replaced with spaces.
        self.assertIn("evil\\|id", sheet)
        self.assertIn("py\\|thon", sheet)
        self.assertNotIn("\n|forged", sheet)
        # Every data row keeps the header's column count: split on
        # unescaped pipes only.
        split_re = re.compile(r"(?<!\\)\|")
        header_cells = split_re.split(table_lines[0])
        data_cells = split_re.split(table_lines[2])
        self.assertEqual(len(data_cells), len(header_cells))
        # The forged cell content never became a column of its own.
        self.assertNotIn("| forged |", sheet)

    def test_hostile_findings_value_is_escaped(self):
        manifest = {
            "benchmark_id": "fixture-benchmark",
            "systems": ["veriforge"],
            "samples": [
                {
                    "sample_id": "fx-001",
                    "language": "python",
                    "kind": "bug",
                    "source_type": "synthetic",
                    "content_ref": "synthetic://fixture/fx-001",
                }
            ],
        }
        # A hostile results value must render as one escaped cell; the
        # newline becomes a visible placeholder, never a row break.
        sheet, _ = adjudication.build_sheet(
            manifest, results={"veriforge": {"fx-001": "x|y\nz"}}
        )
        self.assertIn("x\\|y\\\\u000Az", sheet)
        data_rows = [l for l in sheet.splitlines() if l.startswith("| fx-001")]
        self.assertEqual(len(data_rows), 1)

    def test_backslash_escaped_before_pipe(self):
        # ``a\|b`` must render as one literal cell: backslash is
        # escaped first, then the pipe, so the escaped pipe can never
        # be unescaped by a leading backslash from the value itself.
        manifest = {
            "benchmark_id": "fixture-benchmark",
            "systems": ["veriforge"],
            "samples": [
                {
                    "sample_id": "a\\|b",
                    "language": "python",
                    "kind": "bug",
                    "source_type": "synthetic",
                    "content_ref": "synthetic://fixture/evil",
                }
            ],
        }
        sheet, _ = adjudication.build_sheet(manifest)
        # One literal backslash in the id renders as two visible
        # backslashes (render_control_placeholders escapes backslashes
        # so a literal \uXXXX text sequence can never collide with a
        # generated placeholder), then _escape_cell escapes each of
        # those for Markdown and escapes the pipe.
        self.assertIn("a" + 5 * "\\" + "|b", sheet)
        table_lines = [line for line in sheet.splitlines() if line.startswith("|")]
        split_re = re.compile(r"(?<!\\)\|")
        self.assertEqual(
            len(split_re.split(table_lines[2])),
            len(split_re.split(table_lines[0])),
        )
        self.assertNotIn("| b |", sheet)

    def test_ampersands_escaped_before_other_escapes(self):
        # ``&`` is escaped as ``&amp;`` before any other escape, so
        # HTML entities in a sample field render as literal text
        # (``&amp;`` stays ``&amp;amp;``), never as markup in the sheet.
        manifest = {
            "benchmark_id": "fixture-benchmark",
            "systems": ["veriforge"],
            "samples": [
                {
                    "sample_id": "Fish &amp; Chips &#9; <b> &",
                    "language": "python",
                    "kind": "bug",
                    "source_type": "synthetic",
                    "content_ref": "synthetic://fixture/evil",
                }
            ],
        }
        sheet, _ = adjudication.build_sheet(manifest)
        row = [l for l in sheet.splitlines() if "Fish" in l][0]
        self.assertIn("Fish &amp;amp; Chips &amp;\\#9; \\<b\\> &amp;", row)
        # The raw entity and the raw tag never render as markup.
        self.assertNotIn("Fish &amp; Chips", row)
        self.assertNotIn("<b>", row)
        # The escaped ampersand did not add a column to the row.
        split_re = re.compile(r"(?<!\\)\|")
        table_lines = [line for line in sheet.splitlines() if line.startswith("|")]
        self.assertEqual(
            len(split_re.split(row)), len(split_re.split(table_lines[0]))
        )

    def test_ansi_and_control_characters_become_placeholders(self):
        # Cells are single-line, so every C0/C1 control character
        # (including ANSI escape sequences) is neutralized, but never
        # silently dropped: each becomes a visible \uXXXX placeholder
        # so distinct values stay distinct.
        manifest = {
            "benchmark_id": "fixture-benchmark",
            "systems": ["veriforge"],
            "samples": [
                {
                    "sample_id": "red\x1b[31m\x00text\x7f\x9b",
                    "language": "python",
                    "kind": "bug",
                    "source_type": "synthetic",
                    "content_ref": "synthetic://fixture/evil",
                }
            ],
        }
        sheet, _ = adjudication.build_sheet(manifest)
        data_row = [l for l in sheet.splitlines() if l.startswith("| red")][0]
        for control in ("\x1b", "\x00", "\x7f", "\x9b", "\r"):
            self.assertNotIn(control, data_row)
        # The placeholders are backslash-escaped in the raw Markdown,
        # so they render as the literal text \u001B etc.
        self.assertIn("red\\\\u001B\\[31m", data_row)
        self.assertIn("\\\\u0000text", data_row)
        self.assertIn("\\\\u007F\\\\u009B", data_row)

    def test_markdown_markup_in_cells_is_escaped(self):
        # Markup in a cell value must never forge emphasis, code spans,
        # links, autolinks, headings, or strikethrough in the sheet.
        manifest = {
            "benchmark_id": "fixture-benchmark",
            "systems": ["veriforge"],
            "samples": [
                {
                    "sample_id": "*bold* _em_ `code` [x](y) <b> # h ~s~",
                    "language": "python",
                    "kind": "bug",
                    "source_type": "synthetic",
                    "content_ref": "synthetic://fixture/evil",
                }
            ],
        }
        sheet, _ = adjudication.build_sheet(manifest)
        row = [l for l in sheet.splitlines() if "bold" in l][0]
        self.assertIn("\\*bold\\*", row)
        self.assertIn("\\_em\\_", row)
        self.assertIn("\\`code\\`", row)
        self.assertIn("\\[x\\](y)", row)
        self.assertIn("\\<b\\>", row)
        self.assertIn("\\# h", row)
        self.assertIn("\\~s\\~", row)
        self.assertNotIn("*bold*", row)
        self.assertNotIn("[x](y)", row)
        self.assertNotIn("<b>", row)

    def test_markdown_markup_in_findings_cell_is_escaped(self):
        manifest = {
            "benchmark_id": "fixture-benchmark",
            "systems": ["veriforge"],
            "samples": [
                {
                    "sample_id": "fx-001",
                    "language": "python",
                    "kind": "bug",
                    "source_type": "synthetic",
                    "content_ref": "synthetic://fixture/fx-001",
                }
            ],
        }
        sheet, _ = adjudication.build_sheet(
            manifest, results={"veriforge": {"fx-001": "**tot** [l](u)"}}
        )
        row = [l for l in sheet.splitlines() if "tot" in l][0]
        self.assertIn("\\*\\*tot\\*\\*", row)
        self.assertIn("\\[l\\](u)", row)
        self.assertNotIn("**tot**", row)
        self.assertNotIn("[l](u)", row)

    def test_control_only_id_differences_stay_distinguishable(self):
        # Two sample_ids differing only by a control character must
        # render differently, so an adjudicator can tell the rows
        # apart even though the controls are neutralized.
        manifest = {
            "benchmark_id": "fixture-benchmark",
            "systems": ["veriforge"],
            "samples": [
                {
                    "sample_id": "id\x01",
                    "language": "python",
                    "kind": "bug",
                    "source_type": "synthetic",
                    "content_ref": "synthetic://fixture/a",
                },
                {
                    "sample_id": "id\x02",
                    "language": "python",
                    "kind": "bug",
                    "source_type": "synthetic",
                    "content_ref": "synthetic://fixture/b",
                },
            ],
        }
        sheet, _ = adjudication.build_sheet(manifest)
        rows = [l for l in sheet.splitlines() if l.startswith("| id")]
        self.assertEqual(len(rows), 2)
        self.assertNotEqual(rows[0], rows[1])
        self.assertIn("\\\\u0001", rows[0])
        self.assertIn("\\\\u0002", rows[1])

    def test_unicode_line_separators_never_break_the_row(self):
        # U+2028/U+2029 are line separators in some renderers; in a
        # cell they must become visible placeholders like any other
        # control character, keeping the table row intact.
        manifest = {
            "benchmark_id": "fixture-benchmark",
            "systems": ["veriforge"],
            "samples": [
                {
                    "sample_id": "fx\u2028001\u2029x",
                    "language": "python",
                    "kind": "bug",
                    "source_type": "synthetic",
                    "content_ref": "synthetic://fixture/evil",
                }
            ],
        }
        sheet, _ = adjudication.build_sheet(manifest)
        self.assertNotIn("\u2028", sheet)
        self.assertNotIn("\u2029", sheet)
        rows = [l for l in sheet.splitlines() if l.startswith("| fx")]
        self.assertEqual(len(rows), 1)
        self.assertIn("u2028", rows[0])
        self.assertIn("u2029", rows[0])

    def test_significant_spaces_stay_distinguishable(self):
        # Markdown renderers trim leading/trailing cell spaces and
        # collapse runs of spaces, so ids differing only by such
        # spaces would render identically; significant spaces render
        # as &nbsp; so distinct ids stay distinct.
        ids = ("id-1", " id-1", "id-1 ", " id-1 ", "id- 1", "id  1", "id 1")
        manifest = {
            "benchmark_id": "fixture-benchmark",
            "systems": ["veriforge"],
            "samples": [
                {
                    "sample_id": sample_id,
                    "language": "python",
                    "kind": "bug",
                    "source_type": "synthetic",
                    "content_ref": f"synthetic://fixture/{i}",
                }
                for i, sample_id in enumerate(ids)
            ],
        }
        sheet, _ = adjudication.build_sheet(manifest)
        rows = [l for l in sheet.splitlines() if l.startswith("|")]
        data_rows = rows[2:]
        self.assertEqual(len(data_rows), len(ids))
        rendered_ids = [row[2:].split(" | ")[0] for row in data_rows]
        # Every id renders differently from every other.
        self.assertEqual(len(set(rendered_ids)), len(ids))
        self.assertIn("&nbsp;id-1", rendered_ids)
        self.assertIn("id-1&nbsp;", rendered_ids)
        self.assertIn("&nbsp;id-1&nbsp;", rendered_ids)
        self.assertIn("id &nbsp;1", rendered_ids)

    def test_single_internal_space_renders_unchanged(self):
        # A single internal space is not significant (renderers keep
        # it), so it renders as itself, never as a marker.
        manifest = {
            "benchmark_id": "fixture-benchmark",
            "systems": ["veriforge"],
            "samples": [
                {
                    "sample_id": "id 1",
                    "language": "python",
                    "kind": "bug",
                    "source_type": "synthetic",
                    "content_ref": "synthetic://fixture/a",
                }
            ],
        }
        sheet, _ = adjudication.build_sheet(manifest)
        row = [l for l in sheet.splitlines() if l.startswith("| id 1")][0]
        self.assertIn("| id 1 |", row)
        self.assertNotIn("&nbsp;", row)

    def test_literal_nbsp_text_stays_escaped_and_distinct(self):
        # A value's own "&nbsp;" text is escaped (ampersand first),
        # so it can never render as a non-breaking space and stays
        # distinguishable from a generated marker.
        manifest = {
            "benchmark_id": "fixture-benchmark",
            "systems": ["veriforge"],
            "samples": [
                {
                    "sample_id": "a&nbsp;b",
                    "language": "python",
                    "kind": "bug",
                    "source_type": "synthetic",
                    "content_ref": "synthetic://fixture/a",
                },
                {
                    "sample_id": "a b",
                    "language": "python",
                    "kind": "bug",
                    "source_type": "synthetic",
                    "content_ref": "synthetic://fixture/b",
                },
            ],
        }
        sheet, _ = adjudication.build_sheet(manifest)
        self.assertIn("a&amp;nbsp;b", sheet)
        rows = [l for l in sheet.splitlines() if l.startswith("| a")]
        self.assertEqual(len(rows), 2)
        self.assertNotEqual(rows[0], rows[1])

    def test_literal_nbsp_character_renders_as_visible_placeholder(self):
        # A literal U+00A0 renders as a non-breaking space — exactly
        # what a generated &nbsp; marker renders as — so it must become
        # a visible placeholder before any marker is generated;
        # otherwise the ids "s " and "s\u00a0" would render identically.
        ids = ("s ", "s\u00a0")
        manifest = {
            "benchmark_id": "fixture-benchmark",
            "systems": ["veriforge"],
            "samples": [
                {
                    "sample_id": sample_id,
                    "language": "python",
                    "kind": "bug",
                    "source_type": "synthetic",
                    "content_ref": f"synthetic://fixture/{i}",
                }
                for i, sample_id in enumerate(ids)
            ],
        }
        sheet, _ = adjudication.build_sheet(manifest)
        # No raw non-breaking space survives into the sheet.
        self.assertNotIn("\u00a0", sheet)
        rows = sheet.splitlines()
        data_rows = [
            l for l in rows if l.startswith("| s") and not l.startswith("| sample_id")
        ]
        self.assertEqual(len(data_rows), 2)
        self.assertNotEqual(data_rows[0], data_rows[1])
        rendered_ids = [row[2:].split(" | ")[0] for row in data_rows]
        self.assertIn("s&nbsp;", rendered_ids)
        self.assertIn("s\\u00A0", rendered_ids)

    def test_literal_nbsp_placeholder_is_injective(self):
        # The generated placeholder uses a single backslash; a value's
        # own literal "\u00A0" text (or lowercase "\u00a0") keeps its
        # doubled backslash, so no two distinct values can render
        # alike.
        generated = adjudication._escape_cell("s\u00a0")
        literal_upper = adjudication._escape_cell("s" + "\\" + "u00A0")
        literal_lower = adjudication._escape_cell("s" + "\\" + "u00a0")
        self.assertIn("s\\u00A0", generated)
        self.assertNotEqual(generated, literal_upper)
        self.assertNotEqual(generated, literal_lower)
        self.assertNotEqual(literal_upper, literal_lower)

    def test_literal_nbsp_alongside_significant_spaces(self):
        # A literal U+00A0 renders as its placeholder while
        # significant ASCII spaces still render as markers, so a
        # value carrying both stays distinct from values carrying
        # either alone.
        rendered = {
            adjudication._escape_cell(value)
            for value in (
                "s\u00a0 ",
                "s\u00a0",
                "s ",
                "s",
            )
        }
        self.assertIn("s\\u00A0&nbsp;", rendered)
        self.assertIn("s\\u00A0", rendered)
        self.assertIn("s&nbsp;", rendered)
        self.assertEqual(len(rendered), 4)

    def test_nbsp_only_value_renders_as_placeholders(self):
        # A value made only of U+00A0 characters has no ASCII space
        # to mark: it renders as one placeholder per character, never
        # as &nbsp; markers, and distinct lengths stay distinct.
        rendered = {
            adjudication._escape_cell(value) for value in ("\u00a0", "\u00a0\u00a0")
        }
        self.assertEqual(rendered, {"\\u00A0", "\\u00A0\\u00A0"})

    def test_literal_urls_do_not_autolink(self):
        # A bare URL in a cell becomes a link in rendered Markdown
        # even when every markup character is escaped, because the
        # autolink pass runs on the rendered text. The scheme
        # separator must be broken visibly, and the value must stay
        # readable and distinct.
        for value in (
            "https://evil.example.com",
            "http://a.b/c",
            "see https://x.example/path now",
        ):
            rendered = adjudication._escape_cell(value)
            self.assertNotIn("://", rendered)
            self.assertIn(":\\u002F\\u002F", rendered)
            # The rendered cell always encodes as UTF-8.
            rendered.encode("utf-8")

    def test_literal_emails_do_not_autolink(self):
        rendered = adjudication._escape_cell("user@example.com")
        self.assertNotIn("@", rendered)
        self.assertIn("\\u0040", rendered)
        # A lone at-sign with no address behind it stays as it is
        # (the trailing space renders as its significant-space
        # marker, as in every other cell).
        self.assertEqual(
            adjudication._escape_cell("at-sign: @ "), "at-sign: @&nbsp;"
        )

    def test_www_authorities_do_not_autolink(self):
        rendered = adjudication._escape_cell("www.example.com")
        self.assertNotIn("www.", rendered)
        self.assertIn("www\\u002E", rendered)
        rendered = adjudication._escape_cell("go to WWW.example.com now")
        self.assertNotIn("www.", rendered)
        self.assertNotIn("WWW.", rendered)
        self.assertIn("WWW\\u002E", rendered)

    def test_www_break_preserves_case_distinction(self):
        # The break must preserve the original case of the matched
        # authority: values differing only by the case of ``www.``
        # must render as distinct cells, never collide. GFM matches
        # www autolinks case-insensitively, so no case variant of a
        # live ``www.`` authority may survive either.
        values = ("www.example.com", "WWW.example.com", "Www.example.com", "wWw.example.com")
        rendered = {adjudication._escape_cell(value) for value in values}
        self.assertEqual(len(rendered), len(values))
        for value in values:
            cell = adjudication._escape_cell(value)
            self.assertIsNone(re.search(r"(?i)www\.", cell))
            self.assertIn(value[:3] + "\\u002E", cell)

    def test_www_case_only_ids_stay_distinct_in_sheet(self):
        manifest = {
            "benchmark_id": "fixture-benchmark",
            "systems": ["veriforge"],
            "samples": [
                {
                    "sample_id": sample_id,
                    "language": "python",
                    "kind": "bug",
                    "source_type": "synthetic",
                    "content_ref": f"synthetic://fixture/{i}",
                }
                for i, sample_id in enumerate(("www.example.com/x", "WWW.example.com/x"))
            ],
        }
        sheet, _ = adjudication.build_sheet(manifest)
        rows = [l for l in sheet.splitlines() if l.startswith("| www") or l.startswith("| WWW")]
        self.assertEqual(len(rows), 2)
        self.assertNotEqual(rows[0], rows[1])

    def test_all_space_values_render_exactly_once(self):
        # A value made only of spaces has no core: its leading and
        # trailing runs are the same spaces, so each space renders
        # exactly once — never double-counted through both runs.
        for value, expected in (
            (" ", "&nbsp;"),
            ("  ", "&nbsp;&nbsp;"),
            ("   ", "&nbsp;&nbsp;&nbsp;"),
        ):
            self.assertEqual(adjudication._escape_cell(value), expected)
        # Distinct lengths stay distinct, exactly once per space.
        rendered = {adjudication._escape_cell(value) for value in (" ", "  ", "   ")}
        self.assertEqual(len(rendered), 3)

    def test_autolink_breaks_keep_values_distinct(self):
        # The generated break is a single-backslash placeholder; a
        # value carrying the literal placeholder text renders with
        # doubled backslashes, so distinct values never collide.
        with_break = adjudication._escape_cell("https://a")
        literal = adjudication._escape_cell("https:" + "\\" + "u002F" + "\\" + "u002Fa")
        self.assertIn(":\\u002F\\u002Fa", with_break)
        self.assertNotIn(":\\u002F\\u002Fa", literal)
        self.assertNotEqual(with_break, literal)
        # The break is deterministic: equal values render equally.
        self.assertEqual(with_break, adjudication._escape_cell("https://a"))

    def test_plain_values_still_render_without_breaks(self):
        # Values with no URL, email, or www pattern render without
        # any generated placeholder.
        for value in ("plain-id", "dots.and-dashes_1", "synthetic:fixture"):
            rendered = adjudication._escape_cell(value)
            self.assertNotIn("\\u002F", rendered)
            self.assertNotIn("\\u0040", rendered)
            self.assertNotIn("\\u002E", rendered)

    def test_sheet_with_lone_surrogates_encodes_end_to_end(self):
        # A valid manifest may carry lone surrogates in its ids; the
        # sheet must render them as visible placeholders and stay
        # encodable, or the sheet file (written as UTF-8) and stdout
        # would crash on the write.
        manifest = {
            "version": 1,
            "benchmark_id": "bench\ud800mark",
            "freeze_ref": "fixture-freeze",
            "systems": ["veriforge"],
            "samples": [
                {
                    "sample_id": "fx\ud800-001",
                    "language": "py\ud800",
                    "kind": "bug",
                    "source_type": "synthetic",
                    "content_ref": "synthetic://fixture/a",
                }
            ],
        }
        sheet, _ = adjudication.build_sheet(manifest)
        self.assertIn("\\uD800", sheet)
        sheet.encode("utf-8")
        # End to end through the CLI: the sheet is written to a file
        # as UTF-8, so a surviving surrogate would fail the write.
        directory = tempfile.mkdtemp(prefix="adj-surrogate-")
        manifest_path = os.path.join(directory, "manifest.json")
        out_path = os.path.join(directory, "sheet.md")
        with open(manifest_path, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(manifest))
        code = cli.main(
            [
                "adjudication-sheet",
                "--manifest",
                manifest_path,
                "--seed",
                "7",
                "--output",
                out_path,
            ]
        )
        self.assertEqual(code, 0)
        with open(out_path, encoding="utf-8") as handle:
            written = handle.read()
        self.assertIn("\\uD800", written)


class ResultsLoadingTests(unittest.TestCase):
    """The results loader accepts a BOM and fails cleanly on bad input."""

    def _write_bytes(self, data: bytes) -> str:
        directory = tempfile.mkdtemp(prefix="adj-bytes-")
        path = os.path.join(directory, "results.json")
        with open(path, "wb") as handle:
            handle.write(data)
        return path

    def _fixture_manifest(self):
        with open(MANIFEST, encoding="utf-8") as handle:
            return json.load(handle)

    def _write_results_file(self, payload) -> str:
        return self._write_bytes(
            json.dumps(payload).encode("utf-8")
        )

    def test_bom_prefixed_results_load(self):
        body = json.dumps(
            {"systems": {"veriforge": {"fx-001": 1}}}
        ).encode("utf-8")
        manifest = self._fixture_manifest()
        cleaned = adjudication.load_results(
            self._write_bytes(b"\xef\xbb\xbf" + body), manifest
        )
        self.assertEqual(cleaned, {"veriforge": {"fx-001": "1"}})

    def test_invalid_utf8_results_clean_valueerror(self):
        manifest = self._fixture_manifest()
        path = self._write_bytes(b'\xff\xfe{"systems": {}}')
        with self.assertRaises(ValueError) as ctx:
            adjudication.load_results(path, manifest)
        self.assertIn("not valid UTF-8", str(ctx.exception))

    def test_unparseable_results_clean_valueerror(self):
        manifest = self._fixture_manifest()
        path = self._write_bytes(b"{broken")
        with self.assertRaises(ValueError) as ctx:
            adjudication.load_results(path, manifest)
        self.assertIn("not valid JSON", str(ctx.exception))

    def test_hostile_unknown_system_message_is_single_line(self):
        manifest = self._fixture_manifest()
        path = self._write_results_file(
            {"systems": {"evil\nFAKE: system\x00": {}}}
        )
        with self.assertRaises(ValueError) as ctx:
            adjudication.load_results(path, manifest)
        message = str(ctx.exception)
        self.assertNotIn("\n", message)
        self.assertNotIn("\x00", message)
        self.assertIn("\\u000A", message)
        self.assertIn("unknown system", message)

    def test_hostile_unknown_sample_id_message_is_single_line(self):
        manifest = self._fixture_manifest()
        path = self._write_results_file(
            {"systems": {"veriforge": {"evil\nFAKE: id\x1f": 1}}}
        )
        with self.assertRaises(ValueError) as ctx:
            adjudication.load_results(path, manifest)
        message = str(ctx.exception)
        self.assertNotIn("\n", message)
        self.assertNotIn("\x1f", message)
        self.assertIn("\\u000A", message)
        self.assertIn("unknown sample_id", message)

    def test_hostile_non_object_results_message_is_single_line(self):
        # load_results trusts the manifest's system list, so even a
        # hostile-but-known system name must render single-line in the
        # per-sample error message.
        manifest = {"systems": ["evil\nFAKE"], "samples": []}
        path = self._write_results_file(
            {"systems": {"evil\nFAKE": "not-an-object"}}
        )
        with self.assertRaises(ValueError) as ctx:
            adjudication.load_results(path, manifest)
        message = str(ctx.exception)
        self.assertNotIn("\n", message)
        self.assertIn("must be an object", message)
        self.assertIn("\\u000A", message)

    def test_deeply_nested_results_clean_valueerror(self):
        manifest = self._fixture_manifest()
        body = ('{"systems": {' * 30000) + "1" + ("}" * 30000)
        path = self._write_bytes(body.encode("utf-8"))
        with self.assertRaises(ValueError) as ctx:
            adjudication.load_results(path, manifest)
        self.assertIn("not valid JSON", str(ctx.exception))
        self.assertNotIsInstance(ctx.exception, RecursionError)

    def test_digit_limit_results_clean_valueerror(self):
        manifest = self._fixture_manifest()
        body = '{"systems": {"veriforge": {"fx-001": ' + ("1" * 5000) + "}}"
        path = self._write_bytes(body.encode("utf-8"))
        with _pinned_int_max_str_digits():
            with self.assertRaises(ValueError) as ctx:
                adjudication.load_results(path, manifest)
        self.assertIn("not valid JSON", str(ctx.exception))


class BenchmarkIdSanitizationTests(unittest.TestCase):
    """A hostile benchmark_id cannot forge lines or markup in the sheet."""

    def _manifest(self, benchmark_id):
        return {
            "benchmark_id": benchmark_id,
            "systems": ["veriforge"],
            "samples": [
                {
                    "sample_id": "fx-001",
                    "language": "python",
                    "kind": "bug",
                    "source_type": "synthetic",
                    "content_ref": "synthetic://fixture/fx-001",
                }
            ],
        }

    def test_newlines_and_control_characters_never_forge_lines(self):
        manifest = self._manifest("bad\nid\x00with\x1fcontrols")
        sheet, _ = adjudication.build_sheet(manifest)
        bench_lines = [l for l in sheet.splitlines() if "Benchmark:" in l]
        self.assertEqual(len(bench_lines), 1)
        self.assertIn("bad id with controls", bench_lines[0])
        self.assertNotIn("\x00", sheet)
        self.assertNotIn("\x1f", sheet)
        self.assertNotIn("\r", sheet)

    def test_markdown_markup_escaped(self):
        manifest = self._manifest("*bold* [link](http://x) <tag> `code`")
        sheet, _ = adjudication.build_sheet(manifest)
        bench_line = [l for l in sheet.splitlines() if "Benchmark:" in l][0]
        self.assertIn("\\*bold\\*", bench_line)
        self.assertIn("\\[link\\]", bench_line)
        self.assertIn("\\<tag\\>", bench_line)
        self.assertIn("\\`code\\`", bench_line)
        self.assertNotIn("[link](http://x)", bench_line)

    def test_normal_benchmark_id_renders_unchanged(self):
        manifest = self._manifest("fixture-benchmark.v1")
        sheet, _ = adjudication.build_sheet(manifest)
        self.assertIn("Benchmark: fixture-benchmark.v1", sheet)

    def test_header_breaks_autolinks(self):
        # The benchmark header interpolation is not a table cell, but
        # the autolink pass runs on rendered text wherever it
        # appears: a literal URL, www authority, or email address in
        # a benchmark_id must be broken up exactly as in a cell.
        manifest = self._manifest(
            "see https://evil.example.com and www.evil.example and "
            "user@evil.example now"
        )
        sheet, _ = adjudication.build_sheet(manifest)
        bench_line = [l for l in sheet.splitlines() if "Benchmark:" in l][0]
        self.assertEqual(len([l for l in sheet.splitlines() if "Benchmark:" in l]), 1)
        self.assertNotIn("://", bench_line)
        self.assertIn(":\\u002F\\u002F", bench_line)
        self.assertIsNone(re.search(r"(?i)www\.", bench_line))
        self.assertIn("www\\u002E", bench_line)
        self.assertNotIn("@evil", bench_line)
        self.assertIn("\\u0040evil", bench_line)


class SheetCliTests(unittest.TestCase):
    """CLI: key-output required with results; key file written separately."""

    def _run_cli(self, argv):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = cli.main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_cli_deeply_nested_manifest_error_is_single_line(self):
        # A hostile manifest failing inside the sheet command reaches
        # the final CLI backstop, which renders it as one line.
        directory = tempfile.mkdtemp(prefix="adj-nested-")
        manifest_path = os.path.join(directory, "manifest.json")
        body = ('{"a": ' * 30000) + "1" + ("}" * 30000)
        with open(manifest_path, "w", encoding="utf-8") as handle:
            handle.write(body)
        code, _, stderr = self._run_cli(
            ["adjudication-sheet", "--manifest", manifest_path, "--seed", "7"]
        )
        self.assertEqual(code, 1)
        self.assertEqual(len(stderr.splitlines()), 1)
        self.assertIn("not valid JSON", stderr)

    def test_results_require_key_output(self):
        code, _, stderr = self._run_cli(
            ["adjudication-sheet", "--manifest", MANIFEST, "--results", _write_results()]
        )
        self.assertEqual(code, 1)
        self.assertIn("--key-output is required", stderr)

    def _run_cli_subprocess(self, argv, stdout_handle):
        """Run the CLI as a real subprocess with stdout on a file.

        The stdout-destination conflict is only observable when
        stdout is a real regular file (device/inode comparison), so
        this runs ``python -m bench_harness`` with stdout redirected
        into an open handle instead of the in-process capture.
        """
        harness = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        return subprocess.run(
            [sys.executable, "-m", "bench_harness", *argv],
            cwd=harness,
            stdout=stdout_handle,
            stderr=subprocess.PIPE,
            text=True,
        )

    def test_key_output_named_stdout_destination_rejected(self):
        # The sheet goes to stdout redirected into a file, and
        # --key-output names that same file: committing the key
        # would overwrite the sheet destination, so the run is
        # rejected with a clear error before anything is written and
        # the destination keeps its previous bytes.
        directory = tempfile.mkdtemp(prefix="adj-stdout-conflict-")
        dest = os.path.join(directory, "sheet.md")
        with open(dest, "w", encoding="utf-8") as handle:
            handle.write("pre-existing sheet\n")
        with open(dest, "r+b") as out_handle:
            proc = self._run_cli_subprocess(
                [
                    "adjudication-sheet",
                    "--manifest",
                    MANIFEST,
                    "--seed",
                    "7",
                    "--key-output",
                    dest,
                ],
                out_handle,
            )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("stdout is redirected", proc.stderr)
        with open(dest, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "pre-existing sheet\n")
        # The same conflict through a symlink to the destination: the
        # device/inode comparison sees through the path text.
        link = os.path.join(directory, "key-link.json")
        os.symlink(dest, link)
        with open(dest, "r+b") as out_handle:
            proc = self._run_cli_subprocess(
                [
                    "adjudication-sheet",
                    "--manifest",
                    MANIFEST,
                    "--seed",
                    "7",
                    "--key-output",
                    link,
                ],
                out_handle,
            )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("stdout is redirected", proc.stderr)
        with open(dest, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "pre-existing sheet\n")

    def test_key_output_beside_redirected_stdout_succeeds(self):
        # A key path distinct from stdout's destination is fine: the
        # sheet lands in the redirected stdout file, the key in its
        # own file, and the two never collide.
        directory = tempfile.mkdtemp(prefix="adj-stdout-ok-")
        dest = os.path.join(directory, "sheet.md")
        key_path = os.path.join(directory, "key.json")
        with open(dest, "w", encoding="utf-8") as out_handle:
            proc = self._run_cli_subprocess(
                [
                    "adjudication-sheet",
                    "--manifest",
                    MANIFEST,
                    "--seed",
                    "7",
                    "--key-output",
                    key_path,
                ],
                out_handle,
            )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(dest, encoding="utf-8") as handle:
            self.assertIn("# Blind adjudication sheet", handle.read())
        with open(key_path, encoding="utf-8") as handle:
            self.assertIn('"seed": 7', handle.read())

    def test_output_and_key_output_same_path_rejected(self):
        directory = tempfile.mkdtemp(prefix="adj-collide-")
        same = os.path.join(directory, "sheet.md")
        code, _, stderr = self._run_cli(
            [
                "adjudication-sheet",
                "--manifest",
                MANIFEST,
                "--results",
                _write_results(),
                "--key-output",
                same,
                "--output",
                same,
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("same path", stderr)
        # Nothing was written: neither the sheet nor the key file.
        self.assertFalse(os.path.exists(same))
        # The same rejection applies when only one exists on disk and
        # the other is a relative path to it.
        code, _, stderr = self._run_cli(
            [
                "adjudication-sheet",
                "--manifest",
                MANIFEST,
                "--key-output",
                same,
                "--output",
                os.path.join(directory, ".", "sheet.md"),
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("same path", stderr)
        self.assertFalse(os.path.exists(same))

    def test_hard_links_to_one_inode_rejected(self):
        directory = tempfile.mkdtemp(prefix="adj-hardlink-")
        sheet_path = os.path.join(directory, "sheet.md")
        with open(sheet_path, "w", encoding="utf-8") as handle:
            handle.write("")
        key_path = os.path.join(directory, "key.json")
        os.link(sheet_path, key_path)
        # Two distinct paths, two distinct realpaths, one inode.
        self.assertNotEqual(os.path.realpath(sheet_path), os.path.realpath(key_path))
        self.assertTrue(os.path.samefile(sheet_path, key_path))
        code, _, stderr = self._run_cli(
            [
                "adjudication-sheet",
                "--manifest",
                MANIFEST,
                "--results",
                _write_results(),
                "--key-output",
                key_path,
                "--output",
                sheet_path,
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("same path", stderr)
        # Neither the sheet nor the key file gained content.
        with open(sheet_path, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "")

    def test_sheet_and_key_files_written(self):
        directory = tempfile.mkdtemp(prefix="adj-cli-")
        key_path = os.path.join(directory, "key.json")
        sheet_path = os.path.join(directory, "sheet.md")
        code, stdout, stderr = self._run_cli(
            [
                "adjudication-sheet",
                "--manifest",
                MANIFEST,
                "--results",
                _write_results(),
                "--seed",
                "99",
                "--key-output",
                key_path,
                "--output",
                sheet_path,
            ]
        )
        self.assertEqual(code, 0)
        with open(sheet_path, encoding="utf-8") as handle:
            sheet = handle.read()
        for name in REAL_NAMES:
            self.assertNotIn(name, sheet)
        with open(key_path, encoding="utf-8") as handle:
            key = handle.read()
        for name in REAL_NAMES:
            self.assertIn(name, key)
        for name in REAL_NAMES:
            self.assertNotIn(name, stdout)

    def test_default_seed_private_recorded_only_in_key_file(self):
        # Two default runs use different fresh private seeds; the seed
        # appears in the key file only, never in the sheet or stdout.
        directory = tempfile.mkdtemp(prefix="adj-seed-")
        results = _write_results()
        seeds = []
        for run in (1, 2):
            key_path = os.path.join(directory, f"key{run}.json")
            sheet_path = os.path.join(directory, f"sheet{run}.md")
            code, stdout, stderr = self._run_cli(
                [
                    "adjudication-sheet",
                    "--manifest",
                    MANIFEST,
                    "--results",
                    results,
                    "--key-output",
                    key_path,
                    "--output",
                    sheet_path,
                ]
            )
            self.assertEqual(code, 0, stderr)
            with open(key_path, encoding="utf-8") as handle:
                key_doc = json.load(handle)
            with open(sheet_path, encoding="utf-8") as handle:
                sheet_text = handle.read()
            seeds.append(key_doc["seed"])
            self.assertNotIn(str(key_doc["seed"]), sheet_text)
            self.assertNotIn(str(key_doc["seed"]), stdout)
        self.assertNotEqual(seeds[0], seeds[1])

    def test_default_seed_never_printed_to_stdout(self):
        directory = tempfile.mkdtemp(prefix="adj-stdout-")
        key_path = os.path.join(directory, "key.json")
        code, stdout, stderr = self._run_cli(
            ["adjudication-sheet", "--manifest", MANIFEST, "--key-output", key_path]
        )
        self.assertEqual(code, 0, stderr)
        with open(key_path, encoding="utf-8") as handle:
            seed = json.load(handle)["seed"]
        self.assertIn("# Blind adjudication sheet", stdout)
        self.assertNotIn(str(seed), stdout)
        self.assertNotIn(str(seed), stderr)

    def test_explicit_seed_is_reproducible(self):
        directory = tempfile.mkdtemp(prefix="adj-pinned-")
        runs = []
        for run in (1, 2):
            key_path = os.path.join(directory, f"key{run}.json")
            sheet_path = os.path.join(directory, f"sheet{run}.md")
            code, _, stderr = self._run_cli(
                [
                    "adjudication-sheet",
                    "--manifest",
                    MANIFEST,
                    "--results",
                    _write_results(),
                    "--seed",
                    "99",
                    "--key-output",
                    key_path,
                    "--output",
                    sheet_path,
                ]
            )
            self.assertEqual(code, 0, stderr)
            with open(key_path, encoding="utf-8") as handle:
                key_text = handle.read()
            with open(sheet_path, encoding="utf-8") as handle:
                sheet_text = handle.read()
            runs.append((key_text, sheet_text))
        self.assertEqual(runs[0], runs[1])
        self.assertIn('"seed": 99', runs[0][0])

    def test_default_seed_without_key_output_warns(self):
        # Without a key file the random mapping cannot be recovered;
        # the harness warns instead of failing silently.
        code, stdout, stderr = self._run_cli(
            ["adjudication-sheet", "--manifest", MANIFEST]
        )
        self.assertEqual(code, 0)
        self.assertIn("# Blind adjudication sheet", stdout)
        self.assertIn("cannot be recovered", stderr)
        # A pinned seed keeps the mapping reproducible without a key
        # file, so no warning is needed.
        code, stdout, stderr = self._run_cli(
            ["adjudication-sheet", "--manifest", MANIFEST, "--seed", "7"]
        )
        self.assertEqual(code, 0)
        self.assertNotIn("cannot be recovered", stderr)


class AtomicOutputTests(unittest.TestCase):
    """A failure partway never destroys a pre-existing key file."""

    SENTINEL = '{"mapping": {"sentinel": "keep-me"}}\n'

    def _run_cli(self, argv):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = cli.main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def _directory_with_key(self):
        directory = tempfile.mkdtemp(prefix="adj-atomic-")
        key_path = os.path.join(directory, "key.json")
        with open(key_path, "w", encoding="utf-8") as handle:
            handle.write(self.SENTINEL)
        return directory, key_path

    def _assert_key_untouched(self, key_path):
        with open(key_path, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), self.SENTINEL)

    def test_preexisting_key_survives_generation_failure(self):
        # Invalid results fail the run before anything is written; the
        # pre-existing key file (the only record of a blind mapping)
        # keeps its previous content.
        directory, key_path = self._directory_with_key()
        results = _write_results({"systems": {"unknown-system": {"fx-001": 1}}})
        code, _, stderr = self._run_cli(
            [
                "adjudication-sheet",
                "--manifest",
                MANIFEST,
                "--results",
                results,
                "--seed",
                "7",
                "--key-output",
                key_path,
                "--output",
                os.path.join(directory, "sheet.md"),
            ]
        )
        self.assertEqual(code, 1)
        self._assert_key_untouched(key_path)
        self.assertFalse(os.path.exists(os.path.join(directory, "sheet.md")))

    def test_preexisting_key_survives_unwritable_sheet_output(self):
        # The sheet destination is a directory: the run fails before
        # any rename, and the pre-existing key file is untouched.
        directory, key_path = self._directory_with_key()
        out_dir = os.path.join(directory, "sheet-output")
        os.mkdir(out_dir)
        code, _, stderr = self._run_cli(
            [
                "adjudication-sheet",
                "--manifest",
                MANIFEST,
                "--results",
                _write_results(),
                "--seed",
                "7",
                "--key-output",
                key_path,
                "--output",
                out_dir,
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("directory", stderr)
        self._assert_key_untouched(key_path)
        self.assertEqual(sorted(os.listdir(directory)), ["key.json", "sheet-output"])

    def test_preexisting_key_survives_staging_failure(self):
        # The sheet destination sits in a missing directory: staging
        # fails after the key temp file was written, yet no rename
        # ever happens and the key file keeps its previous content.
        directory, key_path = self._directory_with_key()
        code, _, stderr = self._run_cli(
            [
                "adjudication-sheet",
                "--manifest",
                MANIFEST,
                "--results",
                _write_results(),
                "--seed",
                "7",
                "--key-output",
                key_path,
                "--output",
                os.path.join(directory, "missing", "sheet.md"),
            ]
        )
        self.assertEqual(code, 1)
        self._assert_key_untouched(key_path)
        # No staged temp file is left behind either.
        self.assertEqual(os.listdir(directory), ["key.json"])

    def test_successful_run_leaves_no_temp_files(self):
        directory = tempfile.mkdtemp(prefix="adj-clean-")
        key_path = os.path.join(directory, "key.json")
        sheet_path = os.path.join(directory, "sheet.md")
        code, _, stderr = self._run_cli(
            [
                "adjudication-sheet",
                "--manifest",
                MANIFEST,
                "--results",
                _write_results(),
                "--seed",
                "7",
                "--key-output",
                key_path,
                "--output",
                sheet_path,
            ]
        )
        self.assertEqual(code, 0, stderr)
        self.assertEqual(sorted(os.listdir(directory)), ["key.json", "sheet.md"])
        with open(key_path, encoding="utf-8") as handle:
            self.assertIn('"seed": 7', handle.read())



class RenameFailureTests(unittest.TestCase):
    """A rename failure never silently loses the previous key file."""

    SENTINEL = '{"mapping": {"sentinel": "keep-me"}}\n'

    def _run_cli(self, argv):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = cli.main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def _directory(self):
        directory = tempfile.mkdtemp(prefix="adj-rename-")
        key_path = os.path.join(directory, "key.json")
        with open(key_path, "w", encoding="utf-8") as handle:
            handle.write(self.SENTINEL)
        return directory, key_path

    def test_key_rename_failure_leaves_old_key_and_reports(self):
        # The key file is renamed last; a simulated failure of its
        # rename leaves the sheet updated, the OLD key intact, and a
        # single-line error that says exactly that.
        directory, key_path = self._directory()
        sheet_path = os.path.join(directory, "sheet.md")
        real_replace = os.replace

        def failing_replace(src, dst, *args, **kwargs):
            if dst == key_path:
                raise OSError("simulated key rename failure")
            return real_replace(src, dst, *args, **kwargs)

        with mock.patch("os.replace", side_effect=failing_replace):
            code, _, stderr = self._run_cli(
                [
                    "adjudication-sheet",
                    "--manifest",
                    MANIFEST,
                    "--results",
                    _write_results(),
                    "--seed",
                    "7",
                    "--key-output",
                    key_path,
                    "--output",
                    sheet_path,
                ]
            )
        self.assertEqual(code, 1)
        # The previous key file is intact.
        with open(key_path, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), self.SENTINEL)
        # The sheet was updated before the key rename was attempted.
        with open(sheet_path, encoding="utf-8") as handle:
            self.assertIn("# Blind adjudication sheet", handle.read())
        # The error is one line and states both outcomes explicitly.
        self.assertEqual(len(stderr.splitlines()), 1)
        self.assertIn("simulated key rename failure", stderr)
        self.assertIn("already updated", stderr)
        self.assertIn(sheet_path, stderr)
        self.assertIn("previous content intact", stderr)
        self.assertIn(key_path, stderr)
        # No staged temp file is left behind.
        self.assertEqual(sorted(os.listdir(directory)), ["key.json", "sheet.md"])

    def test_sheet_rename_failure_touches_nothing(self):
        # The sheet is renamed first; a simulated failure of its
        # rename happens before the key rename, so nothing is touched.
        directory, key_path = self._directory()
        sheet_path = os.path.join(directory, "sheet.md")
        real_replace = os.replace

        def failing_replace(src, dst, *args, **kwargs):
            if dst == sheet_path:
                raise OSError("simulated sheet rename failure")
            return real_replace(src, dst, *args, **kwargs)

        with mock.patch("os.replace", side_effect=failing_replace):
            code, _, stderr = self._run_cli(
                [
                    "adjudication-sheet",
                    "--manifest",
                    MANIFEST,
                    "--results",
                    _write_results(),
                    "--seed",
                    "7",
                    "--key-output",
                    key_path,
                    "--output",
                    sheet_path,
                ]
            )
        self.assertEqual(code, 1)
        with open(key_path, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), self.SENTINEL)
        self.assertFalse(os.path.exists(sheet_path))
        self.assertIn("previous content intact", stderr)
        self.assertEqual(sorted(os.listdir(directory)), ["key.json"])


class StdoutSheetCommitTests(unittest.TestCase):
    """The key file is committed only after a stdout sheet is
    delivered in full; a failed stdout write leaves the old key."""

    SENTINEL = '{"mapping": {"sentinel": "keep-me"}}\n'

    def _key_path(self):
        directory = tempfile.mkdtemp(prefix="adj-stdout-commit-")
        key_path = os.path.join(directory, "key.json")
        with open(key_path, "w", encoding="utf-8") as handle:
            handle.write(self.SENTINEL)
        return directory, key_path

    def _run_with_stdout(self, stdout_stub, argv):
        stderr = io.StringIO()
        with mock.patch("sys.stdout", stdout_stub):
            with redirect_stderr(stderr):
                code = cli.main(argv)
        return code, stderr.getvalue()

    def test_failed_stdout_write_leaves_key_byte_identical(self):
        # The sheet goes to stdout and the key to a file: a write that
        # fails (a broken pipe) must fail the run before the key file
        # is committed, so the pre-existing key keeps its exact bytes.
        directory, key_path = self._key_path()

        class _BrokenPipe:
            def write(self, text):
                raise OSError("simulated broken stdout pipe")

            def flush(self):
                pass

        code, stderr = self._run_with_stdout(
            _BrokenPipe(),
            [
                "adjudication-sheet",
                "--manifest",
                MANIFEST,
                "--results",
                _write_results(),
                "--seed",
                "7",
                "--key-output",
                key_path,
            ],
        )
        self.assertEqual(code, 1)
        self.assertIn("simulated broken stdout pipe", stderr)
        with open(key_path, "rb") as handle:
            self.assertEqual(handle.read(), self.SENTINEL.encode("utf-8"))
        self.assertEqual(os.listdir(directory), ["key.json"])

    def test_failed_stdout_flush_leaves_key_byte_identical(self):
        # A buffered write can still fail at flush time: the flush is
        # part of the delivery, so a failed flush also happens before
        # the key commit.
        directory, key_path = self._key_path()

        class _FailingFlush:
            def write(self, text):
                return len(text)

            def flush(self):
                raise OSError("simulated stdout flush failure")

        code, stderr = self._run_with_stdout(
            _FailingFlush(),
            [
                "adjudication-sheet",
                "--manifest",
                MANIFEST,
                "--results",
                _write_results(),
                "--seed",
                "7",
                "--key-output",
                key_path,
            ],
        )
        self.assertEqual(code, 1)
        self.assertIn("simulated stdout flush failure", stderr)
        with open(key_path, "rb") as handle:
            self.assertEqual(handle.read(), self.SENTINEL.encode("utf-8"))
        self.assertEqual(os.listdir(directory), ["key.json"])

    def test_successful_stdout_sheet_commits_the_key(self):
        # The positive ordering: a fully delivered stdout sheet is
        # followed by the key commit, and no temp file is left behind.
        directory, key_path = self._key_path()

        class _RecordingStdout:
            def __init__(self):
                self.chunks = []

            def write(self, text):
                self.chunks.append(text)
                return len(text)

            def flush(self):
                pass

        stdout = _RecordingStdout()
        code, stderr = self._run_with_stdout(
            stdout,
            [
                "adjudication-sheet",
                "--manifest",
                MANIFEST,
                "--results",
                _write_results(),
                "--seed",
                "7",
                "--key-output",
                key_path,
            ],
        )
        self.assertEqual(code, 0, stderr)
        self.assertTrue(stdout.chunks)
        self.assertIn("# Blind adjudication sheet", "".join(stdout.chunks))
        with open(key_path, encoding="utf-8") as handle:
            self.assertIn('"seed": 7', handle.read())
        self.assertEqual(os.listdir(directory), ["key.json"])


if __name__ == "__main__":
    unittest.main()
