import unittest

from secret_postfinder import analyze_items, merge_secret_findings

PATH = "services/platform-go/adjudication_pipeline.go"

BUGGY = """package main

import "strings"

var secretTokenPattern = regexp.MustCompile(`token=[0-9a-f]+`)

func isSecretLine(line string) bool {
	return secretTokenPattern.MatchString(line)
}

func extractHunk(diff string, anchorIdx int) string {
	lines := strings.Split(diff, "\\n")
	var out []string
	for j := anchorIdx; j >= 0; j-- {
		if isSecretLine(lines[j]) {
			return ""
		}
		out = append(out, lines[j])
	}
	return strings.Join(out, "\\n")
}
"""

GUARDED = """package main

import "strings"

var secretTokenPattern = regexp.MustCompile(`token=[0-9a-f]+`)

func isSecretLine(line string) bool {
	return secretTokenPattern.MatchString(line)
}

func maskMultilineSecretText(text string) string {
	return text
}

func extractHunk(diff string, anchorIdx int) string {
	masked := strings.Split(maskMultilineSecretText(diff), "\\n")
	var out []string
	for j := anchorIdx; j >= 0; j-- {
		if isSecretLine(masked[j]) {
			return ""
		}
		out = append(out, masked[j])
	}
	return strings.Join(out, "\\n")
}
"""

CLEAN = """package main

func helper(x string) bool {
	return x == ""
}
"""


def line_of(source: str, needle: str) -> int:
    for index, line in enumerate(source.splitlines(), start=1):
        if needle in line:
            return index
    raise AssertionError(f"missing line: {needle}")


class SecretPostfinderTests(unittest.TestCase):
    def test_reports_single_line_anchor_screening_without_multiline_guard(self):
        findings, guarded = analyze_items([(PATH, BUGGY)])
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding["file"], PATH)
        self.assertEqual(finding["line"], line_of(BUGGY, "if isSecretLine(lines[j])"))
        self.assertEqual(finding["severity"], "high")
        self.assertEqual(finding["validated"], False)
        self.assertIn("secret", finding["title"].lower())
        self.assertIn("multiline", finding["title"].lower())
        self.assertEqual(guarded, {})

    def test_guarded_multiline_screening_yields_zero_findings(self):
        findings, guarded = analyze_items([(PATH, GUARDED)])
        self.assertEqual(findings, [])
        self.assertIn(PATH, guarded)
        call_line = line_of(GUARDED, "if isSecretLine(masked[j])")
        self.assertTrue(any(start <= call_line <= end for start, end in guarded[PATH]))

    def test_non_call_multiline_identifier_does_not_guard(self):
        source = BUGGY.replace(
            '\tlines := strings.Split(diff, "\\n")',
            '\tlines := strings.Split(diff, "\\n")\n\tmultilineMode := true\n\t_ = multilineMode',
        )
        findings, guarded = analyze_items([(PATH, source)])
        self.assertEqual(len(findings), 1)
        self.assertEqual(guarded, {})

    def test_full_multiline_argument_is_not_treated_as_single_line_screening(self):
        source = BUGGY.replace("if isSecretLine(lines[j])", "if isSecretLine(diff)")
        findings, guarded = analyze_items([(PATH, source)])
        self.assertEqual(findings, [])
        self.assertEqual(guarded, {})

    def test_range_loop_variable_is_single_line_screening(self):
        source = (
            "package main\n\nimport \"strings\"\n\n"
            "var secretTokenPattern = regexp.MustCompile(`token=[0-9a-f]+`)\n\n"
            "func isSecretLine(line string) bool {\n\treturn secretTokenPattern.MatchString(line)\n}\n\n"
            "func extractHunk(diff string, anchorIdx int) string {\n"
            "\tlines := strings.Split(diff, \"\\n\")\n\tvar out []string\n"
            "\tfor _, line := range lines {\n\t\tif isSecretLine(line) {\n\t\t\treturn \"\"\n\t\t}\n"
            "\t\tout = append(out, line)\n\t}\n"
            "\tfor j := anchorIdx; j >= 0; j-- {\n\t\tout = append(out, lines[j])\n\t}\n"
            "\treturn strings.Join(out, \"\\n\")\n}\n"
        )
        findings, _guarded = analyze_items([(PATH, source)])
        self.assertEqual(len(findings), 1)

    def test_concatenated_or_selector_arguments_are_not_single_line(self):
        for expression in ('"token=" + diff', "text.String()"):
            source = BUGGY.replace("if isSecretLine(lines[j])", f"if isSecretLine({expression})")
            findings, _guarded = analyze_items([(PATH, source)])
            self.assertEqual(findings, [], expression)

    def test_logging_multiline_call_does_not_count_as_guard(self):
        source = GUARDED.replace(
            '\tmasked := strings.Split(maskMultilineSecretText(diff), "\\n")',
            '\tlogMultilineContext(diff)\n\tmasked := strings.Split(diff, "\\n")',
        )
        findings, guarded = analyze_items([(PATH, source)])
        self.assertEqual(len(findings), 1)
        self.assertEqual(guarded, {})

    def test_ignored_or_misused_mask_result_does_not_count_as_guard(self):
        for statement in (
            "maskMultilineSecretText(diff)",
            "_ = maskMultilineSecretText(diff)",
            "maskedOnly := maskMultilineSecretText(diff)",
        ):
            source = GUARDED.replace(
                '\tmasked := strings.Split(maskMultilineSecretText(diff), "\\n")',
                f"\t{statement}\n\tmasked := strings.Split(diff, \"\\n\")",
            )
            findings, guarded = analyze_items([(PATH, source)])
            self.assertEqual(len(findings), 1, statement)
            self.assertEqual(guarded, {}, statement)

    def test_unrelated_go_source_is_clean(self):
        findings, guarded = analyze_items([(PATH, CLEAN)])
        self.assertEqual(findings, [])
        self.assertEqual(guarded, {})

    def test_evidence_never_contains_secret_literal(self):
        source = BUGGY.replace(
            "isSecretLine(lines[j])",
            'isSecretLine("token=abcdef0123456789abcdef0123456789")',
        )
        findings, _guarded = analyze_items([(PATH, source)])
        self.assertEqual(len(findings), 1)
        self.assertNotIn("abcdef0123456789abcdef0123456789", findings[0]["evidence"])
        self.assertIn("[REDACTED]", findings[0]["evidence"])

    def test_merge_adds_deterministic_finding_and_dedupes_same_claim(self):
        job = {"contents": [{"path": PATH, "content": BUGGY}]}
        line = line_of(BUGGY, "if isSecretLine(lines[j])")
        model_claim = {
            "severity": "medium",
            "file": PATH,
            "line": line + 1,
            "title": "Multi-line secret screening misses continuation lines",
            "evidence": "anchor",
            "validated": False,
        }
        unrelated = {
            "severity": "low",
            "file": PATH,
            "line": line + 40,
            "title": "Unused variable",
            "evidence": "x",
            "validated": False,
        }
        merged = merge_secret_findings(job, [model_claim, unrelated])
        titles = [item["title"] for item in merged]
        self.assertEqual(len(merged), 2)
        self.assertEqual(titles[0], model_claim["title"])
        self.assertEqual(titles[1], "Unused variable")

    def test_merge_drops_guarded_speculative_claim(self):
        job = {"contents": [{"path": PATH, "content": GUARDED}]}
        call_line = line_of(GUARDED, "if isSecretLine(masked[j])")
        claim = {
            "severity": "medium",
            "file": PATH,
            "line": call_line,
            "title": "Multiline secret screening is missing",
            "evidence": "masked lines are screened one at a time",
            "validated": False,
        }
        self.assertEqual(merge_secret_findings(job, [claim]), [])

    def test_merge_keeps_unrelated_secret_claim_in_guarded_range(self):
        job = {"contents": [{"path": PATH, "content": GUARDED}]}
        call_line = line_of(GUARDED, "if isSecretLine(masked[j])")
        claim = {
            "severity": "high",
            "file": PATH,
            "line": call_line,
            "title": "Hardcoded credential from previous line is exposed to the client",
            "evidence": "masked[j]",
            "validated": False,
        }
        self.assertEqual(merge_secret_findings(job, [claim]), [claim])

    def test_merge_ignores_malformed_jobs(self):
        self.assertEqual(merge_secret_findings({}, []), [])
        self.assertEqual(merge_secret_findings({"contents": "bad"}, []), [])

    def test_reassignment_to_multiline_clears_single_line_classification(self):
        source = BUGGY.replace(
            "\tlines := strings.Split(diff, \"\\n\")",
            "\tlines := strings.Split(diff, \"\\n\")\n"
            "\tcandidate := lines[anchorIdx]\n"
            "\tcandidate = strings.Join(lines, \"\\n\")",
        ).replace("if isSecretLine(lines[j])", "if isSecretLine(candidate)")
        findings, guarded = analyze_items([(PATH, source)])
        self.assertEqual(findings, [])
        self.assertEqual(guarded, {})

    def test_whole_input_check_guards_assembly(self):
        source = BUGGY.replace(
            "\tlines := strings.Split(diff, \"\\n\")",
            "\tif isSecretLine(diff) {\n\t\treturn \"\"\n\t}\n"
            "\tlines := strings.Split(diff, \"\\n\")",
        )
        findings, guarded = analyze_items([(PATH, source)])
        self.assertEqual(findings, [])
        self.assertIn(PATH, guarded)

    def test_log_only_masked_usage_does_not_guard(self):
        source = (
            "package main\n\nimport \"strings\"\n\n"
            "var secretTokenPattern = regexp.MustCompile(`token=[0-9a-f]+`)\n\n"
            "func isSecretLine(line string) bool {\n\treturn secretTokenPattern.MatchString(line)\n}\n\n"
            "func maskMultilineSecretText(text string) string {\n\treturn text\n}\n\n"
            "func extractHunk(diff string, anchorIdx int) string {\n"
            "\tmasked := maskMultilineSecretText(diff)\n"
            "\tlog.Printf(\"%s\", masked)\n"
            "\tlines := strings.Split(diff, \"\\n\")\n\tvar out []string\n"
            "\tfor j := anchorIdx; j >= 0; j-- {\n\t\tif isSecretLine(lines[j]) {\n\t\t\treturn \"\"\n\t\t}\n"
            "\t\tout = append(out, lines[j])\n\t}\n"
            "\treturn strings.Join(out, \"\\n\")\n}\n"
        )
        findings, guarded = analyze_items([(PATH, source)])
        self.assertEqual(len(findings), 1)
        self.assertEqual(guarded, {})

    def test_string_literal_masking_call_does_not_guard(self):
        source = BUGGY.replace(
            "\tlines := strings.Split(diff, \"\\n\")",
            "\tlabel := \"maskMultilineSecretText(diff)\"\n"
            "\t_ = label\n"
            "\tlines := strings.Split(diff, \"\\n\")",
        )
        findings, guarded = analyze_items([(PATH, source)])
        self.assertEqual(len(findings), 1)
        self.assertEqual(guarded, {})

    def test_joined_slice_is_whole_input_not_single_line(self):
        source = (
            "package main\n\nimport \"strings\"\n\n"
            "var secretTokenPattern = regexp.MustCompile(`token=[0-9a-f]+`)\n\n"
            "func isSecretLine(line string) bool {\n\treturn secretTokenPattern.MatchString(line)\n}\n\n"
            "func extractHunk(diff string, anchorIdx int) string {\n"
            "\tlines := strings.Split(diff, \"\\n\")\n\tvar out []string\n"
            "\tfor j := anchorIdx; j >= 0; j-- {\n"
            "\t\tchunk := strings.Join(lines[j:], \"\\n\")\n"
            "\t\tif isSecretLine(chunk) {\n\t\t\treturn \"\"\n\t\t}\n"
            "\t\tout = append(out, lines[j])\n\t}\n"
            "\treturn strings.Join(out, \"\\n\")\n}\n"
        )
        findings, guarded = analyze_items([(PATH, source)])
        self.assertEqual(findings, [])
        self.assertEqual(guarded, {})

    def test_whole_input_check_without_rejection_does_not_guard(self):
        source = (
            "package main\n\nimport \"strings\"\n\n"
            "var secretTokenPattern = regexp.MustCompile(`token=[0-9a-f]+`)\n\n"
            "func isSecretLine(line string) bool {\n\treturn secretTokenPattern.MatchString(line)\n}\n\n"
            "func extractHunk(diff string, anchorIdx int) string {\n"
            "\tif isSecretLine(diff) {\n\t\tlog.Print(\"observed\")\n\t}\n"
            "\tlines := strings.Split(diff, \"\\n\")\n\tvar out []string\n"
            "\tfor j := anchorIdx; j >= 0; j-- {\n\t\tif isSecretLine(lines[j]) {\n\t\t\treturn \"\"\n\t\t}\n"
            "\t\tout = append(out, lines[j])\n\t}\n"
            "\treturn strings.Join(out, \"\\n\")\n}\n"
        )
        findings, guarded = analyze_items([(PATH, source)])
        self.assertEqual(len(findings), 1)
        self.assertEqual(guarded, {})

    def test_discard_assignment_of_masked_value_does_not_guard(self):
        source = (
            "package main\n\nimport \"strings\"\n\n"
            "var secretTokenPattern = regexp.MustCompile(`token=[0-9a-f]+`)\n\n"
            "func isSecretLine(line string) bool {\n\treturn secretTokenPattern.MatchString(line)\n}\n\n"
            "func maskMultilineSecretText(text string) string {\n\treturn text\n}\n\n"
            "func extractHunk(diff string, anchorIdx int) string {\n"
            "\tmasked := maskMultilineSecretText(diff)\n"
            "\t_ = masked\n"
            "\tlines := strings.Split(diff, \"\\n\")\n\tvar out []string\n"
            "\tfor j := anchorIdx; j >= 0; j-- {\n\t\tif isSecretLine(lines[j]) {\n\t\t\treturn \"\"\n\t\t}\n"
            "\t\tout = append(out, lines[j])\n\t}\n"
            "\treturn strings.Join(out, \"\\n\")\n}\n"
        )
        findings, guarded = analyze_items([(PATH, source)])
        self.assertEqual(len(findings), 1)
        self.assertEqual(guarded, {})

    def test_whole_input_check_must_cover_split_source(self):
        source = (
            "package main\n\nimport \"strings\"\n\n"
            "var secretTokenPattern = regexp.MustCompile(`token=[0-9a-f]+`)\n\n"
            "func isSecretLine(line string) bool {\n\treturn secretTokenPattern.MatchString(line)\n}\n\n"
            "func extractHunk(meta string, diff string, anchorIdx int) string {\n"
            "\tif isSecretLine(meta) {\n\t\treturn \"\"\n\t}\n"
            "\tlines := strings.Split(diff, \"\\n\")\n\tvar out []string\n"
            "\tfor j := anchorIdx; j >= 0; j-- {\n\t\tif isSecretLine(lines[j]) {\n\t\t\treturn \"\"\n\t\t}\n"
            "\t\tout = append(out, lines[j])\n\t}\n"
            "\treturn strings.Join(out, \"\\n\")\n}\n"
        )
        findings, guarded = analyze_items([(PATH, source)])
        self.assertEqual(len(findings), 1)
        self.assertEqual(guarded, {})

    def test_string_literal_return_does_not_reject(self):
        source = (
            "package main\n\nimport \"strings\"\n\n"
            "var secretTokenPattern = regexp.MustCompile(`token=[0-9a-f]+`)\n\n"
            "func isSecretLine(line string) bool {\n\treturn secretTokenPattern.MatchString(line)\n}\n\n"
            "func extractHunk(diff string, anchorIdx int) string {\n"
            "\tif isSecretLine(diff) {\n\t\tfmt.Println(\"return\")\n\t}\n"
            "\tlines := strings.Split(diff, \"\\n\")\n\tvar out []string\n"
            "\tfor j := anchorIdx; j >= 0; j-- {\n\t\tif isSecretLine(lines[j]) {\n\t\t\treturn \"\"\n\t\t}\n"
            "\t\tout = append(out, lines[j])\n\t}\n"
            "\treturn strings.Join(out, \"\\n\")\n}\n"
        )
        findings, guarded = analyze_items([(PATH, source)])
        self.assertEqual(len(findings), 1)
        self.assertEqual(guarded, {})

    def test_nested_conditional_return_does_not_reject(self):
        source = (
            "package main\n\nimport \"strings\"\n\n"
            "var secretTokenPattern = regexp.MustCompile(`token=[0-9a-f]+`)\n\n"
            "func isSecretLine(line string) bool {\n\treturn secretTokenPattern.MatchString(line)\n}\n\n"
            "func extractHunk(diff string, anchorIdx int, strict bool) string {\n"
            "\tif isSecretLine(diff) {\n\t\tif strict {\n\t\t\treturn \"\"\n\t\t}\n\t}\n"
            "\tlines := strings.Split(diff, \"\\n\")\n\tvar out []string\n"
            "\tfor j := anchorIdx; j >= 0; j-- {\n\t\tif isSecretLine(lines[j]) {\n\t\t\treturn \"\"\n\t\t}\n"
            "\t\tout = append(out, lines[j])\n\t}\n"
            "\treturn strings.Join(out, \"\\n\")\n}\n"
        )
        findings, guarded = analyze_items([(PATH, source)])
        self.assertEqual(len(findings), 1)
        self.assertEqual(guarded, {})


if __name__ == "__main__":
    unittest.main()
