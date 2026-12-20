import unittest

from fuzz_foundation.crash import (
    CrashRecord,
    classify_outcome,
    crash_signature,
    dedupe_crashes,
    normalize_stderr,
    signature_hash,
    stderr_excerpt,
)
from fuzz_foundation.results import RunResult, RunStatus

TRACEBACK_VALUE = (
    "Traceback (most recent call last):\n"
    '  File "target.py", line 12, in parse_header\n'
    "    declared = int.from_bytes(payload[:2], 'little')\n"
    '  File "target.py", line 40, in validate\n'
    "ValueError: length field 65535 exceeds 2 remaining bytes\n"
)


def crash_result(input_id: str, stderr: str, exit_code: int = 1, payload: bytes = b"p") -> RunResult:
    return RunResult(
        input_id=input_id,
        status=RunStatus.CRASH,
        exit_code=exit_code,
        crashed=True,
        stderr_excerpt=stderr_excerpt(stderr),
    )


class ClassifyOutcomeTest(unittest.TestCase):
    def test_ok(self):
        self.assertIs(classify_outcome(0, "", False), RunStatus.OK)

    def test_timeout_flag_wins(self):
        self.assertIs(classify_outcome(0, "", True), RunStatus.TIMEOUT)
        self.assertIs(classify_outcome(None, "", True), RunStatus.TIMEOUT)

    def test_signal_is_crash(self):
        self.assertIs(classify_outcome(-11, "", False), RunStatus.CRASH)

    def test_nonzero_with_traceback_is_crash(self):
        self.assertIs(classify_outcome(1, TRACEBACK_VALUE, False), RunStatus.CRASH)

    def test_nonzero_without_markers_is_error(self):
        self.assertIs(classify_outcome(3, "some plain output", False), RunStatus.ERROR)
        self.assertIs(classify_outcome(None, "", False), RunStatus.ERROR)


class SignatureTest(unittest.TestCase):
    def test_signature_is_exception_type_and_innermost_frame(self):
        result = crash_result("i1", TRACEBACK_VALUE)
        self.assertEqual(crash_signature(result), "ValueError@validate")

    def test_signature_normalizes_line_and_address_noise(self):
        noisy_a = TRACEBACK_VALUE.replace("line 12", "line 9999")
        noisy_b = (
            "Traceback (most recent call last):\n"
            '  File "target.py", line 3, in validate\n'
            "ValueError: length field 255 exceeds 0 remaining bytes at 0x7f3a1c\n"
        )
        self.assertEqual(crash_signature(crash_result("a", noisy_a)), "ValueError@validate")
        self.assertEqual(crash_signature(crash_result("b", noisy_b)), "ValueError@validate")
        self.assertEqual(
            signature_hash(crash_signature(crash_result("a", noisy_a))),
            signature_hash(crash_signature(crash_result("b", noisy_b))),
        )

    def test_different_exception_or_frame_changes_signature(self):
        magic = (
            "Traceback (most recent call last):\n"
            '  File "target.py", line 7, in parse_header\n'
            "RuntimeError: magic marker path\n"
        )
        self.assertNotEqual(
            crash_signature(crash_result("i1", TRACEBACK_VALUE)),
            crash_signature(crash_result("i2", magic)),
        )

    def test_fallback_signatures(self):
        self.assertEqual(crash_signature(crash_result("i1", "", exit_code=-6)), "signal@6")
        self.assertEqual(crash_signature(crash_result("i2", "", exit_code=2)), "exit@2")

    def test_non_crash_results_have_no_signature(self):
        ok = RunResult(input_id="i", status=RunStatus.OK)
        self.assertIsNone(crash_signature(ok))

    def test_normalize_stderr_strips_numbers(self):
        self.assertEqual(normalize_stderr("at 0xdeadbeef line 42"), "at 0xADDR line N")

    def test_excerpt_keeps_tail_bounded(self):
        text = "x" * 3000 + "\nValueError: boom\n"
        excerpt = stderr_excerpt(text, max_chars=100)
        self.assertLessEqual(len(excerpt), 103)
        self.assertTrue(excerpt.endswith("ValueError: boom\n"))


class DedupeTest(unittest.TestCase):
    def test_groups_by_signature_and_picks_smallest_representative(self):
        records = [
            CrashRecord(b"\xff" * 16, crash_result("big", TRACEBACK_VALUE)),
            CrashRecord(b"\xff\xff", crash_result("small", TRACEBACK_VALUE)),
            CrashRecord(b"\xff" * 4, crash_result("mid", TRACEBACK_VALUE)),
        ]
        groups = dedupe_crashes(records)
        self.assertEqual(len(groups), 1)
        group = groups[0]
        self.assertEqual(group.count, 3)
        self.assertEqual(group.representative.payload, b"\xff\xff")
        self.assertEqual([len(m.payload) for m in group.members], [2, 4, 16])

    def test_duplicates_collapse_into_one_group(self):
        records = [
            CrashRecord(b"\xff\xff", crash_result("a", TRACEBACK_VALUE)),
            CrashRecord(b"\xff\xff", crash_result("a-dup", TRACEBACK_VALUE)),
            CrashRecord(b"\xff\xff\xff\xff", crash_result("b", TRACEBACK_VALUE)),
        ]
        groups = dedupe_crashes(records)
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0].count, 3)

    def test_distinct_signatures_form_distinct_groups_deterministically(self):
        magic = (
            "Traceback (most recent call last):\n"
            '  File "target.py", line 7, in parse_header\n'
            "RuntimeError: magic marker path\n"
        )
        records = [
            CrashRecord(b"FUZZ", crash_result("m", magic)),
            CrashRecord(b"\xff\xff", crash_result("v", TRACEBACK_VALUE)),
            CrashRecord(b"FUZZ", crash_result("m2", magic)),
        ]
        groups = dedupe_crashes(records)
        self.assertEqual(len(groups), 2)
        self.assertEqual({g.representative.payload for g in groups}, {b"FUZZ", b"\xff\xff"})
        # Deterministic ordering across runs regardless of input order.
        self.assertEqual(groups, dedupe_crashes(list(reversed(records))))

    def test_non_crashing_records_are_ignored(self):
        ok = RunResult(input_id="ok", status=RunStatus.OK)
        timeout = RunResult(input_id="t", status=RunStatus.TIMEOUT)
        groups = dedupe_crashes([CrashRecord(b"a", ok), CrashRecord(b"b", timeout)])
        self.assertEqual(groups, [])


if __name__ == "__main__":
    unittest.main()
