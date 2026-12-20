import unittest

from fuzz_foundation.minimize import MinimizeResult, ddmin


def crashes_on_ff_prefix(data: bytes) -> bool:
    """Synthetic predicate: 'crashes' iff the input starts with 0xff 0xff."""
    return len(data) >= 2 and data[:2] == b"\xff\xff"


class DdminTest(unittest.TestCase):
    def test_minimizes_to_smallest_reproducing_prefix(self):
        data = b"\xff\xff" + b"A" * 10
        result = ddmin(data, crashes_on_ff_prefix)
        self.assertIsInstance(result, MinimizeResult)
        self.assertEqual(result.minimized, b"\xff\xff")
        self.assertEqual(result.original_size, 12)
        self.assertEqual(result.minimized_size, 2)
        self.assertTrue(result.still_reproduces)
        self.assertFalse(result.budget_exhausted)
        self.assertGreater(result.evaluations, 0)

    def test_never_grows_and_terminates_on_non_reproducing_input(self):
        result = ddmin(b"no crash here", crashes_on_ff_prefix)
        self.assertEqual(result.minimized, b"no crash here")
        self.assertEqual(result.minimized_size, result.original_size)
        self.assertFalse(result.still_reproduces)
        self.assertEqual(result.evaluations, 1)

    def test_terminates_when_predicate_never_matches_any_subset(self):
        # Predicate matches only the exact original bytes: no reduction is
        # possible, ddmin must terminate without looping.
        data = b"\x01\x02\x03\x04"
        calls = []

        def only_exact(chunk: bytes) -> bool:
            calls.append(chunk)
            return chunk == data

        result = ddmin(data, only_exact, max_evaluations=200)
        self.assertEqual(result.minimized, data)
        self.assertFalse(result.budget_exhausted)
        self.assertLessEqual(len(calls), 200)

    def test_respects_evaluation_budget(self):
        data = b"\xff\xff" + b"B" * 30
        result = ddmin(data, crashes_on_ff_prefix, max_evaluations=2)
        self.assertTrue(result.budget_exhausted)
        self.assertEqual(result.evaluations, 2)
        # The budget-limited result may not be fully minimized, but it must
        # still reproduce and never exceed the original size.
        self.assertTrue(result.still_reproduces)
        self.assertLessEqual(result.minimized_size, result.original_size)

    def test_rejects_bad_arguments(self):
        with self.assertRaises(TypeError):
            ddmin("not bytes", crashes_on_ff_prefix)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            ddmin(b"\xff\xff", crashes_on_ff_prefix, max_evaluations=0)

    def test_single_byte_input_is_returned_as_is(self):
        result = ddmin(b"\xff", lambda chunk: chunk == b"\xff")
        self.assertEqual(result.minimized, b"\xff")
        self.assertEqual(result.minimized_size, 1)


if __name__ == "__main__":
    unittest.main()
