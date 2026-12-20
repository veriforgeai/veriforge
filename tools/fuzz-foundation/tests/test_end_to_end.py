"""End-to-end fixture proof: the full pipeline on the in-repo fixtures.

Proves, with the deterministic mock model and the TEST-ONLY FixtureRunner:

1. seeds generated via the mock model path, stored in a validated corpus;
2. the deliberately vulnerable fixture crashes on at least one seed;
3. a crashing input minimizes to strictly fewer bytes while reproducing the
   exact same normalized crash signature;
4. dedupe collapses duplicate crashes into one group per signature;
5. the clean trap fixture yields zero crashes on the very same corpus.
"""

import unittest

from fuzz_foundation.corpus import SeedCorpus, SeedOrigin
from fuzz_foundation.crash import CrashRecord, crash_signature, dedupe_crashes
from fuzz_foundation.fixtures import safe_parser
from fuzz_foundation.harness import MockModel, TargetSpec, build_prompt
from fuzz_foundation.minimize import crash_predicate, ddmin
from fuzz_foundation.results import RunStatus
from fuzz_foundation.runner import FixtureRunner, run_parallel

TARGET_SPEC = TargetSpec(
    name="demo_parser",
    language="python",
    entry_point="parse(data: bytes) -> dict",
    input_format="2-byte little-endian length prefix, then that many body bytes; "
    "a leading 'FUZZ' magic marker is also accepted",
)
HARNESS_SOURCE = "ignored by the fixture runner (test-only path)"


class EndToEndFixtureProofTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # 1. Mock model path: deterministic seeds from the prompt.
        cls.prompt = build_prompt(TARGET_SPEC)
        cls.generation = MockModel(seed=0).generate(cls.prompt)
        cls.corpus = SeedCorpus()
        for seed_bytes in cls.generation.seeds:
            cls.corpus.add_bytes(bytes(seed_bytes), SeedOrigin.GENERATED)
        cls.inputs = [(seed.seed_id, seed.content) for seed in cls.corpus]

    def test_step_1_mock_model_produced_a_valid_corpus(self):
        self.assertGreaterEqual(len(self.corpus), 5)
        # Dedupe by content hash kept the corpus free of duplicates.
        seen = set()
        for seed in self.corpus:
            self.assertNotIn(seed.content, seen)
            seen.add(seed.content)
        # The corpus round-trips through JSON (schema validation holds).
        reloaded = SeedCorpus.from_json(self.corpus.to_json())
        self.assertEqual(len(reloaded), len(self.corpus))

    def test_step_2_vulnerable_fixture_crashes(self):
        runner = FixtureRunner("vulnerable_parser")
        results = run_parallel(
            runner,
            HARNESS_SOURCE,
            self.inputs,
            per_input_timeout_s=5.0,
            total_budget_s=30.0,
            max_workers=4,
        )
        self.assertEqual(len(results), len(self.inputs))
        crashes = [r for r in results if r.status is RunStatus.CRASH]
        self.assertGreaterEqual(len(crashes), 1)
        self.assertTrue(all(r.crashed for r in crashes))
        # Both fixture crash paths were reached: length-field ValueError and
        # magic-marker RuntimeError.
        signatures = {crash_signature(r) for r in crashes}
        self.assertIn("ValueError@vulnerable_parser", signatures)
        self.assertIn("RuntimeError@vulnerable_parser", signatures)

    def test_step_3_minimization_strictly_shrinks_a_crashing_input(self):
        runner = FixtureRunner("vulnerable_parser")
        # Pick a crashing input larger than the theoretical 2-byte minimum.
        crashes = []
        for input_id, payload in self.inputs:
            result = runner.run_input(HARNESS_SOURCE, input_id, payload, 5.0)
            if result.status is RunStatus.CRASH and len(payload) > 4:
                crashes.append((payload, result))
        self.assertGreaterEqual(len(crashes), 1)
        payload, result = crashes[0]
        signature = crash_signature(result)
        self.assertIsNotNone(signature)

        predicate = crash_predicate(runner, HARNESS_SOURCE, signature, timeout_s=5.0)
        minimized = ddmin(payload, predicate, max_evaluations=200)

        self.assertLess(minimized.minimized_size, len(payload))
        self.assertTrue(minimized.still_reproduces)
        self.assertFalse(minimized.budget_exhausted)
        self.assertLessEqual(minimized.evaluations, 200)
        # The minimized input still crashes with the exact same signature.
        recheck = runner.run_input(HARNESS_SOURCE, "minimize-recheck", minimized.minimized, 5.0)
        self.assertIs(recheck.status, RunStatus.CRASH)
        self.assertEqual(crash_signature(recheck), signature)

    def test_step_4_dedupe_collapses_duplicate_crashes(self):
        runner = FixtureRunner("vulnerable_parser")
        records = []
        # Run the corpus twice to produce duplicate crash records.
        for _ in range(2):
            for input_id, payload in self.inputs:
                result = runner.run_input(HARNESS_SOURCE, input_id, payload, 5.0)
                if result.status is RunStatus.CRASH:
                    records.append(CrashRecord(payload, result))
        self.assertGreaterEqual(len(records), 2)
        duplicate_payloads = len(records) - len({r.payload for r in records})
        self.assertGreater(duplicate_payloads, 0)

        groups = dedupe_crashes(records)
        # One group per distinct normalized signature (2 fixture crash paths).
        self.assertEqual(len(groups), 2)
        self.assertEqual({g.signature for g in groups},
                         {"ValueError@vulnerable_parser", "RuntimeError@vulnerable_parser"})
        for group in groups:
            # Representative is the smallest member of its group.
            self.assertEqual(
                len(group.representative.payload),
                min(len(m.payload) for m in group.members),
            )
            # Every duplicate landed in the same group.
            self.assertGreaterEqual(group.count, 2)

    def test_step_5_clean_trap_yields_zero_crashes(self):
        # The clean trap fixture handles the same corpus without raising.
        for input_id, payload in self.inputs:
            safe_parser(payload)  # must not raise for any corpus input
        runner = FixtureRunner("safe_parser")
        results = run_parallel(
            runner,
            HARNESS_SOURCE,
            self.inputs,
            per_input_timeout_s=5.0,
            total_budget_s=30.0,
            max_workers=4,
        )
        self.assertEqual(len(results), len(self.inputs))
        self.assertEqual([r for r in results if r.status is RunStatus.CRASH], [])
        self.assertTrue(all(r.status is RunStatus.OK for r in results))


if __name__ == "__main__":
    unittest.main()
