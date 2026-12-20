import unittest

from fuzz_foundation.corpus import SeedOrigin
from fuzz_foundation.harness import (
    GenerationResult,
    HarnessError,
    MockModel,
    RealModelAdapter,
    RealModelDisabledError,
    TargetSpec,
    build_prompt,
)


def make_spec(source_excerpt: str = "") -> TargetSpec:
    return TargetSpec(
        name="demo_parser",
        language="python",
        entry_point="parse(data: bytes) -> dict",
        input_format="2-byte little-endian length prefix, then that many body bytes",
        source_excerpt=source_excerpt,
    )


class BuildPromptTest(unittest.TestCase):
    def test_contains_target_sections_and_constraints(self):
        prompt = build_prompt(make_spec())
        for required in (
            "TARGET",
            "name: demo_parser",
            "language: python",
            "entry point: parse(data: bytes) -> dict",
            "input format:",
            "CONSTRAINTS",
            "SANDBOX-ONLY EXECUTION",
            "NO NETWORK",
            "DETERMINISTIC SEEDS",
            "OUTPUT FORMAT",
            '"harness_source"',
            '"seeds"',
        ):
            self.assertIn(required, prompt)

    def test_prompt_is_deterministic_and_pure(self):
        spec = make_spec()
        self.assertEqual(build_prompt(spec), build_prompt(spec))
        # The prompt carries no timestamps or other ambient state.
        self.assertNotIn("datetime.now", build_prompt(spec))

    def test_source_excerpt_is_included_indented(self):
        prompt = build_prompt(make_spec(source_excerpt="def parse(data):\n    return {}"))
        self.assertIn("source excerpt", prompt)
        self.assertIn("    def parse(data):", prompt)
        self.assertIn("        return {}", prompt)

    def test_rejects_empty_required_fields(self):
        for field in ("name", "language", "entry_point", "input_format"):
            kwargs = {
                "name": "n",
                "language": "python",
                "entry_point": "f(x)",
                "input_format": "raw bytes",
            }
            kwargs[field] = "   "
            with self.assertRaises(HarnessError):
                build_prompt(TargetSpec(**kwargs))


class MockModelTest(unittest.TestCase):
    def test_generate_is_deterministic_for_same_prompt(self):
        model = MockModel()
        prompt = build_prompt(make_spec())
        first = model.generate(prompt)
        second = model.generate(prompt)
        self.assertEqual(first, second)
        self.assertIsInstance(first, GenerationResult)
        self.assertEqual(first.seeds, second.seeds)

    def test_seeds_depend_on_prompt_and_model_seed(self):
        prompt_a = build_prompt(make_spec())
        prompt_b = build_prompt(TargetSpec(name="other", language="python", entry_point="g(x)", input_format="raw"))
        self.assertNotEqual(
            [bytes(s) for s in MockModel().generate(prompt_a).seeds],
            [bytes(s) for s in MockModel().generate(prompt_b).seeds],
        )
        self.assertNotEqual(
            [bytes(s) for s in MockModel(seed=0).generate(prompt_a).seeds],
            [bytes(s) for s in MockModel(seed=1).generate(prompt_a).seeds],
        )

    def test_seeds_include_canonical_probes(self):
        raw_seeds = MockModel().generate(build_prompt(make_spec())).seeds
        # Type-check the raw values first: bytes(list_of_ints) would mask a
        # model returning integer lists instead of byte strings.
        self.assertTrue(all(isinstance(s, bytes) for s in raw_seeds))
        seeds = [bytes(s) for s in raw_seeds]
        for probe in (b"", b"\x00" * 8, b"\xff" * 8, b"FUZZ", b"\xff\xff\x00\x00"):
            self.assertIn(probe, seeds)
        self.assertEqual(len(seeds), len(set(seeds)))

    def test_harness_source_is_canned_and_stable(self):
        result = MockModel().generate(build_prompt(make_spec()))
        self.assertIn("deterministic mock model", result.harness_source)
        self.assertIn("fuzz_target", result.harness_source)


class RealModelAdapterTest(unittest.TestCase):
    def test_fails_closed_without_opt_in(self):
        adapter = RealModelAdapter(backend=lambda p: GenerationResult("", [b""]))
        with self.assertRaises(RealModelDisabledError):
            adapter.generate("prompt")

    def test_fails_closed_without_env_flag(self):
        adapter = RealModelAdapter(
            backend=lambda p: GenerationResult("", [b""]),
            enabled=True,
            env={RealModelAdapter.ENV_FLAG: "0"},
        )
        with self.assertRaises(RealModelDisabledError):
            adapter.generate("prompt")

    def test_enabled_requires_backend(self):
        with self.assertRaises(HarnessError):
            RealModelAdapter(None, enabled=True)

    def test_explicit_opt_in_uses_injected_backend(self):
        seen = []

        def backend(prompt: str) -> GenerationResult:
            seen.append(prompt)
            return GenerationResult("def h(): pass", [b"abc"])

        adapter = RealModelAdapter(
            backend,
            enabled=True,
            env={RealModelAdapter.ENV_FLAG: "1"},
        )
        result = adapter.generate("hello")
        self.assertEqual(seen, ["hello"])
        self.assertEqual(result.seeds, [b"abc"])


if __name__ == "__main__":
    unittest.main()
