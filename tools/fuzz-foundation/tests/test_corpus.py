import json
import os
import tempfile
import unittest

from fuzz_foundation.corpus import (
    CorpusError,
    Seed,
    SeedCorpus,
    SeedOrigin,
    make_seed,
    validate_seed_dict,
)


class SeedValidationTest(unittest.TestCase):
    def test_make_seed_defaults(self):
        seed = make_seed(b"hello")
        self.assertEqual(seed.content, b"hello")
        self.assertEqual(seed.origin, SeedOrigin.GENERATED)
        self.assertTrue(seed.seed_id.startswith("seed-"))
        self.assertEqual(len(seed.seed_id), len("seed-") + 12)
        self.assertEqual(seed.metadata, {})
        # created_at parses as ISO 8601.
        from datetime import datetime

        datetime.fromisoformat(seed.created_at)

    def test_rejects_non_bytes_content(self):
        with self.assertRaises(CorpusError):
            make_seed("not bytes")  # type: ignore[arg-type]

    def test_rejects_blank_seed_id(self):
        with self.assertRaises(CorpusError):
            make_seed(b"x", seed_id="   ")

    def test_rejects_bad_origin(self):
        with self.assertRaises(CorpusError):
            validate_seed_dict(
                {
                    "seed_id": "s1",
                    "content": "aGk=",
                    "origin": "hallucinated",
                    "created_at": "2026-01-01T00:00:00+00:00",
                }
            )

    def test_rejects_bad_base64(self):
        with self.assertRaises(CorpusError):
            validate_seed_dict(
                {
                    "seed_id": "s1",
                    "content": "!!not-base64!!",
                    "origin": "manual",
                    "created_at": "2026-01-01T00:00:00+00:00",
                }
            )

    def test_rejects_bad_timestamp(self):
        with self.assertRaises(CorpusError):
            validate_seed_dict(
                {
                    "seed_id": "s1",
                    "content": "aGk=",
                    "origin": "manual",
                    "created_at": "yesterday, roughly",
                }
            )

    def test_rejects_missing_keys_with_index_context(self):
        with self.assertRaises(CorpusError) as ctx:
            validate_seed_dict({"seed_id": "s1"}, index=3)
        message = str(ctx.exception)
        self.assertIn("seed entry 3", message)
        for missing_key in ("content", "origin", "created_at"):
            self.assertIn(missing_key, message)

    def test_rejects_non_string_metadata(self):
        with self.assertRaises(CorpusError):
            validate_seed_dict(
                {
                    "seed_id": "s1",
                    "content": "aGk=",
                    "origin": "manual",
                    "created_at": "2026-01-01T00:00:00+00:00",
                    "metadata": {"note": 42},
                }
            )


class SeedCorpusTest(unittest.TestCase):
    def test_add_and_dedupe_by_content_hash(self):
        corpus = SeedCorpus()
        first_id = corpus.add_bytes(b"payload-a", SeedOrigin.GENERATED)
        duplicate_id = corpus.add_bytes(b"payload-a", SeedOrigin.MUTATED)
        self.assertEqual(first_id, duplicate_id)
        self.assertEqual(len(corpus), 1)

        other_id = corpus.add_bytes(b"payload-b", SeedOrigin.MANUAL, {"note": "hand-written"})
        self.assertNotEqual(first_id, other_id)
        self.assertEqual(len(corpus), 2)
        self.assertEqual(corpus.get(other_id).origin, SeedOrigin.MANUAL)
        self.assertEqual(corpus.get(other_id).metadata, {"note": "hand-written"})

    def test_add_requires_seed_instance(self):
        with self.assertRaises(CorpusError):
            SeedCorpus().add("not a seed")  # type: ignore[arg-type]

    def test_id_collision_with_different_content_rejected(self):
        corpus = SeedCorpus()
        corpus.add(make_seed(b"one", seed_id="fixed-id"))
        with self.assertRaises(CorpusError):
            corpus.add(make_seed(b"two", seed_id="fixed-id"))

    def test_unknown_id_raises(self):
        with self.assertRaises(CorpusError):
            SeedCorpus().get("missing")


class CorpusRoundTripTest(unittest.TestCase):
    def test_json_round_trip_preserves_seeds(self):
        corpus = SeedCorpus()
        ids = [
            corpus.add_bytes(b"", SeedOrigin.GENERATED),
            corpus.add_bytes(b"\x00\xff" * 3, SeedOrigin.MUTATED, {"gen": "wave1"}),
            corpus.add_bytes(b"FUZZ", SeedOrigin.MANUAL),
        ]
        text = corpus.to_json()
        loaded = SeedCorpus.from_json(text)
        self.assertEqual(len(loaded), 3)
        for seed_id in ids:
            original = corpus.get(seed_id)
            copy = loaded.get(seed_id)
            self.assertEqual(original.content, copy.content)
            self.assertEqual(original.origin, copy.origin)
            self.assertEqual(original.metadata, copy.metadata)
            self.assertEqual(original.created_at, copy.created_at)

    def test_file_round_trip(self):
        corpus = SeedCorpus()
        corpus.add_bytes(b"file-seed", SeedOrigin.GENERATED)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "corpus.json")
            corpus.save(path)
            loaded = SeedCorpus.load(path)
        self.assertEqual(len(loaded), 1)
        (seed,) = loaded
        self.assertEqual(seed.content, b"file-seed")

    def test_rejects_invalid_json(self):
        with self.assertRaises(CorpusError):
            SeedCorpus.from_json("{not json")

    def test_rejects_wrong_version(self):
        with self.assertRaises(CorpusError):
            SeedCorpus.from_json(json.dumps({"version": 99, "seeds": []}))

    def test_rejects_malformed_entry_with_index(self):
        doc = {
            "version": 1,
            "seeds": [
                {
                    "seed_id": "ok",
                    "content": "aGk=",
                    "origin": "manual",
                    "created_at": "2026-01-01T00:00:00+00:00",
                },
                {"seed_id": "broken"},
            ],
        }
        with self.assertRaises(CorpusError) as ctx:
            SeedCorpus.from_json(json.dumps(doc))
        self.assertIn("seed entry 1", str(ctx.exception))

    def test_seed_is_immutable_dataclass(self):
        seed = make_seed(b"x")
        with self.assertRaises(Exception):
            seed.content = b"y"  # type: ignore[misc]


if __name__ == "__main__":
    unittest.main()
