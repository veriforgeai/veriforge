"""Seed corpus schema: validated seeds with JSON persistence.

A seed is a byte payload plus provenance metadata (origin, creation time,
free-form metadata). The corpus container deduplicates seeds by content hash
and round-trips through JSON with strict validation.
"""

import base64
import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from types import MappingProxyType
from typing import Any, Dict, Iterator, Mapping, Optional


class CorpusError(ValueError):
    """Raised for malformed seeds or corpus files."""


class SeedOrigin(Enum):
    """Where a seed came from."""

    GENERATED = "generated"
    MUTATED = "mutated"
    MANUAL = "manual"


_CORPUS_VERSION = 1
_MAX_METADATA_VALUE_LEN = 512


@dataclass(frozen=True)
class Seed:
    """A single validated seed input.

    Attributes:
        seed_id: Stable non-empty identifier. By default derived from the
            content hash so identical content always maps to one id.
        content: Raw seed bytes.
        origin: Provenance of the seed.
        created_at: ISO 8601 timestamp string.
        metadata: Optional flat string-to-string metadata mapping.
    """

    seed_id: str
    content: bytes
    origin: SeedOrigin
    created_at: str
    metadata: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        # Freeze metadata so a stored seed cannot be mutated through a
        # reference handed out by the corpus (bypassing validation).
        object.__setattr__(self, "metadata", MappingProxyType(dict(self.metadata)))


def _content_hash(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def validate_seed_dict(data: Any, index: Optional[int] = None) -> Seed:
    """Validate one serialized seed mapping and build a Seed from it.

    Raises CorpusError with a precise message (including the entry index when
    known) for any malformed entry.
    """
    prefix = f"seed entry {index}: " if index is not None else "seed: "
    if not isinstance(data, dict):
        raise CorpusError(prefix + "expected a JSON object")

    missing = [k for k in ("seed_id", "content", "origin", "created_at") if k not in data]
    if missing:
        raise CorpusError(prefix + f"missing required key(s): {', '.join(missing)}")

    seed_id = data["seed_id"]
    if not isinstance(seed_id, str) or not seed_id.strip():
        raise CorpusError(prefix + "'seed_id' must be a non-empty string")

    content_b64 = data["content"]
    if not isinstance(content_b64, str):
        raise CorpusError(prefix + "'content' must be a base64 string")
    try:
        content = base64.b64decode(content_b64, validate=True)
    except Exception as exc:
        raise CorpusError(prefix + f"'content' is not valid base64: {exc}") from exc

    origin_raw = data["origin"]
    if not isinstance(origin_raw, str):
        raise CorpusError(prefix + "'origin' must be a string")
    try:
        origin = SeedOrigin(origin_raw)
    except ValueError:
        valid = ", ".join(o.value for o in SeedOrigin)
        raise CorpusError(prefix + f"unknown origin {origin_raw!r}; expected one of: {valid}")

    created_at = data["created_at"]
    if not isinstance(created_at, str):
        raise CorpusError(prefix + "'created_at' must be an ISO 8601 string")
    try:
        datetime.fromisoformat(created_at)
    except ValueError as exc:
        raise CorpusError(prefix + f"'created_at' is not a valid ISO 8601 timestamp: {exc}")

    raw_meta = data.get("metadata", {})
    if not isinstance(raw_meta, dict):
        raise CorpusError(prefix + "'metadata' must be a JSON object of strings")
    metadata: Dict[str, str] = {}
    for k, v in raw_meta.items():
        if not isinstance(k, str) or not isinstance(v, str):
            raise CorpusError(prefix + "'metadata' keys and values must be strings")
        if len(v) > _MAX_METADATA_VALUE_LEN:
            raise CorpusError(prefix + f"metadata value for key {k!r} exceeds {_MAX_METADATA_VALUE_LEN} chars")
        metadata[k] = v

    return Seed(seed_id=seed_id, content=content, origin=origin, created_at=created_at, metadata=metadata)


def make_seed(
    content: bytes,
    origin: SeedOrigin = SeedOrigin.GENERATED,
    metadata: Optional[Mapping[str, str]] = None,
    created_at: Optional[str] = None,
    seed_id: Optional[str] = None,
) -> Seed:
    """Build a validated Seed from raw bytes.

    seed_id defaults to a content-hash-derived id; created_at defaults to the
    current UTC time. Raises CorpusError for invalid arguments.
    """
    if not isinstance(content, (bytes, bytearray)):
        raise CorpusError(f"content must be bytes, got {type(content).__name__}")
    if not isinstance(origin, SeedOrigin):
        raise CorpusError(f"origin must be a SeedOrigin, got {type(origin).__name__}")
    if metadata is not None and not isinstance(metadata, Mapping):
        raise CorpusError(f"metadata must be a mapping, got {type(metadata).__name__}")
    content = bytes(content)
    if seed_id is None:
        seed_id = "seed-" + _content_hash(content)[:12]
    if created_at is None:
        created_at = _now_iso()
    return validate_seed_dict(
        {
            "seed_id": seed_id,
            "content": base64.b64encode(content).decode("ascii"),
            "origin": origin.value,
            "created_at": created_at,
            "metadata": dict(metadata or {}),
        }
    )


def seed_to_dict(seed: Seed) -> Dict[str, Any]:
    """Serialize a Seed into a JSON-compatible mapping."""
    return {
        "seed_id": seed.seed_id,
        "content": base64.b64encode(seed.content).decode("ascii"),
        "origin": seed.origin.value,
        "created_at": seed.created_at,
        "metadata": dict(seed.metadata),
    }


class SeedCorpus:
    """An ordered container of seeds, deduplicated by content hash.

    Adding content that already exists is a no-op that returns the id of the
    stored seed, so re-adding generated or mutated seeds never duplicates.
    """

    def __init__(self) -> None:
        self._seeds: Dict[str, Seed] = {}
        self._by_hash: Dict[str, str] = {}

    def add(self, seed: Seed) -> str:
        """Add a validated Seed. Returns the stored seed id (existing id when
        the content is already present)."""
        if not isinstance(seed, Seed):
            raise CorpusError(f"expected a Seed, got {type(seed).__name__}")
        # Re-validate through the serialized schema so a directly
        # constructed Seed with invalid fields can never be stored (and
        # later fail to load back).
        try:
            seed = validate_seed_dict(seed_to_dict(seed))
        except (CorpusError, AttributeError, TypeError) as exc:
            raise CorpusError(f"invalid seed: {exc}") from exc
        digest = _content_hash(seed.content)
        existing_id = self._by_hash.get(digest)
        if existing_id is not None:
            return existing_id
        if seed.seed_id in self._seeds:
            raise CorpusError(
                f"seed id {seed.seed_id!r} already exists with different content"
            )
        self._seeds[seed.seed_id] = seed
        self._by_hash[digest] = seed.seed_id
        return seed.seed_id

    def add_bytes(
        self,
        content: bytes,
        origin: SeedOrigin = SeedOrigin.GENERATED,
        metadata: Optional[Mapping[str, str]] = None,
    ) -> str:
        """Convenience wrapper: build a Seed from raw bytes and add it."""
        return self.add(make_seed(content, origin=origin, metadata=metadata))

    def get(self, seed_id: str) -> Seed:
        try:
            return self._seeds[seed_id]
        except KeyError:
            raise CorpusError(f"unknown seed id {seed_id!r}") from None

    def __contains__(self, seed_id: object) -> bool:
        return seed_id in self._seeds

    def __len__(self) -> int:
        return len(self._seeds)

    def __iter__(self) -> Iterator[Seed]:
        return iter(self._seeds.values())

    def to_json(self) -> str:
        """Serialize the whole corpus to a JSON string."""
        doc = {
            "version": _CORPUS_VERSION,
            "seeds": [seed_to_dict(s) for s in self],
        }
        return json.dumps(doc, indent=2, sort_keys=True)

    @classmethod
    def from_json(cls, text: str) -> "SeedCorpus":
        """Parse a corpus from a JSON string, rejecting malformed entries."""
        try:
            doc = json.loads(text.lstrip("\ufeff"))
        except json.JSONDecodeError as exc:
            raise CorpusError(f"corpus is not valid JSON: {exc}") from exc
        if not isinstance(doc, dict):
            raise CorpusError("corpus must be a JSON object")
        if type(doc.get("version")) is not int or doc.get("version") != _CORPUS_VERSION:
            raise CorpusError(f"unsupported corpus version {doc.get('version')!r}")
        raw_seeds = doc.get("seeds")
        if not isinstance(raw_seeds, list):
            raise CorpusError("corpus 'seeds' must be a JSON array")
        corpus = cls()
        for i, entry in enumerate(raw_seeds):
            corpus.add(validate_seed_dict(entry, index=i))
        return corpus

    def save(self, path: str) -> None:
        """Write the corpus to a JSON file."""
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(self.to_json())

    @classmethod
    def load(cls, path: str) -> "SeedCorpus":
        """Load a corpus from a JSON file, validating every entry."""
        with open(path, "r", encoding="utf-8-sig") as fh:
            return cls.from_json(fh.read())
