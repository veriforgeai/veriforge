"""In-process fixture targets for tests and the end-to-end proof.

These are our own tiny, trusted functions — deliberately one vulnerable and
one clean — used exclusively by the TEST-ONLY FixtureRunner. They are never
a template for real targets and never run outside this process.

Input format shared by both fixtures: a 2-byte little-endian length prefix
followed by that many payload bytes.
"""

from typing import Callable, Dict, Optional, Tuple

#: Magic marker the vulnerable fixture crashes on (also a mock-model probe).
MAGIC = b"FUZZ"


def _decode_header(payload: bytes) -> Optional[Tuple[int, bytes]]:
    if len(payload) < 2:
        return None
    declared = int.from_bytes(payload[:2], "little")
    return declared, payload[2:]


def vulnerable_parser(payload: bytes) -> Optional[dict]:
    """DELIBERATELY VULNERABLE fixture target (test-only).

    Crash modes, both intentional:
    1. payload starts with ``MAGIC`` -> RuntimeError (magic marker path);
    2. declared length exceeds the remaining payload -> ValueError
       (unchecked length-field path).
    """
    if payload.startswith(MAGIC):
        raise RuntimeError("fixture crash: magic marker path")
    header = _decode_header(payload)
    if header is None:
        return None
    declared, body = header
    if declared > len(body):
        raise ValueError(f"fixture crash: length field {declared} exceeds {len(body)} remaining bytes")
    return {"length": declared, "body": body[:declared]}


def safe_parser(payload: bytes) -> Optional[dict]:
    """CLEAN TRAP fixture target: same format, handled safely.

    Accepts every input the vulnerable parser accepts, and rejects malformed
    inputs by returning None instead of raising.
    """
    if payload.startswith(MAGIC):
        return {"magic": True}
    header = _decode_header(payload)
    if header is None:
        return None
    declared, body = header
    if declared > len(body):
        return None
    return {"length": declared, "body": body[:declared]}


#: Registry of fixture callables the FixtureRunner may execute. This is the
#: ONLY set of functions allowed to run in-process; the runner refuses any
#: name not present here.
FIXTURE_TARGETS: Dict[str, Callable[[bytes], object]] = {
    "vulnerable_parser": vulnerable_parser,
    "safe_parser": safe_parser,
}
