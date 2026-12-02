"""Random plaintexts and shared keys, plus garbage that must fail cleanly."""

import json
import random

import pytest

from encrydecry.hybrid import HybridError, open_file, seal_file
from tests.supertest.support import open_text, round_trip_file, round_trip_text, seal_text

FUZZ_CASES = 1000
_ALPHABET = ["a", "Z", "0", " ", "\n", "\t", "é", "你", "😀", "—", "Ω", "\x00"]


def _shared_key(rng: random.Random) -> str:
    while True:
        kind = rng.randrange(4)
        if kind == 0:
            key = rng.randbytes(32).hex()
        elif kind == 1:
            length = rng.choice([1, 7, 15, 16, 17, 31, 32, 33, 64, 96, 128])
            key = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789 ") for _ in range(length))
        elif kind == 2:
            key = "phrase-" + rng.randbytes(rng.randint(1, 24)).hex()
        else:
            key = "".join(rng.choice(_ALPHABET) for _ in range(rng.randint(1, 40)))
        if key.strip():
            return key


def _message(rng: random.Random) -> str:
    length = rng.choice([0, 1, 15, 16, 17, 31, 32, 33, rng.randint(0, 80)])
    return "".join(rng.choice(_ALPHABET) for _ in range(length))


def test_one_thousand_random_plaintexts_and_keys_round_trip(hybrid_keys):
    public, private, _shared = hybrid_keys
    rng = random.Random(20261202)
    for index in range(FUZZ_CASES):
        shared = _shared_key(rng)
        if index % 2 == 0:
            size = rng.choice([0, 1, 15, 16, 17, 31, 32, 33, rng.randint(0, 256)])
            plain = rng.randbytes(size)
            opened = round_trip_file(plain, public, private, shared, name=f"f{index}.bin")
            assert opened == plain, index
        else:
            message = _message(rng)
            assert round_trip_text(message, public, private, shared) == message, index


def test_truncated_and_garbage_inputs_raise_without_crashing(hybrid_keys):
    public, private, shared = hybrid_keys
    rng = random.Random(20261203)
    valid = seal_file(b"do not leak this payload", "note.txt", public, shared)
    for cut in range(0, len(valid)):
        with pytest.raises(HybridError):
            open_file(valid[:cut], private, shared)
    with pytest.raises(HybridError):
        open_file(valid + b"\x00", private, shared)

    for _ in range(100):
        garbage = bytes([rng.randrange(256)]) + rng.randbytes(rng.randint(0, 64))
        if garbage.startswith(b"EDHY"):
            garbage = b"\x00" + garbage
        with pytest.raises(HybridError):
            open_file(garbage, private, shared)

    sealed = seal_text("stable message", public, shared)
    with pytest.raises(HybridError):
        open_text("", public, private, shared)
    with pytest.raises(HybridError):
        open_text("{", public, private, shared)
    with pytest.raises(HybridError):
        open_text(json.dumps({"v": 2}), public, private, shared)
    with pytest.raises(HybridError):
        open_text(sealed.bundle_json[:-1], public, private, shared)
