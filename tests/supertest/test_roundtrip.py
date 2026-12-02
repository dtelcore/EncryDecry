"""Round-trips across empty, unicode, binary, block edges, and a 1 MB payload."""

import pytest

from tests.supertest.support import field_bytes, round_trip_file, round_trip_text, seal_text

_TEXTS = [
    "",
    "a",
    " ",
    "\n",
    "é",
    "你",
    "😀",
    "héllo 🌍",
    "a\x00b",
    "line\r\none",
]


@pytest.mark.parametrize("message", _TEXTS)
def test_text_round_trip(hybrid_keys, message):
    public, private, shared = hybrid_keys
    assert round_trip_text(message, public, private, shared) == message


@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 31, 32, 33])
def test_utf8_block_boundaries_round_trip(hybrid_keys, size):
    public, private, shared = hybrid_keys
    message = "b" * size
    assert round_trip_text(message, public, private, shared) == message
    sealed = seal_text(message, public, shared)
    assert len(field_bytes(sealed.bundle_json, "ct")) == size
    assert len(field_bytes(sealed.bundle_json, "nonce")) == 12
    assert len(field_bytes(sealed.bundle_json, "tag")) == 16


@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 31, 32, 33, 256, 4096])
def test_binary_lengths_round_trip(hybrid_keys, size):
    public, private, shared = hybrid_keys
    plain = bytes((index * 17 + 3) % 256 for index in range(size))
    assert round_trip_file(plain, public, private, shared) == plain


def test_every_byte_value_and_leading_nuls_round_trip(hybrid_keys):
    public, private, shared = hybrid_keys
    plain = bytes(range(256)) + b"\x00\x00" + bytes(range(255, -1, -1))
    assert round_trip_file(plain, public, private, shared, name="bytes.bin") == plain


def test_megabyte_payload_round_trips_without_truncation(hybrid_keys):
    public, private, shared = hybrid_keys
    size = 1024 * 1024 + 17
    plain = bytes(index % 256 for index in range(size))
    assert round_trip_file(plain, public, private, shared, name="large.bin") == plain


@pytest.mark.parametrize("length", [1, 15, 16, 31, 32, 33, 64, 65, 256, 4096])
def test_shared_key_lengths_round_trip(hybrid_keys, length):
    public, private, _shared = hybrid_keys
    phrase = ("k9!" * (length // 3 + 1))[:length]
    assert round_trip_text("payload", public, private, phrase) == "payload"


def test_raw_hex_shared_key_and_non_hex_phrase_both_round_trip(hybrid_keys):
    public, private, _shared = hybrid_keys
    raw = bytes(range(32)).hex()
    phrase = "a" * 63 + "g"
    assert len(phrase) == 64
    assert round_trip_text("hex key", public, private, raw) == "hex key"
    assert round_trip_text("phrase key", public, private, phrase) == "phrase key"
