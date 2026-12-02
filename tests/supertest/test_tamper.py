"""Bit flips, truncation, and extra bytes must be rejected by the AEAD tag."""

import json

import pytest

from encrydecry.hybrid import HybridError, open_file, seal_file
from tests.supertest.support import field_bytes, flip_bit, open_text, replace_field, seal_text

_SECRET = "authenticated payload"


def _rejects(bundle: str, public: str, private: str, shared: str) -> None:
    with pytest.raises(HybridError) as exc:
        open_text(bundle, public, private, shared)
    assert _SECRET not in str(exc.value)


def test_flipping_one_bit_of_ciphertext_or_tag_is_rejected(hybrid_keys):
    public, private, shared = hybrid_keys
    sealed = seal_text(_SECRET, public, shared)
    body = field_bytes(sealed.bundle_json, "ct")
    tag = field_bytes(sealed.bundle_json, "tag")
    nonce = field_bytes(sealed.bundle_json, "nonce")
    body_bits = [0, (len(body) * 8) // 2, len(body) * 8 - 1]
    for bit in body_bits:
        _rejects(replace_field(sealed.bundle_json, "ct", flip_bit(body, bit)), public, private, shared)
    for bit in (0, 64, 127):
        _rejects(replace_field(sealed.bundle_json, "tag", flip_bit(tag, bit)), public, private, shared)
    for bit in (0, 95):
        _rejects(replace_field(sealed.bundle_json, "nonce", flip_bit(nonce, bit)), public, private, shared)


def test_truncation_and_extra_bytes_are_rejected(hybrid_keys):
    public, private, shared = hybrid_keys
    sealed = seal_text(_SECRET, public, shared)
    body = field_bytes(sealed.bundle_json, "ct")
    tag = field_bytes(sealed.bundle_json, "tag")
    mutated = [
        replace_field(sealed.bundle_json, "ct", b""),
        replace_field(sealed.bundle_json, "ct", body[:-1]),
        replace_field(sealed.bundle_json, "ct", body[: len(body) // 2]),
        replace_field(sealed.bundle_json, "ct", body + b"\x00"),
        replace_field(sealed.bundle_json, "ct", body + b"\xff" * 16),
        replace_field(sealed.bundle_json, "tag", tag[:-1]),
        replace_field(sealed.bundle_json, "tag", tag + b"\x01"),
        replace_field(sealed.bundle_json, "nonce", b""),
    ]
    for bundle in mutated:
        _rejects(bundle, public, private, shared)


def test_file_ciphertext_tampering_is_rejected(hybrid_keys):
    public, private, shared = hybrid_keys
    plain = _SECRET.encode() + b"\x00" * 40
    blob = seal_file(plain, "note.txt", public, shared)
    header_len = int.from_bytes(blob[5:9], "big")
    body_at = 9 + header_len
    assert open_file(blob, private, shared) == (plain, "note.txt")

    flips = [
        body_at,
        body_at + (len(blob) - body_at) // 2,
        len(blob) - 1,
        10,
    ]
    for index in flips:
        forged = bytearray(blob)
        forged[index] ^= 0x01
        with pytest.raises(HybridError) as exc:
            open_file(bytes(forged), private, shared)
        assert _SECRET not in str(exc.value)

    for forged in (blob[:-1], blob + b"\x00", blob[:body_at], b"", b"EDHY", blob[1:]):
        with pytest.raises(HybridError) as exc:
            open_file(forged, private, shared)
        assert _SECRET not in str(exc.value)


def test_every_bundle_field_rejects_a_one_byte_change(hybrid_keys):
    public, private, shared = hybrid_keys
    sealed = seal_text(_SECRET, public, shared)
    bundle = json.loads(sealed.bundle_json)
    for name, value in bundle.items():
        if name == "v" or not isinstance(value, str) or value == "":
            continue
        tampered = dict(bundle)
        tampered[name] = ("A" if value[:1] != "A" else "B") + value[1:]
        _rejects(json.dumps(tampered), public, private, shared)
