"""Reviewer checks for the claims in docs/REVIEW.md.

A successful decrypt is the first test only. The rest must fail closed.
"""

import json

import pytest

from encrydecry.hybrid import HybridError, open_file, seal_file
from encrydecry.kem import generate_keypair


def _seal(shared: str = "reviewer-phrase"):
    public, private = generate_keypair()
    plain = b"\x89PNG\r\n\x1a\nreviewer"
    blob = seal_file(plain, "sample.png", public, shared)
    return public, private, shared, plain, blob


def _repack(blob: bytes, **changes) -> bytes:
    assert blob[:4] == b"EDHY" and blob[4] == 2
    header_len = int.from_bytes(blob[5:9], "big")
    header = json.loads(blob[9 : 9 + header_len])
    header.update(changes)
    raw = json.dumps(header, separators=(",", ":")).encode("utf-8")
    ciphertext = blob[9 + header_len :]
    return b"EDHY" + bytes([2]) + len(raw).to_bytes(4, "big") + raw + ciphertext


def test_right_keys_open_and_two_seals_differ():
    public, private, shared, plain, first = _seal()
    second = seal_file(plain, "sample.png", public, shared)
    assert first != second
    assert open_file(first, private, shared) == (plain, "sample.png")
    assert open_file(second, private, shared) == (plain, "sample.png")


def test_shared_key_and_private_key_stay_out_of_the_file():
    public, private, shared, _plain, blob = _seal("reviewer-phrase")
    assert shared.encode() not in blob
    assert private.encode() not in blob
    assert shared not in public
    assert shared not in private
    assert public.encode() in blob


def test_wrong_shared_key_and_wrong_private_key_do_not_open():
    _public, private, _shared, _plain, blob = _seal()
    with pytest.raises(HybridError, match="do not open"):
        open_file(blob, private, "reviewer-phrase-other")
    _other_public, other_private = generate_keypair()
    with pytest.raises(HybridError, match="do not open"):
        open_file(blob, other_private, "reviewer-phrase")


def test_a_flipped_byte_a_new_name_and_a_version_1_file_do_not_open():
    _public, private, shared, _plain, blob = _seal()
    flipped = bytearray(blob)
    flipped[-1] ^= 0x01
    with pytest.raises(HybridError, match="do not open"):
        open_file(bytes(flipped), private, shared)
    with pytest.raises(HybridError, match="do not open"):
        open_file(_repack(blob, name="other.png"), private, shared)
    version_one = bytes([blob[0], blob[1], blob[2], blob[3], 1]) + blob[5:]
    with pytest.raises(HybridError, match="version 1"):
        open_file(version_one, private, shared)


def test_a_truncated_file_and_a_missing_shared_key_are_refused():
    public, _private, shared, _plain, blob = _seal()
    with pytest.raises(HybridError, match="not an EncryDecry file"):
        open_file(b"nope", "sk1.not-a-key", shared)
    with pytest.raises(HybridError, match="not an EncryDecry file"):
        open_file(blob[:20], "sk1.not-a-key", shared)
    with pytest.raises(HybridError, match="Shared key is required"):
        seal_file(b"x", "sample.png", public, "  ")


def test_a_version_1_header_is_refused():
    _public, private, shared, _plain, blob = _seal()
    with pytest.raises(HybridError, match="version 1"):
        open_file(bytes([blob[0], blob[1], blob[2], blob[3], 1]) + blob[5:], private, shared)
