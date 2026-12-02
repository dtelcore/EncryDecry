"""Statistical checks for the AES-256-GCM body and the shared-key mixer.

Message bytes are sealed with AES-256-GCM, which is a stream cipher plus a tag.
With the nonce held constant, flipping one plaintext bit flips one ciphertext
bit and changes the tag. Flipping one shared-key bit changes about half of the
ciphertext bits. Fresh nonces make a second seal unpredictable from the first.
The curve, braid, and fold mix a seed; they are not the message cipher.
"""

import json

import pytest

from encrydecry.hybrid import Curve, HybridError, mix_seed, open_file, seal_file
from tests.supertest.support import (
    chi_square,
    curve_args,
    field_bytes,
    flip_bit,
    hamming,
    install_constant_random,
    install_fixed_kem,
    seal_text,
    unb64,
)

_CURVE = Curve(17, 1, 0, 1, 1)


def _sealed_body(plain: bytes, public: str, shared: str) -> tuple[bytes, bytes]:
    blob = seal_file(plain, "stats.bin", public, shared, **curve_args())
    header_len = int.from_bytes(blob[5:9], "big")
    header = json.loads(blob[9 : 9 + header_len])
    return blob[9 + header_len :], unb64(header["tag"])


def test_zero_plaintext_ciphertext_looks_uniform(hybrid_keys):
    public, _private, shared = hybrid_keys
    plain = bytes(100 * 1024)
    body, _tag = _sealed_body(plain, public, shared)
    assert len(body) == len(plain)
    assert body != plain
    assert chi_square(body) < 400
    ones = sum(byte.bit_count() for byte in body)
    assert 0.48 < ones / (len(body) * 8) < 0.52
    blocks = [body[index : index + 16] for index in range(0, len(body) - 15, 16)]
    assert len(set(blocks)) == len(blocks)
    counts = [0] * 256
    for byte in body:
        counts[byte] += 1
    assert max(counts) < 520


def test_shared_key_bit_flips_about_half_the_ciphertext_bits(hybrid_keys, monkeypatch):
    public, _private, _shared = hybrid_keys
    install_fixed_kem(monkeypatch)
    install_constant_random(monkeypatch)
    plain = bytes(range(256)) * 8
    raw = bytes(range(32))
    base, _tag = _sealed_body(plain, public, raw.hex())
    for bit in (0, 17, 128, 255):
        other, other_tag = _sealed_body(plain, public, flip_bit(raw, bit).hex())
        ratio = hamming(base, other) / (8 * len(base))
        assert 0.45 < ratio < 0.55
        assert other_tag != _tag


def test_plaintext_bit_changes_one_body_bit_and_the_tag(hybrid_keys, monkeypatch):
    """With the nonce held constant, the body moves by one bit and the tag does not.

    AES-GCM is counter mode. Knowing a plaintext and ciphertext pair predicts the
    body of a one-bit edit, and does not predict the tag. Tamper tests reject
    that predicted body when it is paired with the old tag.
    """
    public, _private, shared = hybrid_keys
    install_fixed_kem(monkeypatch)
    install_constant_random(monkeypatch)
    plain = bytes(range(64))
    body, tag = _sealed_body(plain, public, shared)
    for bit in (0, 200, len(plain) * 8 - 1):
        moved, moved_tag = _sealed_body(flip_bit(plain, bit), public, shared)
        assert moved == flip_bit(body, bit)
        assert hamming(body, moved) == 1
        assert 32 <= hamming(tag, moved_tag) <= 96


def test_fresh_seal_of_a_nearby_plaintext_is_not_a_one_bit_edit(hybrid_keys):
    public, private, shared = hybrid_keys
    message = "k" * 256
    first = seal_text(message, public, shared)
    second = seal_text(message[:-1] + "q", public, shared)
    left = field_bytes(first.bundle_json, "ct")
    right = field_bytes(second.bundle_json, "ct")
    assert hamming(left, right) / (8 * len(left)) > 0.40
    assert first.bundle_json != second.bundle_json
    assert shared not in first.bundle_json
    assert private not in first.bundle_json


def test_known_pair_does_not_open_another_message(hybrid_keys):
    public, private, shared = hybrid_keys
    known = seal_file(b"known plaintext", "a.bin", public, shared)
    other = seal_file(b"known plaintexu", "a.bin", public, shared)
    assert open_file(known, private, shared)[0] == b"known plaintext"
    assert known != other
    forged = bytearray(other)
    forged[-1] ^= 0x01
    with pytest.raises(HybridError):
        open_file(bytes(forged), private, shared)


def test_shared_key_bit_flips_about_half_the_mixer_output():
    seed = bytes(range(32))
    salt = bytes(range(32, 64))
    psk = bytes(range(64, 96))
    base = mix_seed(seed, psk, salt, _CURVE, 2, 3, 3).mixed
    ratios = []
    for bit in range(0, 256, 8):
        other = mix_seed(seed, flip_bit(psk, bit), salt, _CURVE, 2, 3, 3).mixed
        ratios.append(hamming(base, other) / 256)
        assert 0.30 < ratios[-1] < 0.70
    assert 0.45 < sum(ratios) / len(ratios) < 0.55


def test_one_seed_bit_still_changes_the_mixer_output():
    seed = bytes(range(32))
    salt = bytes(range(32, 64))
    psk = bytes(range(64, 96))
    base = mix_seed(seed, psk, salt, _CURVE, 2, 3, 3).mixed
    for bit in range(256):
        other = mix_seed(flip_bit(seed, bit), psk, salt, _CURVE, 2, 3, 3).mixed
        assert hamming(base, other) >= 1
