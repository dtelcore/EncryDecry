"""A wrong shared key or private key fails closed and does not return the plaintext."""

import pytest

from encrydecry.hybrid import HybridError
from encrydecry.kem import generate_keypair, ratchet_shared_key
from tests.supertest.support import flip_bit, open_text, seal_text

_SECRET = "super-secret-phrase"


def _assert_closed(exc: pytest.ExceptionInfo[HybridError]) -> None:
    text = str(exc.value)
    assert _SECRET not in text
    assert "super-secret" not in text


def test_wrong_shared_key_is_rejected(hybrid_keys):
    public, private, shared = hybrid_keys
    sealed = seal_text(_SECRET, public, shared)
    wrong = bytearray(bytes.fromhex(shared))
    wrong[0] ^= 0x01
    with pytest.raises(HybridError) as exc:
        open_text(sealed.bundle_json, public, private, wrong.hex())
    _assert_closed(exc)


def test_passphrase_and_ratchet_are_rejected(hybrid_keys):
    public, private, _shared = hybrid_keys
    phrase = "correct horse battery staple"
    sealed = seal_text(_SECRET, public, phrase)
    with pytest.raises(HybridError) as exc:
        open_text(sealed.bundle_json, public, private, phrase + "!")
    _assert_closed(exc)
    with pytest.raises(HybridError) as exc:
        open_text(sealed.bundle_json, public, private, ratchet_shared_key(phrase))
    _assert_closed(exc)


def test_wrong_private_key_is_rejected(hybrid_keys):
    public, _private, shared = hybrid_keys
    sealed = seal_text(_SECRET, public, shared)
    _other_public, other_private = generate_keypair()
    with pytest.raises(HybridError) as exc:
        open_text(sealed.bundle_json, public, other_private, shared)
    _assert_closed(exc)


def test_empty_and_blank_shared_keys_are_rejected(hybrid_keys):
    public, private, shared = hybrid_keys
    sealed = seal_text(_SECRET, public, shared)
    for blank in ("", "   "):
        with pytest.raises(HybridError) as exc:
            open_text(sealed.bundle_json, public, private, blank)
        _assert_closed(exc)


def test_one_bit_key_difference_does_not_recover_a_prefix(hybrid_keys):
    public, private, _shared = hybrid_keys
    raw = bytes(range(32))
    sealed = seal_text(_SECRET, public, raw.hex())
    for bit in (0, 128, 255):
        with pytest.raises(HybridError) as exc:
            open_text(sealed.bundle_json, public, private, flip_bit(raw, bit).hex())
        _assert_closed(exc)
