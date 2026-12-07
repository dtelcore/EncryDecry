"""Checks from docs/example.md and the invalid-input cases."""

import pytest

from encrydecry.cipher import (
    CipherError,
    decode_text,
    decrypt,
    derive_keys,
    encode_text,
    encrypt,
)


def test_tiny_example_keys_encrypt_and_decrypt():
    keys = derive_keys(3, 11, 3)

    assert keys.n == 33
    assert keys.phi == 20
    assert keys.d == 7
    assert keys.ok
    assert encrypt(5, 3, keys.n) == 26
    assert decrypt(26, keys.d, keys.n) == 5


def test_text_round_trip_when_message_fits():
    keys = derive_keys(251, 257, 3)
    assert keys.ok
    assert keys.n is not None and keys.d is not None

    message = "hi"
    encoded = encode_text(message, keys.n)
    ciphertext = encrypt(encoded, 3, keys.n)
    recovered = decrypt(ciphertext, keys.d, keys.n)

    assert decode_text(recovered) == message


def test_text_rejected_when_message_does_not_fit():
    with pytest.raises(CipherError):
        encode_text("hello", 33)


def test_non_prime_p_still_reports_modulus():
    keys = derive_keys(4, 11, 7)

    assert keys.n == 44
    assert keys.phi == 30
    assert keys.p_prime is False
    assert keys.d is not None
    assert keys.ok is False


def test_e_not_coprime_keeps_n_and_phi_without_inverse():
    keys = derive_keys(3, 11, 4)

    assert keys.n == 33
    assert keys.phi == 20
    assert keys.coprime is False
    assert keys.d is None
    assert any("not coprime" in issue for issue in keys.issues)


def test_message_equal_to_modulus_is_rejected():
    with pytest.raises(CipherError):
        encrypt(33, 3, 33)
