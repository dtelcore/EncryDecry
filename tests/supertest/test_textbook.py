"""Round-trips for the textbook RSA helpers in docs/example.md.

Those helpers are one modular exponentiation. They have no nonce and no
authentication tag, so the hybrid tests are the ones that require fresh
ciphertexts and tamper rejection. A passing run here means the arithmetic
round-trips. It does not make textbook RSA safe for real data.
"""

import random

import pytest

from encrydecry.cipher import (
    CipherError,
    decode_text,
    decrypt,
    derive_keys,
    encode_text,
    encrypt,
    is_prime,
)


def _next_prime(start: int) -> int:
    number = start | 1
    while not is_prime(number):
        number += 2
    return number


_P = _next_prime(1 << 140)
_Q = _next_prime((1 << 148) + 12_345)
_E = 65537
_KEYS = derive_keys(_P, _Q, _E)


def _round_trip_text(message: str) -> str:
    encoded = encode_text(message, _KEYS.n)
    return decode_text(decrypt(encrypt(encoded, _E, _KEYS.n), _KEYS.d, _KEYS.n))


def test_key_derivation_is_usable():
    assert _KEYS.ok
    assert _KEYS.n is not None and _KEYS.n.bit_length() > 264


@pytest.mark.parametrize(
    "message",
    ["", "a", "é", "你", "😀", "héllo 🌍", "a\x00b", *(["a" * size for size in (15, 16, 17, 31, 32, 33)])],
)
def test_text_that_fits_round_trips(message):
    number = int.from_bytes(message.encode(), "big") if message else 0
    assert number < _KEYS.n
    assert _round_trip_text(message) == message


def test_boundary_integers_round_trip():
    for message in (0, 1, _KEYS.n - 1, int.from_bytes(b"a" * 33, "big")):
        assert decrypt(encrypt(message, _E, _KEYS.n), _KEYS.d, _KEYS.n) == message


def test_same_inputs_repeat_the_ciphertext():
    """No nonce: the same message and key repeat the ciphertext."""
    message = encode_text("repeat", _KEYS.n)
    assert encrypt(message, _E, _KEYS.n) == encrypt(message, _E, _KEYS.n)


def test_oversized_text_raises_instead_of_truncating():
    with pytest.raises(CipherError):
        encode_text("A" * (1024 * 1024), _KEYS.n)
    with pytest.raises(CipherError):
        encode_text("A" * 64, _KEYS.n)


def test_leading_nul_is_not_preserved_by_the_integer_encoding():
    assert encode_text("\x00hi", _KEYS.n) == encode_text("hi", _KEYS.n)
    assert _round_trip_text("\x00hi") == "hi"


def test_wrong_exponent_does_not_return_the_message():
    message = encode_text("hello", _KEYS.n)
    cipher = encrypt(message, _E, _KEYS.n)
    assert decrypt(cipher, _KEYS.d, _KEYS.n) == message
    assert decrypt(cipher, _KEYS.d + 1, _KEYS.n) != message


def test_a_changed_ciphertext_is_not_detected():
    """A one-step change decrypts to a different integer. There is no tag."""
    message = encode_text("hello", _KEYS.n)
    cipher = encrypt(message, _E, _KEYS.n)
    assert decrypt((cipher + 1) % _KEYS.n, _KEYS.d, _KEYS.n) != message


def test_one_thousand_random_messages_and_keys_round_trip():
    rng = random.Random(20261202)
    primes = [number for number in range(3, 500) if is_prime(number)]
    opened = 0
    for _ in range(1000):
        first, second = rng.sample(primes, 2)
        phi = (first - 1) * (second - 1)
        exponent = rng.randint(2, phi - 1)
        status = derive_keys(first, second, exponent)
        if not status.ok:
            assert status.d is None
            continue
        message = rng.randrange(status.n)
        cipher = encrypt(message, exponent, status.n)
        assert 0 <= cipher < status.n
        assert decrypt(cipher, status.d, status.n) == message
        opened += 1
    assert opened > 200
