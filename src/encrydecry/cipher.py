"""Textbook RSA from docs/example.md.

encrypt and decrypt are the operations to replace when the method changes.
Everything else is key derivation, range checks, and integer/text conversion.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

# Deterministic Miller-Rabin bounds. Past the last bound, a fixed set of
# prime bases is used so the check stays reproducible for large inputs.
_MR_BOUNDS: tuple[tuple[int, tuple[int, ...]], ...] = (
    (2_047, (2,)),
    (1_373_653, (2, 3)),
    (25_326_001, (2, 3, 5)),
    (3_215_031_751, (2, 3, 5, 7)),
    (3_825_123_056_546_413_051, (2, 3, 5, 7, 11, 13, 17, 19, 23)),
    (
        318_665_857_834_031_151_167_461,
        (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37),
    ),
    (
        3_317_044_064_679_887_385_961_981,
        (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41),
    ),
)
_LARGE_BASES: tuple[int, ...] = (
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47,
    53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
)


class CipherError(Exception):
    """A message or ciphertext cannot be used with the current modulus."""


@dataclass(frozen=True)
class KeyStatus:
    """Derived values plus the checks that explain them.

    n and phi are filled whenever p and q are both greater than 1, even if a
    later check fails. d is filled only when e has a modular inverse.
    """

    n: int | None
    phi: int | None
    d: int | None
    p_prime: bool
    q_prime: bool
    distinct: bool
    e_in_range: bool
    coprime: bool
    inverse_exists: bool
    issues: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return not self.issues and self.d is not None and self.n is not None

    def status_line(self) -> str:
        flags = [
            "p prime" if self.p_prime else "p not prime",
            "q prime" if self.q_prime else "q not prime",
            "distinct" if self.distinct else "p = q",
            "e in range" if self.e_in_range else "e out of range",
            "coprime" if self.coprime else "not coprime",
            "inverse exists" if self.inverse_exists else "no inverse",
        ]
        line = " · ".join(flags)
        if self.issues:
            line = f"{line} — {'; '.join(self.issues)}"
        return line


def is_prime(n: int) -> bool:
    """Return True when n is a prime number."""
    if n <= 3:
        return n == 2 or n == 3
    if n % 2 == 0 or n % 3 == 0:
        return False

    i = 5
    while i * i <= n and i <= 257:
        if n % i == 0 or n % (i + 2) == 0:
            return False
        i += 6
    if n < 257 * 257:
        return True

    bases = _LARGE_BASES
    for limit, bound_bases in _MR_BOUNDS:
        if n < limit:
            bases = bound_bases
            break

    # n - 1 = 2^s * d, d odd.
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1

    for a in bases:
        if a % n == 0:
            continue
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def derive_keys(p: int, q: int, e: int) -> KeyStatus:
    """Derive n, φ(n), and d from primes p, q and public exponent e.

    d is the inverse of e modulo φ(n) = (p - 1)(q - 1), so e * d ≡ 1 (mod φ).
    Invalid inputs still return every value that can be computed.
    """
    p_prime = is_prime(p)
    q_prime = is_prime(q)
    distinct = p != q
    issues: list[str] = []

    if not p_prime:
        issues.append("p must be a prime greater than 1")
    if not q_prime:
        issues.append("q must be a prime greater than 1")
    if not distinct:
        issues.append("p and q must be distinct")

    n: int | None = None
    phi: int | None = None
    d: int | None = None
    e_in_range = False
    coprime = False
    inverse_exists = False

    if p > 1 and q > 1:
        n = p * q
        phi = (p - 1) * (q - 1)
        if phi > 1 and 1 < e < phi:
            e_in_range = True
            coprime = math.gcd(e, phi) == 1
            if coprime:
                d = pow(e, -1, phi)
                inverse_exists = True
            else:
                issues.append("e is not coprime with φ(n)")
        else:
            issues.append("e must satisfy 1 < e < φ(n)")

    return KeyStatus(
        n=n,
        phi=phi,
        d=d,
        p_prime=p_prime,
        q_prime=q_prime,
        distinct=distinct,
        e_in_range=e_in_range,
        coprime=coprime,
        inverse_exists=inverse_exists,
        issues=tuple(issues),
    )


def _require_residue(value: int, n: int, label: str) -> None:
    if n <= 1:
        raise CipherError("n must be greater than 1")
    if value < 0 or value >= n:
        raise CipherError(f"{label} must satisfy 0 ≤ {label} < n")


def encrypt(m: int, e: int, n: int) -> int:
    """c = m^e mod n."""
    _require_residue(m, n, "message")
    return pow(m, e, n)


def decrypt(c: int, d: int, n: int) -> int:
    """m = c^d mod n."""
    _require_residue(c, n, "ciphertext")
    return pow(c, d, n)


def encode_text(text: str, n: int) -> int:
    """Pack UTF-8 text into one integer m with 0 ≤ m < n.

    The integer is the big-endian byte value. An empty string is 0.
    Leading NUL bytes are not preserved, because they do not change the integer.
    """
    raw = text.encode("utf-8")
    m = int.from_bytes(raw, "big") if raw else 0
    _require_residue(m, n, "message")
    return m


def decode_text(m: int) -> str:
    """Turn a non-negative integer back into UTF-8 text."""
    if m < 0:
        raise CipherError("message must be non-negative")
    if m == 0:
        return ""
    length = (m.bit_length() + 7) // 8
    try:
        return m.to_bytes(length, "big").decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CipherError("decoded bytes are not valid UTF-8") from exc
