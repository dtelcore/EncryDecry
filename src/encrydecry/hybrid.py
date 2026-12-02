"""Experimental curve-then-lattice bench.

This is not a secure cipher. The curve step walks a pair of coordinates with
the polynomial of a genus-2 shape. The lattice step embeds that pair in 24
dimensions and adds bounded noise.

``SCALE`` is the diagonal of a stand-in generator matrix, not a Leech basis.
Replace ``generator_row`` when a real Leech generator is ready. Calabi-Yau
manifolds, braid groups, and supersingular isogenies are not implemented.
"""

from __future__ import annotations

from dataclasses import dataclass

from encrydecry.cipher import is_prime

DIM = 24
# Diagonal of the public 24D generator. Swap this for a Leech generator matrix.
SCALE = 8
MAX_VISIBLE_BOUNCES = 12
MAX_BOUNCES = 100_000

FUTURE_SLOTS = (
    "Calabi-Yau manifolds",
    "Braid groups",
    "Supersingular isogenies (not used; SIKE was broken)",
)

EXAMPLE = {
    "prime": 17,
    "a": 1,
    "b": 0,
    "c": 1,
    "d": 1,
    "x1": 2,
    "x2": 3,
    "k": 3,
    "bound": 1,
}


class HybridError(Exception):
    """The experiment inputs cannot be run."""


@dataclass(frozen=True)
class Curve:
    prime: int
    a: int
    b: int
    c: int
    d: int


@dataclass(frozen=True)
class HybridRun:
    start: tuple[int, int]
    steps: tuple[tuple[int, int], ...]
    steps_hidden: int
    final_pair: tuple[int, int]
    secret: tuple[int, ...]
    lattice: tuple[int, ...]
    noise: tuple[int, ...]
    ciphertext: tuple[int, ...]
    recovered_secret: tuple[int, ...]
    recovered_pair: tuple[int, int]
    matched: bool
    note: str


def generator_row(index: int) -> tuple[int, ...]:
    """One row of the stand-in public basis: ``SCALE`` on the diagonal."""
    row = [0] * DIM
    row[index] = SCALE
    return tuple(row)


def polynomial(curve: Curve, x: int) -> int:
    """x^5 + a x^3 + b x^2 + c x + d, the right-hand side of a genus-2 model."""
    p = curve.prime
    x %= p
    return (
        pow(x, 5, p)
        + curve.a * pow(x, 3, p)
        + curve.b * pow(x, 2, p)
        + curve.c * x
        + curve.d
    ) % p


def step_forward(curve: Curve, pair: tuple[int, int]) -> tuple[int, int]:
    x1, x2 = pair
    p = curve.prime
    return (x2 % p, (x1 + polynomial(curve, x2)) % p)


def step_backward(curve: Curve, pair: tuple[int, int]) -> tuple[int, int]:
    y1, y2 = pair
    p = curve.prime
    x2 = y1 % p
    x1 = (y2 - polynomial(curve, x2)) % p
    return (x1, x2)


def walk(curve: Curve, start: tuple[int, int], k: int) -> list[tuple[int, int]]:
    current = (start[0] % curve.prime, start[1] % curve.prime)
    points = [current]
    for _ in range(k):
        current = step_forward(curve, current)
        points.append(current)
    return points


def embed(pair: tuple[int, int]) -> tuple[int, ...]:
    secret = [0] * DIM
    secret[0] = pair[0]
    secret[1] = pair[1]
    return tuple(secret)


def noise_vector(bound: int) -> tuple[int, ...]:
    """Bounded noise on every coordinate. The pattern is fixed so a run can be repeated."""
    return tuple(((index % 3) - 1) * bound for index in range(DIM))


def lattice_encrypt(
    secret: tuple[int, ...], bound: int
) -> tuple[tuple[int, ...], tuple[int, ...], tuple[int, ...]]:
    noise = noise_vector(bound)
    lattice = tuple(SCALE * value for value in secret)
    ciphertext = tuple(point + err for point, err in zip(lattice, noise))
    return lattice, noise, ciphertext


def lattice_decrypt(ciphertext: tuple[int, ...]) -> tuple[int, ...]:
    if len(ciphertext) != DIM:
        raise HybridError(f"Ciphertext must have {DIM} integers.")
    return tuple(_round_div(value, SCALE) for value in ciphertext)


def run_experiment(
    prime: int,
    a: int,
    b: int,
    c: int,
    d: int,
    x1: int,
    x2: int,
    k: int,
    bound: int,
) -> HybridRun:
    if not is_prime(prime):
        raise HybridError("The field prime must be a prime number.")
    if prime <= 2:
        raise HybridError("Use a field prime greater than 2.")
    if k < 0:
        raise HybridError("Bounce count k cannot be negative.")
    if k > MAX_BOUNCES:
        raise HybridError(f"Bounce count k must be at most {MAX_BOUNCES}.")
    if bound < 0:
        raise HybridError("Noise bound cannot be negative.")

    curve = Curve(prime, a % prime, b % prime, c % prime, d % prime)
    start = (x1 % prime, x2 % prime)
    points = walk(curve, start, k)
    final_pair = points[-1]
    secret = embed(final_pair)
    lattice, noise, ciphertext = lattice_encrypt(secret, bound)
    recovered_secret = lattice_decrypt(ciphertext)
    recovered_final = (recovered_secret[0] % prime, recovered_secret[1] % prime)
    recovered = recovered_final
    for _ in range(k):
        recovered = step_backward(curve, recovered)

    matched = recovered == start and recovered_secret == secret
    if matched:
        note = "Round-trip matched."
    elif bound >= SCALE // 2:
        note = (
            f"Noise bound {bound} is too large for this basis "
            f"(coordinates must stay under {SCALE // 2}). Not a match."
        )
    else:
        note = "Round-trip did not match."

    if k <= MAX_VISIBLE_BOUNCES:
        shown = tuple(points)
        hidden = 0
    else:
        shown = (points[0], points[-1])
        hidden = k - 1

    return HybridRun(
        start=start,
        steps=shown,
        steps_hidden=hidden,
        final_pair=final_pair,
        secret=secret,
        lattice=lattice,
        noise=noise,
        ciphertext=ciphertext,
        recovered_secret=recovered_secret,
        recovered_pair=recovered,
        matched=matched,
        note=note,
    )


def decrypt_ciphertext(
    prime: int,
    a: int,
    b: int,
    c: int,
    d: int,
    k: int,
    ciphertext: tuple[int, ...],
) -> tuple[int, int]:
    """Snap a ciphertext back to the lattice, then undo ``k`` curve steps."""
    if not is_prime(prime) or prime <= 2:
        raise HybridError("The field prime must be a prime greater than 2.")
    if k < 0 or k > MAX_BOUNCES:
        raise HybridError("Bounce count k is out of range.")
    curve = Curve(prime, a % prime, b % prime, c % prime, d % prime)
    recovered = lattice_decrypt(ciphertext)
    pair = (recovered[0] % prime, recovered[1] % prime)
    for _ in range(k):
        pair = step_backward(curve, pair)
    return pair


def format_vector(values: tuple[int, ...]) -> str:
    return " ".join(str(value) for value in values)


def parse_vector(text: str) -> tuple[int, ...]:
    parts = text.replace(",", " ").split()
    if len(parts) != DIM:
        raise HybridError(f"Ciphertext must be {DIM} integers.")
    try:
        return tuple(int(part, 10) for part in parts)
    except ValueError as exc:
        raise HybridError("Ciphertext must be whole numbers.") from exc


def _round_div(value: int, scale: int) -> int:
    if value >= 0:
        return (value + scale // 2) // scale
    return -((-value + scale // 2) // scale)
