"""Experimental hybrid bench.

The pipeline is a lab model, not a secure cipher:

1. A genus-2 style walk on a pair of coordinates.
2. A 4-strand braid on the text bytes.
3. A walk on a 6-node supersingular graph. This is not SIKE.
4. A reversible 3-coordinate fold standing in for a Calabi-Yau pocket.
5. A 24-dimensional lattice with bounded noise.

``SCALE`` is the diagonal of a stand-in generator matrix, not a Leech basis.
Replace ``generator_row`` when a real Leech generator is ready.
"""

from __future__ import annotations

from dataclasses import dataclass

from encrydecry.cipher import is_prime

DIM = 24
# Diagonal of the public 24D generator. Swap this for a Leech generator matrix.
SCALE = 8
MAX_VISIBLE_BOUNCES = 12
MAX_BOUNCES = 100_000
TEXT_LIMIT = 20
STRANDS = 4
ISO_NODES = 6
PREVIEW = 8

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
    "message": "hi",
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
    message: str
    recovered_text: str
    readable: bool
    braid_shown: tuple[int, ...]
    braid_hidden: int
    block_before: tuple[int, ...]
    block_after: tuple[int, ...]
    iso_shown: tuple[int, ...]
    iso_hidden: int
    iso_shift: int
    fold_before: tuple[int, int, int]
    fold_after: tuple[int, int, int]
    back_steps: tuple[tuple[int, int], ...]
    back_hidden: int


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


def walk_back(curve: Curve, pair: tuple[int, int], k: int) -> list[tuple[int, int]]:
    current = (pair[0] % curve.prime, pair[1] % curve.prime)
    points = [current]
    for _ in range(k):
        current = step_backward(curve, current)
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


def braid_word(k: int) -> tuple[int, ...]:
    """Artin generators on 4 strands. Positive crosses over, negative under."""
    word = []
    for index in range(k):
        generator = (index % (STRANDS - 1)) + 1
        sign = 1 if index % 2 == 0 else -1
        word.append(sign * generator)
    return tuple(word)


def iso_node(start: int, steps: int) -> int:
    node = start % ISO_NODES
    for index in range(steps):
        node = (node + 1 + (index % 2)) % ISO_NODES
    return node


def iso_preview(start: int, k: int) -> tuple[tuple[int, ...], int]:
    if k <= PREVIEW:
        return tuple(iso_node(start, index) for index in range(k + 1)), 0
    shown = [iso_node(start, index) for index in range(PREVIEW)]
    shown.append(iso_node(start, k))
    return tuple(shown), k - PREVIEW


def fold3(x: int, y: int, z: int) -> tuple[int, int, int]:
    """Reversible pocket map. The inverse is ``unfold3``."""
    return (y, z, x + y * z + 1)


def unfold3(a: int, b: int, c: int) -> tuple[int, int, int]:
    return (c - a * b - 1, a, b)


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
    message: str = "",
) -> HybridRun:
    curve = _curve(prime, a, b, c, d, k, bound)
    return _forward(curve, x1, x2, k, bound, message)


def decrypt_ciphertext(
    prime: int,
    a: int,
    b: int,
    c: int,
    d: int,
    k: int,
    ciphertext: tuple[int, ...],
    x1: int = 0,
) -> tuple[int, int]:
    """Snap a ciphertext back to the lattice, then undo the private steps."""
    opened = open_ciphertext(prime, a, b, c, d, x1, k, ciphertext)
    return opened.recovered_pair


def open_ciphertext(
    prime: int,
    a: int,
    b: int,
    c: int,
    d: int,
    x1: int,
    k: int,
    ciphertext: tuple[int, ...],
) -> HybridRun:
    curve = _curve(prime, a, b, c, d, k, bound=0)
    if len(ciphertext) != DIM:
        raise HybridError(f"Ciphertext must have {DIM} integers.")
    vector = lattice_decrypt(ciphertext)
    text, start = _undo(curve, k, vector)
    if text is None or start is None:
        return _unreadable(ciphertext, vector)
    replay = _forward(curve, start[0], start[1], k, bound=0, message=text)
    if replay.secret != vector:
        return _unreadable(ciphertext, vector)
    note = (
        f"Recovered the text {text}."
        if text
        else f"Recovered the pair {start[0]}, {start[1]}."
    )
    lattice = tuple(SCALE * value for value in vector)
    noise = tuple(value - point for value, point in zip(ciphertext, lattice))
    return _copy(
        replay,
        note=note,
        matched=True,
        ciphertext=tuple(ciphertext),
        lattice=lattice,
        noise=noise,
        recovered_secret=vector,
    )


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


def _curve(prime: int, a: int, b: int, c: int, d: int, k: int, bound: int) -> Curve:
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
    return Curve(prime, a % prime, b % prime, c % prime, d % prime)


def _forward(curve: Curve, x1: int, x2: int, k: int, bound: int, message: str) -> HybridRun:
    raw = _encode(message)
    start = (x1 % curve.prime, x2 % curve.prime)
    points = walk(curve, start, k)
    final_pair = points[-1]
    braided = _braid_bytes(raw, braid_word(k))
    shift = iso_node(final_pair[0], k)
    shifted = tuple(value + shift + index for index, value in enumerate(braided))
    folded_bytes = _fold_bytes(shifted)
    fold_before = (final_pair[0], final_pair[1], len(message.encode("utf-8")))
    fold_after = fold3(*fold_before)
    secret_values = [0] * DIM
    secret_values[0], secret_values[1], secret_values[2] = fold_after
    for index, value in enumerate(folded_bytes):
        secret_values[4 + index] = value
    secret = tuple(secret_values)
    lattice, noise, ciphertext = lattice_encrypt(secret, bound)
    recovered_secret = lattice_decrypt(ciphertext)
    text, recovered = _undo(curve, k, recovered_secret)
    recovered_text = text or ""
    recovered_pair = recovered if recovered is not None else start
    matched = recovered_text == message and recovered_pair == start and recovered_secret == secret
    if matched:
        note = "Round-trip matched."
    elif bound >= SCALE // 2:
        note = (
            f"Noise bound {bound} is too large for this basis "
            f"(coordinates must stay under {SCALE // 2}). Not a match."
        )
    else:
        note = "Round-trip did not match."

    shown, hidden = _ends(points, k)
    back = walk_back(curve, final_pair, k)
    back_shown, back_hidden = _ends(back, k)
    braid = braid_word(k)
    iso_shown, iso_hidden = iso_preview(final_pair[0], k)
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
        recovered_pair=recovered_pair,
        matched=matched,
        note=note,
        message=message,
        recovered_text=recovered_text,
        readable=True,
        braid_shown=braid[:PREVIEW],
        braid_hidden=max(0, len(braid) - PREVIEW),
        block_before=raw[:STRANDS],
        block_after=braided[:STRANDS],
        iso_shown=iso_shown,
        iso_hidden=iso_hidden,
        iso_shift=shift,
        fold_before=fold_before,
        fold_after=fold_after,
        back_steps=back_shown,
        back_hidden=back_hidden,
    )


def _undo(
    curve: Curve, k: int, secret: tuple[int, ...]
) -> tuple[str | None, tuple[int, int] | None]:
    header = unfold3(secret[0], secret[1], secret[2])
    length = header[2]
    folded = list(secret[4 : 4 + TEXT_LIMIT])
    if len(folded) < TEXT_LIMIT:
        return None, None
    final = (header[0], header[1])
    shifted = _unfold_bytes(folded)
    shift = iso_node(final[0], k)
    braided = [value - shift - index for index, value in enumerate(shifted)]
    raw = _unbraid_bytes(braided, braid_word(k))
    if not 0 <= length <= TEXT_LIMIT:
        return None, None
    blob = raw[:length]
    if any(byte < 0 or byte > 255 for byte in blob):
        return None, None
    try:
        text = bytes(blob).decode("utf-8")
    except UnicodeDecodeError:
        return None, None
    if len(text.encode("utf-8")) != length:
        return None, None
    if final[0] < 0 or final[1] < 0:
        return None, None
    start = walk_back(curve, (final[0] % curve.prime, final[1] % curve.prime), k)[-1]
    if (final[0] % curve.prime, final[1] % curve.prime) != (final[0], final[1]):
        return None, None
    return text, start


def _encode(message: str) -> tuple[int, ...]:
    raw = message.encode("utf-8")
    if len(raw) > TEXT_LIMIT:
        raise HybridError(f"Text must be at most {TEXT_LIMIT} bytes.")
    return tuple(list(raw) + [0] * (TEXT_LIMIT - len(raw)))


def _braid_bytes(data: tuple[int, ...] | list[int], word: tuple[int, ...]) -> tuple[int, ...]:
    values = list(data)
    for start in range(0, len(values), STRANDS):
        block = values[start : start + STRANDS]
        if len(block) < STRANDS:
            break
        values[start : start + STRANDS] = _apply_word(block, word)
    return tuple(values)


def _unbraid_bytes(data: list[int], word: tuple[int, ...]) -> list[int]:
    inverse = tuple(-generator for generator in reversed(word))
    return list(_braid_bytes(data, inverse))


def _apply_word(block: list[int], word: tuple[int, ...]) -> list[int]:
    values = list(block)
    for generator in word:
        index = abs(generator) - 1
        left, right = values[index], values[index + 1]
        if generator > 0:
            values[index], values[index + 1] = right, left + 1
        else:
            values[index], values[index + 1] = right - 1, left
    return values


def _fold_bytes(data: tuple[int, ...]) -> tuple[int, ...]:
    values = list(data)
    for index in range(0, len(values) - 2, 3):
        values[index : index + 3] = fold3(*values[index : index + 3])
    return tuple(values)


def _unfold_bytes(data: list[int]) -> list[int]:
    values = list(data)
    for index in range(0, len(values) - 2, 3):
        values[index : index + 3] = unfold3(*values[index : index + 3])
    return values


def _ends(points: list[tuple[int, int]], k: int) -> tuple[tuple[tuple[int, int], ...], int]:
    if k <= MAX_VISIBLE_BOUNCES:
        return tuple(points), 0
    return (points[0], points[-1]), k - 1


def _unreadable(ciphertext: tuple[int, ...], vector: tuple[int, ...]) -> HybridRun:
    empty = (0, 0)
    return HybridRun(
        start=empty,
        steps=(),
        steps_hidden=0,
        final_pair=empty,
        secret=vector,
        lattice=(),
        noise=(),
        ciphertext=tuple(ciphertext),
        recovered_secret=vector,
        recovered_pair=empty,
        matched=False,
        note="These parameters do not open this ciphertext.",
        message="",
        recovered_text="",
        readable=False,
        braid_shown=(),
        braid_hidden=0,
        block_before=(),
        block_after=(),
        iso_shown=(),
        iso_hidden=0,
        iso_shift=0,
        fold_before=(0, 0, 0),
        fold_after=(0, 0, 0),
        back_steps=(),
        back_hidden=0,
    )


def _copy(
    report: HybridRun,
    note: str,
    matched: bool,
    ciphertext: tuple[int, ...] | None = None,
    lattice: tuple[int, ...] | None = None,
    noise: tuple[int, ...] | None = None,
    recovered_secret: tuple[int, ...] | None = None,
) -> HybridRun:
    return HybridRun(
        start=report.start,
        steps=report.steps,
        steps_hidden=report.steps_hidden,
        final_pair=report.final_pair,
        secret=report.secret,
        lattice=report.lattice if lattice is None else lattice,
        noise=report.noise if noise is None else noise,
        ciphertext=report.ciphertext if ciphertext is None else ciphertext,
        recovered_secret=report.recovered_secret if recovered_secret is None else recovered_secret,
        recovered_pair=report.recovered_pair,
        matched=matched,
        note=note,
        message=report.message,
        recovered_text=report.recovered_text,
        readable=report.readable,
        braid_shown=report.braid_shown,
        braid_hidden=report.braid_hidden,
        block_before=report.block_before,
        block_after=report.block_after,
        iso_shown=report.iso_shown,
        iso_hidden=report.iso_hidden,
        iso_shift=report.iso_shift,
        fold_before=report.fold_before,
        fold_after=report.fold_after,
        back_steps=report.back_steps,
        back_hidden=report.back_hidden,
    )


def _round_div(value: int, scale: int) -> int:
    if value >= 0:
        return (value + scale // 2) // scale
    return -((-value + scale // 2) // scale)
