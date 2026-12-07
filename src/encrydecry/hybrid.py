"""Combined hybrid bench.

The geometric steps mix a 32-byte seed. ML-KEM-768, X25519, and the shared
key feed HKDF-SHA256, and AES-256-GCM seals the message. The braid, the
6-node graph, and the Calabi-Yau fold are mixers. SIKE is not used.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from encrydecry.cipher import is_prime
from encrydecry.kem import (
    HybridError,
    ciphertext_preview,
    decapsulate_seed,
    encapsulate_seed,
    generate_keypair,
    generate_shared_key,
    parse_shared_key,
    ratchet_shared_key,
)

DIM = 24
SCALE = 8
MAX_VISIBLE_BOUNCES = 12
MAX_BOUNCES = 100_000
MAX_PRIME_BITS = 16
SEED_LEN = 32
STRANDS = 4
ISO_NODES = 6
PREVIEW = 8
BUNDLE_VERSION = 2
FILE_MAGIC = b"EDHY"
FILE_VERSION = 1
_INFO = b"encrydecry-hybrid-aead-v2|"
_FILE_INFO = b"encrydecry-file-aead-v1|"
_HEADER_LIMIT = 65_536

EXAMPLE = {
    "prime": 17,
    "a": 1,
    "b": 0,
    "c": 1,
    "d": 1,
    "x1": 2,
    "x2": 3,
    "k": 3,
    "message": "hi",
}


@dataclass(frozen=True)
class Curve:
    prime: int
    a: int
    b: int
    c: int
    d: int


@dataclass(frozen=True)
class MixView:
    start: tuple[int, int]
    steps: tuple[tuple[int, int], ...]
    steps_hidden: int
    final_pair: tuple[int, int]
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
    mixed: bytes


@dataclass(frozen=True)
class HybridRun:
    message: str
    recovered_text: str
    matched: bool
    note: str
    readable: bool
    opened: bool
    bundle_json: str
    elapsed_ms: float
    seed_fp: str
    salt_fp: str
    psk_fp: str
    session_fp: str
    nonce_hex: str
    tag_hex: str
    start: tuple[int, int]
    steps: tuple[tuple[int, int], ...]
    steps_hidden: int
    final_pair: tuple[int, int]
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
    recovered_pair: tuple[int, int]
    kem_preview: tuple[int, ...]
    mixed_preview: tuple[int, ...]


def example_keys() -> dict[str, str]:
    public, private = generate_keypair()
    return {
        "public_key": public,
        "private_key": private,
        "shared_key": generate_shared_key(),
        "message": EXAMPLE["message"],
        **{key: str(value) for key, value in EXAMPLE.items() if key != "message"},
    }


def seal_message(
    message: str,
    public_key: str,
    shared_key: str,
    prime: int,
    a: int,
    b: int,
    c: int,
    d: int,
    x1: int,
    x2: int,
    k: int,
) -> HybridRun:
    started = time.perf_counter()
    parts = _seal_plain(message.encode("utf-8"), public_key, shared_key, prime, a, b, c, d, x1, x2, k)
    elapsed = (time.perf_counter() - started) * 1000
    return _run(
        message=message,
        recovered_text="",
        matched=True,
        note="Encrypted.",
        opened=False,
        bundle_json=_dump(parts.bundle),
        elapsed_ms=elapsed,
        seed=parts.seed,
        salt=parts.salt,
        psk=parts.psk,
        session=parts.session,
        nonce=parts.nonce,
        tag=parts.tag,
        view=parts.view,
        kem_preview=parts.preview,
    )


def open_bundle(
    bundle_text: str,
    public_key: str,
    private_key: str,
    shared_key: str,
    prime: int,
    a: int,
    b: int,
    c: int,
    d: int,
    x1: int,
    x2: int,
    k: int,
) -> HybridRun:
    started = time.perf_counter()
    try:
        parts = _open_plain(bundle_text, public_key, private_key, shared_key, prime, a, b, c, d, x1, x2, k)
        text = parts.plain.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HybridError("These keys do not open this ciphertext.") from exc
    seed, salt, psk, session = parts.seed, parts.salt, parts.psk, parts.session
    nonce, tag, mlkem_ct, view = parts.nonce, parts.tag, parts.mlkem_ct, parts.view
    elapsed = (time.perf_counter() - started) * 1000
    note = f"Recovered the text {text}." if text else "Recovered an empty message."
    return _run(
        message=text,
        recovered_text=text,
        matched=True,
        note=note,
        opened=True,
        bundle_json=bundle_text,
        elapsed_ms=elapsed,
        seed=seed,
        salt=salt,
        psk=psk,
        session=session,
        nonce=nonce,
        tag=tag,
        view=view,
        kem_preview=ciphertext_preview(mlkem_ct),
    )


def run_experiment(
    public_key: str,
    private_key: str,
    shared_key: str,
    message: str,
    prime: int,
    a: int,
    b: int,
    c: int,
    d: int,
    x1: int,
    x2: int,
    k: int,
) -> HybridRun:
    started = time.perf_counter()
    sealed = seal_message(message, public_key, shared_key, prime, a, b, c, d, x1, x2, k)
    opened = open_bundle(
        sealed.bundle_json, public_key, private_key, shared_key, prime, a, b, c, d, x1, x2, k
    )
    matched = opened.recovered_text == message
    elapsed = (time.perf_counter() - started) * 1000
    note = "Round-trip matched." if matched else "Round-trip did not match."
    return HybridRun(
        message=message,
        recovered_text=opened.recovered_text,
        matched=matched,
        note=note,
        readable=True,
        opened=True,
        bundle_json=sealed.bundle_json,
        elapsed_ms=elapsed,
        seed_fp=sealed.seed_fp,
        salt_fp=sealed.salt_fp,
        psk_fp=sealed.psk_fp,
        session_fp=sealed.session_fp,
        nonce_hex=sealed.nonce_hex,
        tag_hex=sealed.tag_hex,
        start=sealed.start,
        steps=sealed.steps,
        steps_hidden=sealed.steps_hidden,
        final_pair=sealed.final_pair,
        braid_shown=sealed.braid_shown,
        braid_hidden=sealed.braid_hidden,
        block_before=sealed.block_before,
        block_after=sealed.block_after,
        iso_shown=sealed.iso_shown,
        iso_hidden=sealed.iso_hidden,
        iso_shift=sealed.iso_shift,
        fold_before=sealed.fold_before,
        fold_after=sealed.fold_after,
        back_steps=sealed.back_steps,
        back_hidden=sealed.back_hidden,
        recovered_pair=sealed.recovered_pair,
        kem_preview=sealed.kem_preview,
        mixed_preview=sealed.mixed_preview,
    )


def seal_file(
    plain: bytes,
    name: str,
    public_key: str,
    shared_key: str,
    prime: int = EXAMPLE["prime"],
    a: int = EXAMPLE["a"],
    b: int = EXAMPLE["b"],
    c: int = EXAMPLE["c"],
    d: int = EXAMPLE["d"],
    x1: int = EXAMPLE["x1"],
    x2: int = EXAMPLE["x2"],
    k: int = EXAMPLE["k"],
) -> bytes:
    """Seal file bytes. The container stores the public mixer settings and the public key."""
    if not isinstance(plain, bytes):
        raise HybridError("File contents must be bytes.")
    label = str(name)
    parts = _seal_plain(
        plain,
        public_key,
        shared_key,
        prime,
        a,
        b,
        c,
        d,
        x1,
        x2,
        k,
        info=_FILE_INFO,
        extra=b"name\x00" + label.encode("utf-8"),
    )
    header = {
        "v": FILE_VERSION,
        "name": label,
        "public_key": public_key,
        "prime": prime,
        "a": a,
        "b": b,
        "c": c,
        "d": d,
        "x1": x1,
        "x2": x2,
        "k": k,
        "salt": parts.bundle["salt"],
        "mlkem_ct": parts.bundle["mlkem_ct"],
        "eph_x25519": parts.bundle["eph_x25519"],
        "wrapped_seed": parts.bundle["wrapped_seed"],
        "nonce": parts.bundle["nonce"],
        "tag": parts.bundle["tag"],
    }
    header_bytes = json.dumps(header, separators=(",", ":")).encode("utf-8")
    ciphertext = _unb64(parts.bundle["ct"])
    return FILE_MAGIC + bytes([FILE_VERSION]) + len(header_bytes).to_bytes(4, "big") + header_bytes + ciphertext


def open_file(blob: bytes, private_key: str, shared_key: str) -> tuple[bytes, str]:
    """Open a file container. Returns the original bytes and the stored file name."""
    header, ciphertext = _read_container(blob)
    bundle = {
        "v": BUNDLE_VERSION,
        "salt": header["salt"],
        "mlkem_ct": header["mlkem_ct"],
        "eph_x25519": header["eph_x25519"],
        "wrapped_seed": header["wrapped_seed"],
        "nonce": header["nonce"],
        "ct": _b64(ciphertext),
        "tag": header["tag"],
    }
    try:
        name = header["name"]
        public_key = header["public_key"]
        if not isinstance(name, str) or not isinstance(public_key, str):
            raise HybridError("This file is not an EncryDecry file.")
        parts = _open_plain(
            _dump(bundle),
            public_key,
            private_key,
            shared_key,
            int(header["prime"]),
            int(header["a"]),
            int(header["b"]),
            int(header["c"]),
            int(header["d"]),
            int(header["x1"]),
            int(header["x2"]),
            int(header["k"]),
            info=_FILE_INFO,
            extra=b"name\x00" + name.encode("utf-8"),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise HybridError("This file is not an EncryDecry file.") from exc
    return parts.plain, name


def _read_container(blob: bytes) -> tuple[dict, bytes]:
    if not isinstance(blob, bytes) or len(blob) < 9 or not blob.startswith(FILE_MAGIC):
        raise HybridError("This file is not an EncryDecry file.")
    if blob[4] != FILE_VERSION:
        raise HybridError("This file is not an EncryDecry file.")
    header_len = int.from_bytes(blob[5:9], "big")
    if header_len > _HEADER_LIMIT or len(blob) < 9 + header_len:
        raise HybridError("This file is not an EncryDecry file.")
    try:
        header = json.loads(blob[9 : 9 + header_len])
    except json.JSONDecodeError as exc:
        raise HybridError("This file is not an EncryDecry file.") from exc
    if not isinstance(header, dict) or header.get("v") != FILE_VERSION:
        raise HybridError("This file is not an EncryDecry file.")
    return header, blob[9 + header_len :]


def mix_seed(
    seed: bytes,
    psk: bytes,
    salt: bytes,
    curve: Curve,
    x1: int,
    x2: int,
    k: int,
) -> MixView:
    start = (x1 % curve.prime, x2 % curve.prime)
    points = walk(curve, start, k)
    final = points[-1]
    shown, hidden = _ends(points, k)
    back = walk_back(curve, final, k)
    back_shown, back_hidden = _ends(back, k)
    buf = bytearray(seed)
    stream = hmac.new(psk, b"mix\x00" + salt, hashlib.sha256).digest()
    for index, mask in enumerate(stream):
        buf[index] ^= mask
    buf[0] = (buf[0] + (final[0] & 255)) & 255
    buf[1] = (buf[1] + (final[1] & 255)) & 255
    word = braid_word(k)
    before = tuple(buf[:STRANDS])
    for offset in range(0, SEED_LEN, STRANDS):
        buf[offset : offset + STRANDS] = _apply_word(list(buf[offset : offset + STRANDS]), word)
    after = tuple(buf[:STRANDS])
    shift = iso_node(final[0], k)
    for index in range(SEED_LEN):
        buf[index] = (buf[index] + shift + index) & 255
    fold_before = (buf[0], buf[1], buf[2])
    _fold_inplace(buf)
    fold_after = (buf[0], buf[1], buf[2])
    iso_shown, iso_hidden = iso_preview(final[0], k)
    return MixView(
        start=start,
        steps=shown,
        steps_hidden=hidden,
        final_pair=final,
        braid_shown=word[:PREVIEW],
        braid_hidden=max(0, len(word) - PREVIEW),
        block_before=before,
        block_after=after,
        iso_shown=iso_shown,
        iso_hidden=iso_hidden,
        iso_shift=shift,
        fold_before=fold_before,
        fold_after=fold_after,
        back_steps=back_shown,
        back_hidden=back_hidden,
        mixed=bytes(buf),
    )


def unmix_seed(
    mixed: bytes,
    psk: bytes,
    salt: bytes,
    curve: Curve,
    x1: int,
    x2: int,
    k: int,
) -> bytes:
    start = (x1 % curve.prime, x2 % curve.prime)
    final = walk(curve, start, k)[-1]
    buf = bytearray(mixed)
    _unfold_inplace(buf)
    shift = iso_node(final[0], k)
    for index in range(SEED_LEN):
        buf[index] = (buf[index] - shift - index) & 255
    inverse = tuple(-generator for generator in reversed(braid_word(k)))
    for offset in range(0, SEED_LEN, STRANDS):
        buf[offset : offset + STRANDS] = _apply_word(list(buf[offset : offset + STRANDS]), inverse)
    buf[0] = (buf[0] - (final[0] & 255)) & 255
    buf[1] = (buf[1] - (final[1] & 255)) & 255
    stream = hmac.new(psk, b"mix\x00" + salt, hashlib.sha256).digest()
    for index, mask in enumerate(stream):
        buf[index] ^= mask
    return bytes(buf)


def polynomial(curve: Curve, x: int) -> int:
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


def braid_word(k: int) -> tuple[int, ...]:
    word = []
    for index in range(k):
        generator = (index % (STRANDS - 1)) + 1
        sign = 1 if index % 2 == 0 else -1
        word.append(sign * generator)
    return tuple(word)


def iso_node(start: int, steps: int) -> int:
    node = start % ISO_NODES
    pairs, rest = divmod(steps, 2)
    node = (node + 3 * pairs) % ISO_NODES
    if rest:
        node = (node + 1) % ISO_NODES
    return node


def iso_preview(start: int, k: int) -> tuple[tuple[int, ...], int]:
    if k <= PREVIEW:
        return tuple(iso_node(start, index) for index in range(k + 1)), 0
    shown = [iso_node(start, index) for index in range(PREVIEW)]
    shown.append(iso_node(start, k))
    return tuple(shown), k - PREVIEW


def _apply_word(block: list[int], word: tuple[int, ...]) -> list[int]:
    values = list(block)
    for generator in word:
        index = abs(generator) - 1
        left, right = values[index], values[index + 1]
        if generator > 0:
            values[index], values[index + 1] = right, (left + 1) & 255
        else:
            values[index], values[index + 1] = (right - 1) & 255, left
    return values


def _fold_inplace(buf: bytearray) -> None:
    for index in range(0, len(buf) - 2, 3):
        x, y, z = buf[index], buf[index + 1], buf[index + 2]
        buf[index] = y
        buf[index + 1] = z
        buf[index + 2] = (x + y * z + 1) & 255


def _unfold_inplace(buf: bytearray) -> None:
    for index in range(0, len(buf) - 2, 3):
        a, b, c = buf[index], buf[index + 1], buf[index + 2]
        buf[index] = (c - a * b - 1) & 255
        buf[index + 1] = a
        buf[index + 2] = b


@dataclass(frozen=True)
class _Parts:
    bundle: dict
    plain: bytes
    seed: bytes
    salt: bytes
    psk: bytes
    session: bytes
    nonce: bytes
    tag: bytes
    view: MixView
    preview: tuple[int, ...]
    mlkem_ct: bytes


def _seal_plain(
    plain: bytes,
    public_key: str,
    shared_key: str,
    prime: int,
    a: int,
    b: int,
    c: int,
    d: int,
    x1: int,
    x2: int,
    k: int,
    *,
    info: bytes = _INFO,
    extra: bytes = b"",
) -> _Parts:
    curve = _curve(prime, a, b, c, d, k)
    psk = parse_shared_key(shared_key)
    seed = os.urandom(SEED_LEN)
    salt = os.urandom(SEED_LEN)
    view = mix_seed(seed, psk, salt, curve, x1, x2, k)
    packed = encapsulate_seed(public_key, view.mixed, salt)
    nonce = os.urandom(12)
    transcript = _transcript(
        public_key,
        salt,
        packed.mlkem_ct,
        packed.eph_public,
        packed.wrapped_seed,
        curve,
        x1,
        x2,
        k,
        nonce,
        extra,
    )
    session = _session_key(
        packed.ss_pq, packed.ss_ecdh, view.mixed, seed, psk, salt, transcript, info
    )
    body = AESGCM(session).encrypt(nonce, plain, transcript)
    ciphertext, tag = body[:-16], body[-16:]
    bundle = _bundle(salt, packed.mlkem_ct, packed.eph_public, packed.wrapped_seed, nonce, ciphertext, tag)
    return _Parts(
        bundle=bundle,
        plain=plain,
        seed=seed,
        salt=salt,
        psk=psk,
        session=session,
        nonce=nonce,
        tag=tag,
        view=view,
        preview=packed.preview,
        mlkem_ct=packed.mlkem_ct,
    )


def _open_plain(
    bundle_text: str,
    public_key: str,
    private_key: str,
    shared_key: str,
    prime: int,
    a: int,
    b: int,
    c: int,
    d: int,
    x1: int,
    x2: int,
    k: int,
    *,
    info: bytes = _INFO,
    extra: bytes = b"",
) -> _Parts:
    curve = _curve(prime, a, b, c, d, k)
    psk = parse_shared_key(shared_key)
    if (public_key or "").strip() == "":
        raise HybridError("Public key is required.")
    bundle = _load(bundle_text)
    salt = _field(bundle, "salt")
    mlkem_ct = _field(bundle, "mlkem_ct")
    eph = _field(bundle, "eph_x25519")
    wrapped = _field(bundle, "wrapped_seed")
    nonce = _field(bundle, "nonce")
    ciphertext = _field(bundle, "ct")
    tag = _field(bundle, "tag")
    if len(salt) != SEED_LEN or len(nonce) != 12 or len(tag) != 16:
        raise HybridError("These keys do not open this ciphertext.")
    try:
        ss_pq, ss_ecdh, mixed = decapsulate_seed(private_key, mlkem_ct, eph, wrapped, salt)
        seed = unmix_seed(mixed, psk, salt, curve, x1, x2, k)
        transcript = _transcript(public_key, salt, mlkem_ct, eph, wrapped, curve, x1, x2, k, nonce, extra)
        session = _session_key(ss_pq, ss_ecdh, mixed, seed, psk, salt, transcript, info)
        plain = AESGCM(session).decrypt(nonce, ciphertext + tag, transcript)
    except (InvalidTag, HybridError) as exc:
        if isinstance(exc, HybridError) and "required" in str(exc):
            raise
        raise HybridError("These keys do not open this ciphertext.") from exc
    view = mix_seed(seed, psk, salt, curve, x1, x2, k)
    return _Parts(
        bundle=bundle,
        plain=plain,
        seed=seed,
        salt=salt,
        psk=psk,
        session=session,
        nonce=nonce,
        tag=tag,
        view=view,
        preview=ciphertext_preview(mlkem_ct),
        mlkem_ct=mlkem_ct,
    )


def _curve(prime: int, a: int, b: int, c: int, d: int, k: int) -> Curve:
    if prime <= 2:
        raise HybridError("Use a field prime greater than 2.")
    if prime.bit_length() > MAX_PRIME_BITS:
        raise HybridError(f"The field prime must be at most {MAX_PRIME_BITS} bits.")
    if not is_prime(prime):
        raise HybridError("The field prime must be a prime number.")
    if k < 0:
        raise HybridError("Bounce count k cannot be negative.")
    if k > MAX_BOUNCES:
        raise HybridError(f"Bounce count k must be at most {MAX_BOUNCES}.")
    return Curve(prime, a % prime, b % prime, c % prime, d % prime)


def _session_key(
    ss_pq: bytes,
    ss_ecdh: bytes,
    mixed: bytes,
    seed: bytes,
    psk: bytes,
    salt: bytes,
    transcript: bytes,
    info: bytes = _INFO,
) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=info + transcript,
    ).derive(ss_pq + ss_ecdh + mixed + seed + psk)


def _transcript(
    public_key: str,
    salt: bytes,
    mlkem_ct: bytes,
    eph: bytes,
    wrapped: bytes,
    curve: Curve,
    x1: int,
    x2: int,
    k: int,
    nonce: bytes,
    extra: bytes = b"",
) -> bytes:
    curve_bytes = f"{curve.prime},{curve.a},{curve.b},{curve.c},{curve.d},{x1},{x2},{k}".encode()
    parts = [public_key.encode("utf-8"), salt, mlkem_ct, eph, wrapped, curve_bytes, nonce]
    if extra:
        parts.append(extra)
    digest = hashlib.sha256()
    for part in parts:
        digest.update(len(part).to_bytes(4, "big"))
        digest.update(part)
    return digest.digest()


def _bundle(salt: bytes, mlkem_ct: bytes, eph: bytes, wrapped: bytes, nonce: bytes, ct: bytes, tag: bytes) -> dict:
    return {
        "v": BUNDLE_VERSION,
        "salt": _b64(salt),
        "mlkem_ct": _b64(mlkem_ct),
        "eph_x25519": _b64(eph),
        "wrapped_seed": _b64(wrapped),
        "nonce": _b64(nonce),
        "ct": _b64(ct),
        "tag": _b64(tag),
    }


def _dump(bundle: dict) -> str:
    return json.dumps(bundle, indent=2)


def _load(text: str) -> dict:
    try:
        bundle = json.loads(text)
    except json.JSONDecodeError as exc:
        raise HybridError("Ciphertext bundle is not valid.") from exc
    if not isinstance(bundle, dict) or bundle.get("v") != BUNDLE_VERSION:
        raise HybridError("Ciphertext bundle is not valid.")
    return bundle


def _field(bundle: dict, name: str) -> bytes:
    value = bundle.get(name)
    # AES-GCM ciphertext is empty exactly when the plaintext is empty.
    if not isinstance(value, str) or (value == "" and name != "ct"):
        raise HybridError("Ciphertext bundle is not valid.")
    try:
        return _unb64(value)
    except (ValueError, TypeError) as exc:
        raise HybridError("Ciphertext bundle is not valid.") from exc


def _b64(data: bytes) -> str:
    import base64

    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _unb64(text: str) -> bytes:
    import base64

    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _fp(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:8]


def _ends(points: list[tuple[int, int]], k: int) -> tuple[tuple[tuple[int, int], ...], int]:
    if k <= MAX_VISIBLE_BOUNCES:
        return tuple(points), 0
    return (points[0], points[-1]), k - 1


def _run(
    message: str,
    recovered_text: str,
    matched: bool,
    note: str,
    opened: bool,
    bundle_json: str,
    elapsed_ms: float,
    seed: bytes,
    salt: bytes,
    psk: bytes,
    session: bytes,
    nonce: bytes,
    tag: bytes,
    view: MixView,
    kem_preview: tuple[int, ...],
) -> HybridRun:
    return HybridRun(
        message=message,
        recovered_text=recovered_text,
        matched=matched,
        note=note,
        readable=True,
        opened=opened,
        bundle_json=bundle_json,
        elapsed_ms=elapsed_ms,
        seed_fp=_fp(seed),
        salt_fp=_fp(salt),
        psk_fp=_fp(psk),
        session_fp=_fp(session),
        nonce_hex=nonce.hex(),
        tag_hex=tag.hex(),
        start=view.start,
        steps=view.steps,
        steps_hidden=view.steps_hidden,
        final_pair=view.final_pair,
        braid_shown=view.braid_shown,
        braid_hidden=view.braid_hidden,
        block_before=view.block_before,
        block_after=view.block_after,
        iso_shown=view.iso_shown,
        iso_hidden=view.iso_hidden,
        iso_shift=view.iso_shift,
        fold_before=view.fold_before,
        fold_after=view.fold_after,
        back_steps=view.back_steps,
        back_hidden=view.back_hidden,
        recovered_pair=view.start,
        kem_preview=kem_preview,
        mixed_preview=tuple(view.mixed),
    )


__all__ = [
    "EXAMPLE",
    "HybridError",
    "HybridRun",
    "example_keys",
    "generate_keypair",
    "generate_shared_key",
    "open_bundle",
    "open_file",
    "ratchet_shared_key",
    "run_experiment",
    "seal_file",
    "seal_message",
]
