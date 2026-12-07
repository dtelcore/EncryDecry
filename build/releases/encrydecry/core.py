"""Hybrid file seal used by the EncryDecry release.

The message bytes are encrypted with AES-256-GCM. The session key is
HKDF-SHA256 over ML-KEM-768, X25519, the shared key, and a mixed 32-byte
seed. The curve, braid, graph, and fold only mix that seed.

This module opens containers produced by the lab's ``seal_file``.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pqcrypto.kem.ml_kem_768 import decaps, encaps, keygen

SEED_LEN = 32
STRANDS = 4
ISO_NODES = 6
MAX_BOUNCES = 100_000
MAX_PRIME_BITS = 16
FILE_MAGIC = b"EDHY"
FILE_VERSION = 1
HEADER_LIMIT = 65_536
FILE_INFO = b"encrydecry-file-aead-v1|"
WRAP_INFO = b"encrydecry-seed-wrap-v1"
PK_MARK = "pk1."
SK_MARK = "sk1."
MLKEM_PK = 1184
MLKEM_SK = 2400
X_LEN = 32

EXAMPLE = {
    "prime": 17,
    "a": 1,
    "b": 0,
    "c": 1,
    "d": 1,
    "x1": 2,
    "x2": 3,
    "k": 3,
}


class HybridError(Exception):
    """The keys or the container cannot be used."""


@dataclass(frozen=True)
class Curve:
    prime: int
    a: int
    b: int
    c: int
    d: int


@dataclass(frozen=True)
class Sealed:
    session: bytes
    salt: bytes
    nonce: bytes
    tag: bytes
    ciphertext: bytes
    public_key: str
    prime: int
    a: int
    b: int
    c: int
    d: int
    x1: int
    x2: int
    k: int
    salt_b64: str
    mlkem_ct_b64: str
    eph_b64: str
    wrapped_b64: str


def generate_keypair() -> tuple[str, str]:
    """Return ``(public_key, private_key)`` text. The shared key is not inside either."""
    mlkem_pk, mlkem_sk = keygen()
    x_sk = X25519PrivateKey.generate()
    public = PK_MARK + _b64(bytes(mlkem_pk) + _public_bytes(x_sk.public_key()))
    private = SK_MARK + _b64(bytes(mlkem_sk) + _private_bytes(x_sk))
    return public, private


def parse_shared_key(shared_key: str) -> bytes:
    text = (shared_key or "").strip()
    if text == "":
        raise HybridError("Shared key is required.")
    if len(text) == 64 and all(char in "0123456789abcdefABCDEF" for char in text):
        return bytes.fromhex(text)
    return hashlib.sha256(text.encode("utf-8")).digest()


def mix_bytes(
    seed: bytes,
    psk: bytes,
    salt: bytes,
    prime: int,
    a: int,
    b: int,
    c: int,
    d: int,
    x1: int,
    x2: int,
    k: int,
) -> bytes:
    curve = curve_for(prime, a, b, c, d, k)
    final = _walk(curve, (x1 % curve.prime, x2 % curve.prime), k)[-1]
    buf = bytearray(seed)
    stream = hmac.new(psk, b"mix\x00" + salt, hashlib.sha256).digest()
    for index, mask in enumerate(stream):
        buf[index] ^= mask
    buf[0] = (buf[0] + (final[0] & 255)) & 255
    buf[1] = (buf[1] + (final[1] & 255)) & 255
    word = _braid_word(k)
    for offset in range(0, SEED_LEN, STRANDS):
        buf[offset : offset + STRANDS] = _apply_word(list(buf[offset : offset + STRANDS]), word)
    shift = _iso_node(final[0], k)
    for index in range(SEED_LEN):
        buf[index] = (buf[index] + shift + index) & 255
    _fold(buf)
    return bytes(buf)


def unmix_bytes(
    mixed: bytes,
    psk: bytes,
    salt: bytes,
    prime: int,
    a: int,
    b: int,
    c: int,
    d: int,
    x1: int,
    x2: int,
    k: int,
) -> bytes:
    curve = curve_for(prime, a, b, c, d, k)
    final = _walk(curve, (x1 % curve.prime, x2 % curve.prime), k)[-1]
    buf = bytearray(mixed)
    _unfold(buf)
    shift = _iso_node(final[0], k)
    for index in range(SEED_LEN):
        buf[index] = (buf[index] - shift - index) & 255
    inverse = tuple(-generator for generator in reversed(_braid_word(k)))
    for offset in range(0, SEED_LEN, STRANDS):
        buf[offset : offset + STRANDS] = _apply_word(list(buf[offset : offset + STRANDS]), inverse)
    buf[0] = (buf[0] - (final[0] & 255)) & 255
    buf[1] = (buf[1] - (final[1] & 255)) & 255
    stream = hmac.new(psk, b"mix\x00" + salt, hashlib.sha256).digest()
    for index, mask in enumerate(stream):
        buf[index] ^= mask
    return bytes(buf)


def seal_plain(
    plain: bytes,
    public_key: str,
    shared_key: str,
    *,
    info: bytes,
    extra: bytes,
    prime: int = EXAMPLE["prime"],
    a: int = EXAMPLE["a"],
    b: int = EXAMPLE["b"],
    c: int = EXAMPLE["c"],
    d: int = EXAMPLE["d"],
    x1: int = EXAMPLE["x1"],
    x2: int = EXAMPLE["x2"],
    k: int = EXAMPLE["k"],
) -> Sealed:
    if not isinstance(plain, bytes):
        raise HybridError("The plaintext must be bytes.")
    curve = curve_for(prime, a, b, c, d, k)
    psk = parse_shared_key(shared_key)
    seed = os.urandom(SEED_LEN)
    salt = os.urandom(SEED_LEN)
    mixed = mix_bytes(seed, psk, salt, prime, a, b, c, d, x1, x2, k)
    mlkem_ct, eph, ss_pq, ss_ecdh, wrapped = _encapsulate(public_key, mixed, salt)
    nonce = os.urandom(12)
    transcript = _transcript(public_key, salt, mlkem_ct, eph, wrapped, curve, x1, x2, k, nonce, extra)
    session = _session_key(ss_pq, ss_ecdh, mixed, seed, psk, salt, transcript, info)
    body = AESGCM(session).encrypt(nonce, plain, transcript)
    ciphertext, tag = body[:-16], body[-16:]
    return Sealed(
        session=session,
        salt=salt,
        nonce=nonce,
        tag=tag,
        ciphertext=ciphertext,
        public_key=public_key,
        prime=prime,
        a=a,
        b=b,
        c=c,
        d=d,
        x1=x1,
        x2=x2,
        k=k,
        salt_b64=_b64(salt),
        mlkem_ct_b64=_b64(mlkem_ct),
        eph_b64=_b64(eph),
        wrapped_b64=_b64(wrapped),
    )


def open_plain(
    public_key: str,
    private_key: str,
    shared_key: str,
    salt_b64: str,
    mlkem_ct_b64: str,
    eph_b64: str,
    wrapped_b64: str,
    nonce_b64: str,
    tag_b64: str,
    ciphertext: bytes,
    *,
    info: bytes,
    extra: bytes,
    prime: int,
    a: int,
    b: int,
    c: int,
    d: int,
    x1: int,
    x2: int,
    k: int,
) -> tuple[bytes, bytes, bytes]:
    """Return ``(plaintext, session_key, salt)``."""
    curve = curve_for(prime, a, b, c, d, k)
    psk = parse_shared_key(shared_key)
    if (public_key or "").strip() == "":
        raise HybridError("Public key is required.")
    try:
        salt = _unb64(salt_b64)
        mlkem_ct = _unb64(mlkem_ct_b64)
        eph = _unb64(eph_b64)
        wrapped = _unb64(wrapped_b64)
        nonce = _unb64(nonce_b64)
        tag = _unb64(tag_b64)
    except (ValueError, TypeError) as exc:
        raise HybridError("These keys do not open this ciphertext.") from exc
    if len(salt) != SEED_LEN or len(nonce) != 12 or len(tag) != 16:
        raise HybridError("These keys do not open this ciphertext.")
    try:
        ss_pq, ss_ecdh, mixed = _decapsulate(private_key, mlkem_ct, eph, wrapped, salt)
        seed = unmix_bytes(mixed, psk, salt, prime, a, b, c, d, x1, x2, k)
        transcript = _transcript(public_key, salt, mlkem_ct, eph, wrapped, curve, x1, x2, k, nonce, extra)
        session = _session_key(ss_pq, ss_ecdh, mixed, seed, psk, salt, transcript, info)
        plain = AESGCM(session).decrypt(nonce, ciphertext + tag, transcript)
    except (InvalidTag, HybridError) as exc:
        if isinstance(exc, HybridError) and "required" in str(exc):
            raise
        raise HybridError("These keys do not open this ciphertext.") from exc
    return plain, session, salt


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
    label = str(name)
    sealed = seal_plain(
        plain,
        public_key,
        shared_key,
        info=FILE_INFO,
        extra=b"name\x00" + label.encode("utf-8"),
        prime=prime,
        a=a,
        b=b,
        c=c,
        d=d,
        x1=x1,
        x2=x2,
        k=k,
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
        "salt": sealed.salt_b64,
        "mlkem_ct": sealed.mlkem_ct_b64,
        "eph_x25519": sealed.eph_b64,
        "wrapped_seed": sealed.wrapped_b64,
        "nonce": _b64(sealed.nonce),
        "tag": _b64(sealed.tag),
    }
    raw = json.dumps(header, separators=(",", ":")).encode("utf-8")
    return FILE_MAGIC + bytes([FILE_VERSION]) + len(raw).to_bytes(4, "big") + raw + sealed.ciphertext


def open_file(blob: bytes, private_key: str, shared_key: str) -> tuple[bytes, str]:
    header, ciphertext = read_file_container(blob)
    try:
        name = header["name"]
        public_key = header["public_key"]
        if not isinstance(name, str) or not isinstance(public_key, str):
            raise HybridError("This file is not an EncryDecry file.")
        plain, _session, _salt = open_plain(
            public_key,
            private_key,
            shared_key,
            header["salt"],
            header["mlkem_ct"],
            header["eph_x25519"],
            header["wrapped_seed"],
            header["nonce"],
            header["tag"],
            ciphertext,
            info=FILE_INFO,
            extra=b"name\x00" + name.encode("utf-8"),
            prime=int(header["prime"]),
            a=int(header["a"]),
            b=int(header["b"]),
            c=int(header["c"]),
            d=int(header["d"]),
            x1=int(header["x1"]),
            x2=int(header["x2"]),
            k=int(header["k"]),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise HybridError("This file is not an EncryDecry file.") from exc
    return plain, name


def read_file_container(blob: bytes) -> tuple[dict, bytes]:
    if not isinstance(blob, bytes) or len(blob) < 9 or not blob.startswith(FILE_MAGIC) or blob[4] != FILE_VERSION:
        raise HybridError("This file is not an EncryDecry file.")
    header_len = int.from_bytes(blob[5:9], "big")
    if header_len > HEADER_LIMIT or len(blob) < 9 + header_len:
        raise HybridError("This file is not an EncryDecry file.")
    try:
        header = json.loads(blob[9 : 9 + header_len])
    except json.JSONDecodeError as exc:
        raise HybridError("This file is not an EncryDecry file.") from exc
    if not isinstance(header, dict) or header.get("v") != FILE_VERSION:
        raise HybridError("This file is not an EncryDecry file.")
    return header, blob[9 + header_len :]


def curve_for(prime: int, a: int, b: int, c: int, d: int, k: int) -> Curve:
    if prime <= 2:
        raise HybridError("Use a field prime greater than 2.")
    if prime.bit_length() > MAX_PRIME_BITS:
        raise HybridError(f"The field prime must be at most {MAX_PRIME_BITS} bits.")
    if not _is_prime(prime):
        raise HybridError("The field prime must be a prime number.")
    if k < 0:
        raise HybridError("Bounce count k cannot be negative.")
    if k > MAX_BOUNCES:
        raise HybridError(f"Bounce count k must be at most {MAX_BOUNCES}.")
    return Curve(prime, a % prime, b % prime, c % prime, d % prime)


def _encapsulate(public_key: str, mixed: bytes, salt: bytes) -> tuple[bytes, bytes, bytes, bytes, bytes]:
    if len(mixed) != 32 or len(salt) != 32:
        raise HybridError("The mixed seed must be 32 bytes.")
    mlkem_pk, x_pk = _parse_public(public_key)
    mlkem_ct, ss_pq = encaps(mlkem_pk)
    mlkem_ct, ss_pq = bytes(mlkem_ct), bytes(ss_pq)
    eph = X25519PrivateKey.generate()
    ss_ecdh = eph.exchange(X25519PublicKey.from_public_bytes(x_pk))
    eph_public = _public_bytes(eph.public_key())
    wrap_key = _hkdf(ss_pq + ss_ecdh, salt, WRAP_INFO)
    wrap_nonce = os.urandom(12)
    wrapped = wrap_nonce + AESGCM(wrap_key).encrypt(wrap_nonce, mixed, salt)
    return mlkem_ct, eph_public, ss_pq, ss_ecdh, wrapped


def _decapsulate(
    private_key: str,
    mlkem_ct: bytes,
    eph_public: bytes,
    wrapped: bytes,
    salt: bytes,
) -> tuple[bytes, bytes, bytes]:
    mlkem_sk, x_sk = _parse_private(private_key)
    if len(eph_public) != X_LEN or len(salt) != 32 or len(wrapped) < 12 + 16:
        raise HybridError("These keys do not open this ciphertext.")
    try:
        ss_pq = bytes(decaps(mlkem_sk, mlkem_ct))
        ss_ecdh = X25519PrivateKey.from_private_bytes(x_sk).exchange(
            X25519PublicKey.from_public_bytes(eph_public)
        )
        wrap_key = _hkdf(ss_pq + ss_ecdh, salt, WRAP_INFO)
        mixed = AESGCM(wrap_key).decrypt(wrapped[:12], wrapped[12:], salt)
    except (InvalidTag, ValueError, TypeError) as exc:
        raise HybridError("These keys do not open this ciphertext.") from exc
    return ss_pq, ss_ecdh, mixed


def _session_key(
    ss_pq: bytes,
    ss_ecdh: bytes,
    mixed: bytes,
    seed: bytes,
    psk: bytes,
    salt: bytes,
    transcript: bytes,
    info: bytes,
) -> bytes:
    return _hkdf(ss_pq + ss_ecdh + mixed + seed + psk, salt, info + transcript)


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
    extra: bytes,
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


def _hkdf(ikm: bytes, salt: bytes | None, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(ikm)


def _parse_public(public_key: str) -> tuple[bytes, bytes]:
    raw = _decode_marked(public_key, PK_MARK, "Public key")
    if len(raw) != MLKEM_PK + X_LEN:
        raise HybridError("Public key is not a hybrid ML-KEM-768 key.")
    return raw[:MLKEM_PK], raw[MLKEM_PK:]


def _parse_private(private_key: str) -> tuple[bytes, bytes]:
    text = (private_key or "").strip()
    if text == "":
        raise HybridError("Private key is required.")
    raw = _decode_marked(text, SK_MARK, "Private key")
    if len(raw) != MLKEM_SK + X_LEN:
        raise HybridError("Private key is not a hybrid ML-KEM-768 key.")
    return raw[:MLKEM_SK], raw[MLKEM_SK:]


def _decode_marked(text: str, mark: str, label: str) -> bytes:
    stripped = (text or "").strip()
    if stripped == "":
        raise HybridError(f"{label} is required.")
    if not stripped.startswith(mark):
        raise HybridError(f"{label} is not a hybrid ML-KEM-768 key.")
    try:
        return _unb64(stripped[len(mark) :])
    except (ValueError, TypeError) as exc:
        raise HybridError(f"{label} is not a hybrid ML-KEM-768 key.") from exc


def _walk(curve: Curve, start: tuple[int, int], k: int) -> list[tuple[int, int]]:
    current = (start[0] % curve.prime, start[1] % curve.prime)
    points = [current]
    for _ in range(k):
        x1, x2 = current
        prime = curve.prime
        x = x2 % prime
        poly = (
            pow(x, 5, prime)
            + curve.a * pow(x, 3, prime)
            + curve.b * pow(x, 2, prime)
            + curve.c * x
            + curve.d
        ) % prime
        current = (x2 % prime, (x1 + poly) % prime)
        points.append(current)
    return points


def _braid_word(k: int) -> tuple[int, ...]:
    word = []
    for index in range(k):
        generator = (index % (STRANDS - 1)) + 1
        sign = 1 if index % 2 == 0 else -1
        word.append(sign * generator)
    return tuple(word)


def _iso_node(start: int, steps: int) -> int:
    node = start % ISO_NODES
    pairs, rest = divmod(steps, 2)
    node = (node + 3 * pairs) % ISO_NODES
    if rest:
        node = (node + 1) % ISO_NODES
    return node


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


def _fold(buf: bytearray) -> None:
    for index in range(0, len(buf) - 2, 3):
        x, y, z = buf[index], buf[index + 1], buf[index + 2]
        buf[index] = y
        buf[index + 1] = z
        buf[index + 2] = (x + y * z + 1) & 255


def _unfold(buf: bytearray) -> None:
    for index in range(0, len(buf) - 2, 3):
        first, second, third = buf[index], buf[index + 1], buf[index + 2]
        buf[index] = (third - first * second - 1) & 255
        buf[index + 1] = first
        buf[index + 2] = second


_MR_BOUNDS = (
    (2_047, (2,)),
    (1_373_653, (2, 3)),
    (25_326_001, (2, 3, 5)),
    (3_215_031_751, (2, 3, 5, 7)),
    (3_825_123_056_546_413_051, (2, 3, 5, 7, 11, 13, 17, 19, 23)),
    (318_665_857_834_031_151_167_461, (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)),
    (3_317_044_064_679_887_385_961_981, (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41)),
)
_LARGE_BASES = (
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47,
    53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
)


def _is_prime(number: int) -> bool:
    if number <= 3:
        return number == 2 or number == 3
    if number % 2 == 0 or number % 3 == 0:
        return False
    i = 5
    while i * i <= number and i <= 257:
        if number % i == 0 or number % (i + 2) == 0:
            return False
        i += 6
    if number < 257 * 257:
        return True
    bases = _LARGE_BASES
    for limit, bound_bases in _MR_BOUNDS:
        if number < limit:
            bases = bound_bases
            break
    d = number - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for base in bases:
        if base % number == 0:
            continue
        x = pow(base, d, number)
        if x == 1 or x == number - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, number)
            if x == number - 1:
                break
        else:
            return False
    return True


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _unb64(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _public_bytes(key: X25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _private_bytes(key: X25519PrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
