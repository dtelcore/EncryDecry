"""Compiled hybrid KEM.

ML-KEM-768 comes from PQClean through ``pqcrypto``. X25519, HKDF, and
AES-GCM come from OpenSSL through ``cryptography``. The shared key is a
separate 32-byte value and is not stored inside either key.
"""

from __future__ import annotations

import base64
import hashlib
import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pqcrypto.kem.ml_kem_768 import decaps, encaps, keygen


class HybridError(Exception):
    """The hybrid inputs cannot be run."""


_PK_MARK = "pk1."
_SK_MARK = "sk1."
_MLKEM_PK = 1184
_MLKEM_SK = 2400
_X_LEN = 32
_PREVIEW = 24
_WRAP_INFO = b"encrydecry-seed-wrap-v1"
_RATCHET_INFO = b"encrydecry-psk-ratchet-v1"


@dataclass(frozen=True)
class Encapsulation:
    ss_pq: bytes
    ss_ecdh: bytes
    mlkem_ct: bytes
    eph_public: bytes
    wrapped_seed: bytes
    preview: tuple[int, ...]


def generate_keypair() -> tuple[str, str]:
    """Return ``(public_key, private_key)`` as versioned text."""
    mlkem_pk, mlkem_sk = keygen()
    x_sk = X25519PrivateKey.generate()
    public = _PK_MARK + _b64(bytes(mlkem_pk) + _public_bytes(x_sk.public_key()))
    private = _SK_MARK + _b64(bytes(mlkem_sk) + _private_bytes(x_sk))
    return public, private


def generate_shared_key() -> str:
    """32 independent random bytes, hex encoded."""
    return os.urandom(32).hex()


def ratchet_shared_key(shared_key: str) -> str:
    """One-way advance. Earlier bundles do not open with the new value."""
    raw = parse_shared_key(shared_key)
    nxt = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=_RATCHET_INFO,
    ).derive(raw)
    return nxt.hex()


def encapsulate_seed(public_key: str, mixed_seed: bytes, salt: bytes) -> Encapsulation:
    if len(mixed_seed) != 32:
        raise HybridError("The mixed seed must be 32 bytes.")
    if len(salt) != 32:
        raise HybridError("The salt must be 32 bytes.")
    mlkem_pk, x_pk = _parse_public(public_key)
    mlkem_ct, ss_pq = encaps(mlkem_pk)
    mlkem_ct = bytes(mlkem_ct)
    ss_pq = bytes(ss_pq)
    eph = X25519PrivateKey.generate()
    ss_ecdh = eph.exchange(X25519PublicKey.from_public_bytes(x_pk))
    eph_public = _public_bytes(eph.public_key())
    wrapped = _seal_seed(ss_pq + ss_ecdh, salt, mixed_seed)
    return Encapsulation(
        ss_pq=ss_pq,
        ss_ecdh=ss_ecdh,
        mlkem_ct=mlkem_ct,
        eph_public=eph_public,
        wrapped_seed=wrapped,
        preview=_preview(mlkem_ct),
    )


def decapsulate_seed(
    private_key: str,
    mlkem_ct: bytes,
    eph_public: bytes,
    wrapped_seed: bytes,
    salt: bytes,
) -> tuple[bytes, bytes, bytes]:
    """Return ``(ss_pq, ss_ecdh, mixed_seed)``."""
    mlkem_sk, x_sk = _parse_private(private_key)
    if len(eph_public) != _X_LEN or len(salt) != 32:
        raise HybridError("These keys do not open this ciphertext.")
    try:
        ss_pq = bytes(decaps(mlkem_sk, mlkem_ct))
        ss_ecdh = X25519PrivateKey.from_private_bytes(x_sk).exchange(
            X25519PublicKey.from_public_bytes(eph_public)
        )
        mixed = _open_seed(ss_pq + ss_ecdh, salt, wrapped_seed)
    except (InvalidTag, ValueError, TypeError) as exc:
        raise HybridError("These keys do not open this ciphertext.") from exc
    return ss_pq, ss_ecdh, mixed


def ciphertext_preview(ciphertext: bytes) -> tuple[int, ...]:
    """24 twelve-bit groups from the front of an ML-KEM ciphertext."""
    return _preview(ciphertext)


def parse_shared_key(shared_key: str) -> bytes:
    text = (shared_key or "").strip()
    if text == "":
        raise HybridError("Shared key is required.")
    if len(text) == 64 and all(char in "0123456789abcdefABCDEF" for char in text):
        return bytes.fromhex(text)
    return hashlib.sha256(text.encode("utf-8")).digest()


def _seal_seed(ikm: bytes, salt: bytes, mixed_seed: bytes) -> bytes:
    key = _hkdf(ikm, salt, _WRAP_INFO)
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, mixed_seed, salt)


def _open_seed(ikm: bytes, salt: bytes, wrapped: bytes) -> bytes:
    if len(wrapped) < 12 + 16:
        raise InvalidTag
    key = _hkdf(ikm, salt, _WRAP_INFO)
    nonce, body = wrapped[:12], wrapped[12:]
    return AESGCM(key).decrypt(nonce, body, salt)


def _hkdf(ikm: bytes, salt: bytes | None, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(ikm)


def _parse_public(public_key: str) -> tuple[bytes, bytes]:
    raw = _decode_marked(public_key, _PK_MARK, "Public key")
    if len(raw) != _MLKEM_PK + _X_LEN:
        raise HybridError("Public key is not a hybrid ML-KEM-768 key.")
    return raw[:_MLKEM_PK], raw[_MLKEM_PK:]


def _parse_private(private_key: str) -> tuple[bytes, bytes]:
    text = (private_key or "").strip()
    if text == "":
        raise HybridError("Private key is required.")
    raw = _decode_marked(text, _SK_MARK, "Private key")
    if len(raw) != _MLKEM_SK + _X_LEN:
        raise HybridError("Private key is not a hybrid ML-KEM-768 key.")
    return raw[:_MLKEM_SK], raw[_MLKEM_SK:]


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


def _preview(ciphertext: bytes) -> tuple[int, ...]:
    """24 twelve-bit groups from the front of the ML-KEM ciphertext."""
    needed = _PREVIEW * 12
    blob = ciphertext[: (needed + 7) // 8]
    bits = int.from_bytes(blob, "big")
    extra = len(blob) * 8 - needed
    if extra > 0:
        bits >>= extra
    values = []
    for index in range(_PREVIEW - 1, -1, -1):
        values.append((bits >> (index * 12)) & 0xFFF)
    return tuple(values)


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
