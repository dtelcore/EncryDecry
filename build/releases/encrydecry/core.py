"""Hybrid file seal used by the EncryDecry release.

The message bytes are encrypted with AES-256-GCM. The session key is
HKDF-SHA256 over ML-KEM-768, X25519, the shared key, and a 32-byte seed.
The seed is wrapped directly. There is no mixer.

This module opens version 2 containers produced by the lab's ``seal_file``.
Version 1 files are refused.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pqcrypto.kem.ml_kem_768 import decaps, encaps, keygen

SEED_LEN = 32
FILE_MAGIC = b"EDHY"
FILE_VERSION = 2
HEADER_LIMIT = 65_536
FILE_INFO = b"encrydecry-file-aead-v2|"
WRAP_INFO = b"encrydecry-seed-wrap-v1"
PK_MARK = "pk1."
SK_MARK = "sk1."
MLKEM_PK = 1184
MLKEM_SK = 2400
X_LEN = 32


class HybridError(Exception):
    """The keys or the container cannot be used."""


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


def seal_file(plain: bytes, name: str, public_key: str, shared_key: str) -> bytes:
    if not isinstance(plain, bytes):
        raise HybridError("File contents must be bytes.")
    label = str(name)
    psk = parse_shared_key(shared_key)
    seed = os.urandom(SEED_LEN)
    salt = os.urandom(SEED_LEN)
    mlkem_ct, eph, ss_pq, ss_ecdh, wrapped = _encapsulate(public_key, seed, salt)
    nonce = os.urandom(12)
    extra = b"name\x00" + label.encode("utf-8")
    transcript = _transcript(public_key, salt, mlkem_ct, eph, wrapped, nonce, extra)
    session = _session_key(ss_pq, ss_ecdh, seed, psk, salt, transcript)
    body = AESGCM(session).encrypt(nonce, plain, transcript)
    ciphertext, tag = body[:-16], body[-16:]
    header = {
        "v": FILE_VERSION,
        "name": label,
        "public_key": public_key,
        "salt": _b64(salt),
        "mlkem_ct": _b64(mlkem_ct),
        "eph_x25519": _b64(eph),
        "wrapped_seed": _b64(wrapped),
        "nonce": _b64(nonce),
        "tag": _b64(tag),
    }
    raw = json.dumps(header, separators=(",", ":")).encode("utf-8")
    return FILE_MAGIC + bytes([FILE_VERSION]) + len(raw).to_bytes(4, "big") + raw + ciphertext


def open_file(blob: bytes, private_key: str, shared_key: str) -> tuple[bytes, str]:
    header, ciphertext = _read_container(blob)
    try:
        name = header["name"]
        public_key = header["public_key"]
        if not isinstance(name, str) or not isinstance(public_key, str):
            raise HybridError("This file is not an EncryDecry file.")
        salt = _unb64(header["salt"])
        mlkem_ct = _unb64(header["mlkem_ct"])
        eph = _unb64(header["eph_x25519"])
        wrapped = _unb64(header["wrapped_seed"])
        nonce = _unb64(header["nonce"])
        tag = _unb64(header["tag"])
    except (KeyError, TypeError, ValueError) as exc:
        raise HybridError("This file is not an EncryDecry file.") from exc
    psk = parse_shared_key(shared_key)
    extra = b"name\x00" + name.encode("utf-8")
    try:
        ss_pq, ss_ecdh, seed = _decapsulate(private_key, mlkem_ct, eph, wrapped, salt)
        transcript = _transcript(public_key, salt, mlkem_ct, eph, wrapped, nonce, extra)
        session = _session_key(ss_pq, ss_ecdh, seed, psk, salt, transcript)
        plain = AESGCM(session).decrypt(nonce, ciphertext + tag, transcript)
    except (InvalidTag, HybridError, ValueError) as exc:
        if isinstance(exc, HybridError) and "required" in str(exc):
            raise
        raise HybridError("These keys do not open this ciphertext.") from exc
    return plain, name


def _read_container(blob: bytes) -> tuple[dict, bytes]:
    if not isinstance(blob, bytes) or len(blob) < 9 or not blob.startswith(FILE_MAGIC):
        raise HybridError("This file is not an EncryDecry file.")
    if blob[4] == 1:
        raise HybridError("This file is EncryDecry version 1. Only version 2 opens.")
    if blob[4] != FILE_VERSION:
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


def _encapsulate(public_key: str, seed: bytes, salt: bytes) -> tuple[bytes, bytes, bytes, bytes, bytes]:
    if len(seed) != 32 or len(salt) != 32:
        raise HybridError("The seed must be 32 bytes.")
    mlkem_pk, x_pk = _parse_public(public_key)
    mlkem_ct, ss_pq = encaps(mlkem_pk)
    mlkem_ct, ss_pq = bytes(mlkem_ct), bytes(ss_pq)
    eph = X25519PrivateKey.generate()
    ss_ecdh = eph.exchange(X25519PublicKey.from_public_bytes(x_pk))
    eph_public = _public_bytes(eph.public_key())
    wrap_key = _hkdf(ss_pq + ss_ecdh, salt, WRAP_INFO)
    wrap_nonce = os.urandom(12)
    wrapped = wrap_nonce + AESGCM(wrap_key).encrypt(wrap_nonce, seed, salt)
    return mlkem_ct, eph_public, ss_pq, ss_ecdh, wrapped


def _decapsulate(
    private_key: str, mlkem_ct: bytes, eph_public: bytes, wrapped: bytes, salt: bytes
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
        seed = AESGCM(wrap_key).decrypt(wrapped[:12], wrapped[12:], salt)
    except (InvalidTag, ValueError, TypeError) as exc:
        raise HybridError("These keys do not open this ciphertext.") from exc
    return ss_pq, ss_ecdh, seed


def _session_key(ss_pq: bytes, ss_ecdh: bytes, seed: bytes, psk: bytes, salt: bytes, transcript: bytes) -> bytes:
    return _hkdf(ss_pq + ss_ecdh + seed + psk, salt, FILE_INFO + transcript)


def _transcript(
    public_key: str, salt: bytes, mlkem_ct: bytes, eph: bytes, wrapped: bytes, nonce: bytes, extra: bytes
) -> bytes:
    parts = [public_key.encode("utf-8"), salt, mlkem_ct, eph, wrapped, nonce]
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
