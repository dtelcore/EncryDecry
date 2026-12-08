"""Hybrid file and message seal.

ML-KEM-768, X25519, and the shared key feed HKDF-SHA256, and AES-256-GCM
seals the bytes. The 32-byte seed is wrapped directly. There is no mixer.
SIKE is not used. File containers are version 2. Version 1 files do not open.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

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

SEED_LEN = 32
PREVIEW = 8
BUNDLE_VERSION = 3
FILE_MAGIC = b"EDHY"
FILE_VERSION = 2
_INFO = b"encrydecry-hybrid-aead-v3|"
_FILE_INFO = b"encrydecry-file-aead-v2|"
_HEADER_LIMIT = 65_536

EXAMPLE = {"message": "hi"}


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
    kem_preview: tuple[int, ...]


def example_keys() -> dict[str, str]:
    public, private = generate_keypair()
    return {
        "public_key": public,
        "private_key": private,
        "shared_key": generate_shared_key(),
        "message": EXAMPLE["message"],
    }


def seal_message(message: str, public_key: str, shared_key: str) -> HybridRun:
    started = time.perf_counter()
    parts = _seal_plain(message.encode("utf-8"), public_key, shared_key)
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
        kem_preview=parts.preview,
    )


def open_bundle(bundle_text: str, public_key: str, private_key: str, shared_key: str) -> HybridRun:
    started = time.perf_counter()
    try:
        parts = _open_plain(bundle_text, public_key, private_key, shared_key)
        text = parts.plain.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HybridError("These keys do not open this ciphertext.") from exc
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
        seed=parts.seed,
        salt=parts.salt,
        psk=parts.psk,
        session=parts.session,
        nonce=parts.nonce,
        tag=parts.tag,
        kem_preview=ciphertext_preview(parts.mlkem_ct),
    )


def run_experiment(public_key: str, private_key: str, shared_key: str, message: str) -> HybridRun:
    sealed = seal_message(message, public_key, shared_key)
    opened = open_bundle(sealed.bundle_json, public_key, private_key, shared_key)
    matched = opened.recovered_text == message
    return HybridRun(
        message=message,
        recovered_text=opened.recovered_text,
        matched=matched,
        note=opened.note if matched else "The recovered text does not match.",
        readable=True,
        opened=True,
        bundle_json=sealed.bundle_json,
        elapsed_ms=sealed.elapsed_ms + opened.elapsed_ms,
        seed_fp=opened.seed_fp,
        salt_fp=opened.salt_fp,
        psk_fp=opened.psk_fp,
        session_fp=opened.session_fp,
        nonce_hex=opened.nonce_hex,
        tag_hex=opened.tag_hex,
        kem_preview=opened.kem_preview,
    )


def seal_file(plain: bytes, name: str, public_key: str, shared_key: str) -> bytes:
    """Seal file bytes. The container stores the public key and not the shared key."""
    if not isinstance(plain, bytes):
        raise HybridError("File contents must be bytes.")
    label = str(name)
    parts = _seal_plain(
        plain,
        public_key,
        shared_key,
        info=_FILE_INFO,
        extra=b"name\x00" + label.encode("utf-8"),
    )
    header = {
        "v": FILE_VERSION,
        "name": label,
        "public_key": public_key,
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
    """Open a version 2 file container. Returns the original bytes and the stored file name."""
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
            info=_FILE_INFO,
            extra=b"name\x00" + name.encode("utf-8"),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise HybridError("This file is not an EncryDecry file.") from exc
    return parts.plain, name


def _read_container(blob: bytes) -> tuple[dict, bytes]:
    if not isinstance(blob, bytes) or len(blob) < 9 or not blob.startswith(FILE_MAGIC):
        raise HybridError("This file is not an EncryDecry file.")
    if blob[4] == 1:
        raise HybridError("This file is EncryDecry version 1. Only version 2 opens.")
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
    preview: tuple[int, ...]
    mlkem_ct: bytes


def _seal_plain(
    plain: bytes,
    public_key: str,
    shared_key: str,
    *,
    info: bytes = _INFO,
    extra: bytes = b"",
) -> _Parts:
    psk = parse_shared_key(shared_key)
    seed = os.urandom(SEED_LEN)
    salt = os.urandom(SEED_LEN)
    packed = encapsulate_seed(public_key, seed, salt)
    nonce = os.urandom(12)
    transcript = _transcript(
        public_key, salt, packed.mlkem_ct, packed.eph_public, packed.wrapped_seed, nonce, extra
    )
    session = _session_key(packed.ss_pq, packed.ss_ecdh, seed, psk, salt, transcript, info)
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
        preview=packed.preview,
        mlkem_ct=packed.mlkem_ct,
    )


def _open_plain(
    bundle_text: str,
    public_key: str,
    private_key: str,
    shared_key: str,
    *,
    info: bytes = _INFO,
    extra: bytes = b"",
) -> _Parts:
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
        ss_pq, ss_ecdh, seed = decapsulate_seed(private_key, mlkem_ct, eph, wrapped, salt)
        transcript = _transcript(public_key, salt, mlkem_ct, eph, wrapped, nonce, extra)
        session = _session_key(ss_pq, ss_ecdh, seed, psk, salt, transcript, info)
        plain = AESGCM(session).decrypt(nonce, ciphertext + tag, transcript)
    except (InvalidTag, HybridError) as exc:
        if isinstance(exc, HybridError) and "required" in str(exc):
            raise
        raise HybridError("These keys do not open this ciphertext.") from exc
    return _Parts(
        bundle=bundle,
        plain=plain,
        seed=seed,
        salt=salt,
        psk=psk,
        session=session,
        nonce=nonce,
        tag=tag,
        preview=ciphertext_preview(mlkem_ct),
        mlkem_ct=mlkem_ct,
    )


def _session_key(
    ss_pq: bytes,
    ss_ecdh: bytes,
    seed: bytes,
    psk: bytes,
    salt: bytes,
    transcript: bytes,
    info: bytes,
) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=info + transcript,
    ).derive(ss_pq + ss_ecdh + seed + psk)


def _transcript(
    public_key: str,
    salt: bytes,
    mlkem_ct: bytes,
    eph: bytes,
    wrapped: bytes,
    nonce: bytes,
    extra: bytes = b"",
) -> bytes:
    parts = [public_key.encode("utf-8"), salt, mlkem_ct, eph, wrapped, nonce]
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
        kem_preview=kem_preview,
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
