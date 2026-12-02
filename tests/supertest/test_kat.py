"""Known-answer vectors for a second implementation of SPEC.md.

The ML-KEM ciphertext and shared secret are a recorded encapsulation, because
pqcrypto's encapsulate does not take coins. Every other coin is an input.
Decapsulation of the recorded ciphertext must return the recorded shared secret,
and sealing with those coins must reproduce the bundle and the container.
"""

import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pqcrypto.kem.ml_kem_768 import decaps

import encrydecry.hybrid as hybrid
import encrydecry.kem as kem
from encrydecry.hybrid import open_bundle, open_file, seal_file, seal_message
from encrydecry.kem import parse_shared_key, ratchet_shared_key

_VECTOR = Path(__file__).parent / "kat" / "hybrid-aead-v2.json"


def _load():
    return json.loads(_VECTOR.read_text(encoding="utf-8"))


def _hkdf(ikm: bytes, salt: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(ikm)


def _transcript(vec: dict, wrapped: bytes, nonce: bytes, extra: bytes) -> bytes:
    curve = vec["curve"]
    prime = curve["prime"]
    curve_bytes = (
        f"{prime},{curve['a'] % prime},{curve['b'] % prime},"
        f"{curve['c'] % prime},{curve['d'] % prime},{curve['x1']},{curve['x2']},{curve['k']}"
    ).encode("ascii")
    parts = [
        vec["public_key"].encode("utf-8"),
        bytes.fromhex(vec["salt_hex"]),
        bytes.fromhex(vec["mlkem_ct_hex"]),
        bytes.fromhex(vec["eph_pk_hex"]),
        wrapped,
        curve_bytes,
        nonce,
    ]
    if extra:
        parts.append(extra)
    digest = hashlib.sha256()
    for part in parts:
        digest.update(len(part).to_bytes(4, "big"))
        digest.update(part)
    return digest.digest()


def _session(vec: dict, mixed: bytes, transcript: bytes, info: bytes) -> bytes:
    ikm = b"".join(
        bytes.fromhex(vec[name])
        for name in ("ss_pq_hex", "ss_ecdh_hex")
    ) + mixed + bytes.fromhex(vec["seed_hex"]) + bytes.fromhex(vec["psk_hex"])
    return _hkdf(ikm, bytes.fromhex(vec["salt_hex"]), info + transcript)


def _mixed(vec: dict) -> bytes:
    numbers = vec["curve"]
    curve = hybrid._curve(numbers["prime"], numbers["a"], numbers["b"], numbers["c"], numbers["d"], numbers["k"])
    return hybrid.mix_seed(
        bytes.fromhex(vec["seed_hex"]),
        bytes.fromhex(vec["psk_hex"]),
        bytes.fromhex(vec["salt_hex"]),
        curve,
        vec["curve"]["x1"],
        vec["curve"]["x2"],
        vec["curve"]["k"],
    ).mixed


def _install(monkeypatch, vec: dict) -> None:
    coins = [
        bytes.fromhex(vec["seed_hex"]),
        bytes.fromhex(vec["salt_hex"]),
        bytes.fromhex(vec["wrap_nonce_hex"]),
        bytes.fromhex(vec["message_nonce_hex"]),
    ]
    stream = iter(coins)

    def urandom(n: int) -> bytes:
        data = next(stream)
        if len(data) != n:
            raise AssertionError(f"urandom asked for {n}, coin is {len(data)}")
        return data

    mlkem_ct = bytes.fromhex(vec["mlkem_ct_hex"])
    ss_pq = bytes.fromhex(vec["ss_pq_hex"])
    eph_sk = bytes.fromhex(vec["eph_sk_hex"])
    monkeypatch.setattr(hybrid.os, "urandom", urandom)
    monkeypatch.setattr(kem, "encaps", lambda _pk: (mlkem_ct, ss_pq))
    monkeypatch.setattr(
        kem.X25519PrivateKey,
        "generate",
        staticmethod(lambda: X25519PrivateKey.from_private_bytes(eph_sk)),
    )


def test_recorded_encapsulation_decapsulates():
    vec = _load()
    shared = decaps(bytes.fromhex(vec["mlkem_sk_hex"]), bytes.fromhex(vec["mlkem_ct_hex"]))
    assert bytes(shared) == bytes.fromhex(vec["ss_pq_hex"])


def test_wrap_transcript_and_session_key_match_the_vector():
    vec = _load()
    mixed = _mixed(vec)
    assert mixed.hex() == vec["mixed_hex"]
    salt = bytes.fromhex(vec["salt_hex"])
    wrap_key = _hkdf(
        bytes.fromhex(vec["ss_pq_hex"]) + bytes.fromhex(vec["ss_ecdh_hex"]),
        salt,
        b"encrydecry-seed-wrap-v1",
    )
    wrap_nonce = bytes.fromhex(vec["wrap_nonce_hex"])
    wrapped = wrap_nonce + AESGCM(wrap_key).encrypt(wrap_nonce, mixed, salt)
    assert wrapped.hex() == vec["wrapped_hex"]

    nonce = bytes.fromhex(vec["message_nonce_hex"])
    message = _transcript(vec, wrapped, nonce, b"")
    assert message.hex() == vec["message"]["transcript_hex"]
    assert _session(vec, mixed, message, b"encrydecry-hybrid-aead-v2|").hex() == vec["message"]["session_key_hex"]
    body = AESGCM(bytes.fromhex(vec["message"]["session_key_hex"])).encrypt(
        nonce, vec["message"]["plaintext"].encode("utf-8"), message
    )
    assert body[:-16].hex() == vec["message"]["ct_hex"]
    assert body[-16:].hex() == vec["message"]["tag_hex"]

    extra = bytes.fromhex(vec["file"]["extra_hex"])
    file_transcript = _transcript(vec, wrapped, nonce, extra)
    assert file_transcript.hex() == vec["file"]["transcript_hex"]
    assert _session(vec, mixed, file_transcript, b"encrydecry-file-aead-v1|").hex() == vec["file"]["session_key_hex"]


def test_fixed_coins_reproduce_the_message_bundle(monkeypatch):
    vec = _load()
    _install(monkeypatch, vec)
    curve = vec["curve"]
    sealed = seal_message(vec["message"]["plaintext"], vec["public_key"], vec["shared_key"], **curve)
    assert sealed.bundle_json == vec["message"]["bundle_json"]
    opened = open_bundle(
        vec["message"]["bundle_json"],
        vec["public_key"],
        vec["private_key"],
        vec["shared_key"],
        **curve,
    )
    assert opened.recovered_text == vec["message"]["plaintext"]


def test_fixed_coins_reproduce_the_file_container(monkeypatch):
    vec = _load()
    _install(monkeypatch, vec)
    plain = bytes.fromhex(vec["file"]["plaintext_hex"])
    blob = seal_file(plain, vec["file"]["name"], vec["public_key"], vec["shared_key"], **vec["curve"])
    assert blob.hex() == vec["file"]["container_hex"]
    assert blob[:4] == b"EDHY"
    assert blob[4] == 1
    header_len = int.from_bytes(blob[5:9], "big")
    assert len(blob) == 9 + header_len + len(plain)
    assert blob[9 + header_len :] != plain
    opened, name = open_file(bytes.fromhex(vec["file"]["container_hex"]), vec["private_key"], vec["shared_key"])
    assert opened == plain
    assert name == vec["file"]["name"]


def test_passphrase_and_ratchet_match_the_vector():
    vec = _load()
    assert parse_shared_key(vec["passphrase"]).hex() == vec["passphrase_psk_hex"]
    assert parse_shared_key(vec["shared_key"]) == bytes.fromhex(vec["psk_hex"])
    assert ratchet_shared_key(vec["shared_key"]) == vec["ratchet_shared_key"]
    assert hashlib.sha256(vec["passphrase"].encode("utf-8")).hexdigest() == vec["passphrase_psk_hex"]
