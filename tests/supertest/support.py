"""Shared helpers for the hybrid stress checks."""

import json

import encrydecry.hybrid as hybrid
from encrydecry.hybrid import EXAMPLE, open_bundle, open_file, seal_file, seal_message
from encrydecry.kem import Encapsulation

_CURVE = ("prime", "a", "b", "c", "d", "x1", "x2", "k")


def curve_args() -> dict:
    return {name: EXAMPLE[name] for name in _CURVE}


def seal_text(message: str, public: str, shared: str):
    return seal_message(message, public, shared, **curve_args())


def open_text(bundle: str, public: str, private: str, shared: str):
    return open_bundle(bundle, public, private, shared, **curve_args())


def round_trip_text(message: str, public: str, private: str, shared: str) -> str:
    sealed = seal_text(message, public, shared)
    return open_text(sealed.bundle_json, public, private, shared).recovered_text


def round_trip_file(plain: bytes, public: str, private: str, shared: str, name: str = "payload.bin") -> bytes:
    blob = seal_file(plain, name, public, shared, **curve_args())
    opened, opened_name = open_file(blob, private, shared)
    assert opened_name == name
    return opened


def split_container(blob: bytes) -> tuple[dict, bytes]:
    assert blob[:4] == b"EDHY"
    header_len = int.from_bytes(blob[5:9], "big")
    header = json.loads(blob[9 : 9 + header_len])
    return header, blob[9 + header_len :]


def flip_bit(data: bytes, bit: int) -> bytes:
    buf = bytearray(data)
    index, offset = divmod(bit, 8)
    buf[index] ^= 1 << offset
    return bytes(buf)


def hamming(left: bytes, right: bytes) -> int:
    return sum((a ^ b).bit_count() for a, b in zip(left, right, strict=True))


def unb64(text: str) -> bytes:
    return hybrid._unb64(text)


def b64(data: bytes) -> str:
    return hybrid._b64(data)


def replace_field(bundle_json: str, name: str, data: bytes) -> str:
    bundle = json.loads(bundle_json)
    bundle[name] = b64(data)
    return json.dumps(bundle)


def field_bytes(bundle_json: str, name: str) -> bytes:
    return unb64(json.loads(bundle_json)[name])


def install_fixed_kem(monkeypatch) -> None:
    """Hold the KEM output constant so a test can vary one input at a time."""

    def fixed(public_key: str, mixed_seed: bytes, salt: bytes) -> Encapsulation:
        return Encapsulation(
            ss_pq=b"\x11" * 32,
            ss_ecdh=b"\x22" * 32,
            mlkem_ct=b"\x33" * 32,
            eph_public=b"\x44" * 32,
            wrapped_seed=b"\x55" * 32,
            preview=(0,) * 24,
        )

    monkeypatch.setattr(hybrid, "encapsulate_seed", fixed)


def install_constant_random(monkeypatch, fill: int = 0xA5) -> None:
    monkeypatch.setattr(hybrid.os, "urandom", lambda n: bytes([fill]) * n)


def chi_square(data: bytes) -> float:
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    expected = len(data) / 256
    return sum((count - expected) ** 2 / expected for count in counts)
