"""The produced containers match the lengths and labels in SPEC.md."""

import json

from pqcrypto.kem.ml_kem_768 import CIPHERTEXT_SIZE, PUBLIC_KEY_SIZE, SECRET_KEY_SIZE, SHARED_SECRET_SIZE

import encrydecry.hybrid as hybrid
import encrydecry.kem as kem
from encrydecry.hybrid import seal_file, seal_message
from tests.supertest.support import curve_args, field_bytes, split_container


def test_domain_separation_labels_match_the_spec():
    assert hybrid._INFO == b"encrydecry-hybrid-aead-v2|"
    assert hybrid._FILE_INFO == b"encrydecry-file-aead-v1|"
    assert kem._WRAP_INFO == b"encrydecry-seed-wrap-v1"
    assert kem._RATCHET_INFO == b"encrydecry-psk-ratchet-v1"
    assert hybrid.FILE_MAGIC == b"EDHY"
    assert hybrid.FILE_VERSION == 1
    assert hybrid.BUNDLE_VERSION == 2
    assert PUBLIC_KEY_SIZE == 1184
    assert SECRET_KEY_SIZE == 2400
    assert CIPHERTEXT_SIZE == 1088
    assert SHARED_SECRET_SIZE == 32


def test_message_bundle_field_order_and_lengths(hybrid_keys):
    public, _private, shared = hybrid_keys
    sealed = seal_message("hi", public, shared, **curve_args())
    bundle = json.loads(sealed.bundle_json)
    assert list(bundle) == ["v", "salt", "mlkem_ct", "eph_x25519", "wrapped_seed", "nonce", "ct", "tag"]
    assert bundle["v"] == 2
    assert len(field_bytes(sealed.bundle_json, "salt")) == 32
    assert len(field_bytes(sealed.bundle_json, "mlkem_ct")) == 1088
    assert len(field_bytes(sealed.bundle_json, "eph_x25519")) == 32
    assert len(field_bytes(sealed.bundle_json, "wrapped_seed")) == 60
    assert len(field_bytes(sealed.bundle_json, "nonce")) == 12
    assert len(field_bytes(sealed.bundle_json, "ct")) == 2
    assert len(field_bytes(sealed.bundle_json, "tag")) == 16


def test_file_container_layout(hybrid_keys):
    public, _private, shared = hybrid_keys
    plain = "héllo".encode()
    blob = seal_file(plain, "héllo.txt", public, shared)
    assert blob[:4] == b"EDHY"
    assert blob[4] == 1
    header_len = int.from_bytes(blob[5:9], "big")
    assert 0 < header_len <= 65_536
    assert len(blob) == 9 + header_len + len(plain)
    header, ciphertext = split_container(blob)
    assert ciphertext == blob[9 + header_len :]
    assert len(ciphertext) == len(plain)
    assert ciphertext != plain
    assert list(header) == [
        "v",
        "name",
        "public_key",
        "prime",
        "a",
        "b",
        "c",
        "d",
        "x1",
        "x2",
        "k",
        "salt",
        "mlkem_ct",
        "eph_x25519",
        "wrapped_seed",
        "nonce",
        "tag",
    ]
    assert header["v"] == 1
    assert header["name"] == "héllo.txt"
    assert header["public_key"] == public
    raw = blob[9 : 9 + header_len]
    assert b" " not in raw
    assert json.dumps(header, separators=(",", ":")).encode("utf-8") == raw
