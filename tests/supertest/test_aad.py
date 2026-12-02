"""Header fields, version bytes, and KEM ciphertexts are bound or rejected.

AES-256-GCM is not a key-committing AEAD. These tests check the binding this
format actually implements: a bound field changes the transcript, and a version
byte or magic byte fails the parser. The secret must not come back either way.
"""

import json

import pytest

from encrydecry.hybrid import HybridError, open_bundle, open_file, seal_file, seal_message
from encrydecry.kem import generate_keypair
from tests.supertest.support import b64, curve_args, field_bytes, flip_bit, open_text, replace_field, seal_text, unb64

_SECRET = "aad-header-secret"


def _reheader(blob: bytes, **changes) -> bytes:
    header_len = int.from_bytes(blob[5:9], "big")
    header = json.loads(blob[9 : 9 + header_len])
    header.update(changes)
    raw = json.dumps(header, separators=(",", ":")).encode("utf-8")
    ciphertext = blob[9 + header_len :]
    return b"EDHY" + bytes([1]) + len(raw).to_bytes(4, "big") + raw + ciphertext


def _rejects_file(blob: bytes, private: str, shared: str) -> None:
    with pytest.raises(HybridError) as exc:
        open_file(blob, private, shared)
    assert _SECRET not in str(exc.value)


def test_version_bytes_and_magic_are_rejected(hybrid_keys):
    public, private, shared = hybrid_keys
    blob = seal_file(_SECRET.encode(), "note.txt", public, shared)
    assert open_file(blob, private, shared)[0] == _SECRET.encode()

    for version in (0, 2):
        forged = bytearray(blob)
        forged[4] = version
        _rejects_file(bytes(forged), private, shared)
    magic = bytearray(blob)
    magic[0] ^= 0x01
    _rejects_file(bytes(magic), private, shared)
    _rejects_file(_reheader(blob, v=2), private, shared)

    short = bytearray(blob)
    short[5:9] = (int.from_bytes(blob[5:9], "big") - 1).to_bytes(4, "big")
    _rejects_file(bytes(short), private, shared)

    sealed = seal_text(_SECRET, public, shared)
    bundle = json.loads(sealed.bundle_json)
    for version in (0, 1, 3, "2"):
        tampered = dict(bundle)
        tampered["v"] = version
        with pytest.raises(HybridError) as exc:
            open_text(json.dumps(tampered), public, private, shared)
        assert _SECRET not in str(exc.value)


def test_kem_ephemeral_and_wrapped_seed_bits_are_rejected(hybrid_keys):
    public, private, shared = hybrid_keys
    blob = seal_file(_SECRET.encode(), "note.txt", public, shared)
    header_len = int.from_bytes(blob[5:9], "big")
    header = json.loads(blob[9 : 9 + header_len])
    for name, bit in (
        ("mlkem_ct", 0),
        ("mlkem_ct", 1088 * 8 // 2),
        ("mlkem_ct", 1088 * 8 - 1),
        ("eph_x25519", 0),
        ("eph_x25519", 255),
        ("wrapped_seed", 0),
        ("wrapped_seed", 60 * 8 - 1),
        ("salt", 0),
        ("salt", 255),
    ):
        raw = unb64(header[name])
        changed = dict(header)
        changed[name] = b64(flip_bit(raw, bit))
        raw_header = json.dumps(changed, separators=(",", ":")).encode("utf-8")
        forged = b"EDHY" + bytes([1]) + len(raw_header).to_bytes(4, "big") + raw_header + blob[9 + header_len :]
        _rejects_file(forged, private, shared)

    sealed = seal_text(_SECRET, public, shared)
    body = field_bytes(sealed.bundle_json, "mlkem_ct")
    for bit in (0, len(body) * 4, len(body) * 8 - 1):
        with pytest.raises(HybridError) as exc:
            open_text(replace_field(sealed.bundle_json, "mlkem_ct", flip_bit(body, bit)), public, private, shared)
        assert _SECRET not in str(exc.value)


def test_bound_header_fields_are_rejected(hybrid_keys):
    public, private, shared = hybrid_keys
    blob = seal_file(_SECRET.encode(), "note.txt", public, shared)
    header_len = int.from_bytes(blob[5:9], "big")
    header = json.loads(blob[9 : 9 + header_len])
    other_public, _other_private = generate_keypair()
    mutations = [
        {"name": "Note.txt"},
        {"public_key": other_public},
        {"prime": 19},
        {"k": header["k"] + 1},
        {"x1": header["x1"] + header["prime"]},
        {"a": header["a"] + 1},
        {"nonce": b64(flip_bit(unb64(header["nonce"]), 0))},
    ]
    for change in mutations:
        _rejects_file(_reheader(blob, **change), private, shared)

    sealed = seal_message(_SECRET, public, shared, **curve_args())
    with pytest.raises(HybridError) as exc:
        open_bundle(sealed.bundle_json, other_public, private, shared, **curve_args())
    assert _SECRET not in str(exc.value)


def test_json_whitespace_still_opens_and_coefficient_residues_match(hybrid_keys):
    public, private, shared = hybrid_keys
    plain = _SECRET.encode()
    blob = seal_file(plain, "note.txt", public, shared)
    header_len = int.from_bytes(blob[5:9], "big")
    header = json.loads(blob[9 : 9 + header_len])
    ciphertext = blob[9 + header_len :]
    spaced = json.dumps(header, indent=2).encode("utf-8")
    rewritten = b"EDHY" + bytes([1]) + len(spaced).to_bytes(4, "big") + spaced + ciphertext
    assert open_file(rewritten, private, shared) == (plain, "note.txt")

    prime = header["prime"]
    for name in ("a", "b", "c", "d"):
        assert open_file(_reheader(blob, **{name: header[name] + prime}), private, shared) == (plain, "note.txt")
        _rejects_file(_reheader(blob, **{name: header[name] + 1}), private, shared)
