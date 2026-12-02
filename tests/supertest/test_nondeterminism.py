"""The same plaintext and key must not produce the same hybrid ciphertext twice."""

import json

from tests.supertest.support import field_bytes, seal_text


def test_repeated_seals_differ_in_ciphertext_nonce_and_salt(hybrid_keys):
    public, _private, shared = hybrid_keys
    message = "the same plaintext"
    first = seal_text(message, public, shared)
    second = seal_text(message, public, shared)

    assert first.bundle_json != second.bundle_json
    assert field_bytes(first.bundle_json, "ct") != field_bytes(second.bundle_json, "ct")
    assert field_bytes(first.bundle_json, "nonce") != field_bytes(second.bundle_json, "nonce")
    assert field_bytes(first.bundle_json, "salt") != field_bytes(second.bundle_json, "salt")
    assert first.nonce_hex != second.nonce_hex
    assert first.tag_hex != second.tag_hex


def test_many_seals_of_one_message_are_pairwise_distinct(hybrid_keys):
    public, _private, shared = hybrid_keys
    bodies = []
    nonces = []
    for _ in range(32):
        sealed = seal_text("repeated", public, shared)
        bundle = json.loads(sealed.bundle_json)
        bodies.append(bundle["ct"])
        nonces.append(bundle["nonce"])
    assert len(set(bodies)) == len(bodies)
    assert len(set(nonces)) == len(nonces)
