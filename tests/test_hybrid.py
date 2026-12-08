"""Combined hybrid: compiled KEM, shared key, and AES-256-GCM."""

import json

import pytest

from encrydecry.hybrid import (
    EXAMPLE,
    HybridError,
    example_keys,
    open_bundle,
    ratchet_shared_key,
    run_experiment,
    seal_message,
)
from encrydecry.kem import generate_keypair


def _args(keys: dict, message: str) -> dict:
    return {
        "public_key": keys["public_key"],
        "private_key": keys["private_key"],
        "shared_key": keys["shared_key"],
        "message": message,
    }


def _sealed(keys: dict, message: str = "hi"):
    args = _args(keys, message)
    report = seal_message(args.pop("message"), args["public_key"], args["shared_key"])
    return report, args


def test_long_message_round_trips_without_the_private_key_on_seal():
    keys = example_keys()
    message = "héllo " * 800
    args = _args(keys, message)
    sealed = seal_message(message, args["public_key"], args["shared_key"])
    assert sealed.opened is False
    assert "mlkem_ct" in sealed.bundle_json
    opened = open_bundle(sealed.bundle_json, args["public_key"], args["private_key"], args["shared_key"])
    assert opened.recovered_text == message
    assert opened.session_fp == sealed.session_fp


def test_round_trip_matches_and_stays_under_five_milliseconds():
    keys = example_keys()
    warm = _args(keys, "hi")
    run_experiment(warm["public_key"], warm["private_key"], warm["shared_key"], warm["message"])
    report = run_experiment(warm["public_key"], warm["private_key"], warm["shared_key"], warm["message"])
    assert report.matched is True
    assert report.recovered_text == "hi"
    assert report.elapsed_ms < 5
    assert report.kem_preview


def test_shared_key_is_required_and_is_not_inside_the_keypair():
    keys = example_keys()
    assert keys["shared_key"] not in keys["public_key"]
    assert keys["shared_key"] not in keys["private_key"]
    args = _args(keys, "hi")
    args["shared_key"] = ""
    with pytest.raises(HybridError, match="Shared key is required"):
        run_experiment(args["public_key"], args["private_key"], args["shared_key"], args["message"])


def test_wrong_shared_key_private_key_and_ratchet_do_not_open():
    keys = example_keys()
    report, args = _sealed(keys, "secret note")
    opened = open_bundle(report.bundle_json, args["public_key"], args["private_key"], args["shared_key"])
    assert opened.recovered_text == "secret note"

    with pytest.raises(HybridError, match="do not open"):
        open_bundle(report.bundle_json, args["public_key"], args["private_key"], "ab" * 32)

    with pytest.raises(HybridError, match="do not open"):
        open_bundle(
            report.bundle_json,
            args["public_key"],
            args["private_key"],
            ratchet_shared_key(args["shared_key"]),
        )

    public, private = generate_keypair()
    with pytest.raises(HybridError, match="do not open"):
        open_bundle(report.bundle_json, public, private, args["shared_key"])


def test_each_bundle_field_is_authenticated():
    keys = example_keys()
    report, args = _sealed(keys, "field check")
    bundle = json.loads(report.bundle_json)
    for name in ("salt", "mlkem_ct", "eph_x25519", "wrapped_seed", "nonce", "ct", "tag"):
        tampered = dict(bundle)
        tampered[name] = ("A" if tampered[name][:1] != "A" else "B") + tampered[name][1:]
        with pytest.raises(HybridError, match="do not open|not valid"):
            open_bundle(json.dumps(tampered), args["public_key"], args["private_key"], args["shared_key"])


def test_a_typed_phrase_works_as_the_shared_key():
    keys = example_keys()
    keys["shared_key"] = "my own shared secret phrase 32b!!"
    args = _args(keys, "phrase")
    report = run_experiment(args["public_key"], args["private_key"], args["shared_key"], args["message"])
    assert report.matched is True
    assert report.recovered_text == "phrase"
    assert EXAMPLE["message"] == "hi"
