"""Combined hybrid: compiled KEM, shared key, mixer, and AES-256-GCM."""

import json

import pytest

from encrydecry.hybrid import (
    EXAMPLE,
    HybridError,
    example_keys,
    iso_node,
    open_bundle,
    ratchet_shared_key,
    run_experiment,
    seal_message,
)
from encrydecry.kem import generate_keypair


def _args(keys: dict, message: str) -> dict:
    values = {
        "public_key": keys["public_key"],
        "private_key": keys["private_key"],
        "shared_key": keys["shared_key"],
        "message": message,
    }
    for name in ("prime", "a", "b", "c", "d", "x1", "x2", "k"):
        values[name] = int(keys[name])
    return values


def _sealed(keys: dict, message: str = "hi"):
    args = _args(keys, message)
    report = seal_message(
        args.pop("message"),
        args["public_key"],
        args["shared_key"],
        args["prime"],
        args["a"],
        args["b"],
        args["c"],
        args["d"],
        args["x1"],
        args["x2"],
        args["k"],
    )
    return report, args


def test_iso_node_matches_the_step_rule():
    def stepped(start: int, steps: int) -> int:
        node = start % 6
        for index in range(steps):
            node = (node + 1 + (index % 2)) % 6
        return node

    for start in range(6):
        for steps in (0, 1, 2, 3, 5, 12, 100_000):
            assert iso_node(start, steps) == stepped(start, steps)


def test_long_message_round_trips_without_the_private_key_on_seal():
    keys = example_keys()
    message = "héllo " * 800
    args = _args(keys, message)
    sealed = seal_message(
        message,
        args["public_key"],
        args["shared_key"],
        args["prime"],
        args["a"],
        args["b"],
        args["c"],
        args["d"],
        args["x1"],
        args["x2"],
        args["k"],
    )
    assert sealed.opened is False
    assert "mlkem_ct" in sealed.bundle_json
    opened = open_bundle(sealed.bundle_json, **{key: value for key, value in args.items() if key != "message"})
    assert opened.recovered_text == message
    assert opened.session_fp == sealed.session_fp


def test_round_trip_matches_and_stays_under_five_milliseconds():
    keys = example_keys()
    warm = _args(keys, "hi")
    run_experiment(**warm)
    report = run_experiment(**warm)
    assert report.matched is True
    assert report.recovered_text == "hi"
    assert report.elapsed_ms < 5
    assert report.braid_shown
    assert report.iso_shown
    assert report.fold_after != report.fold_before
    assert report.kem_preview


def test_shared_key_is_required_and_is_not_inside_the_keypair():
    keys = example_keys()
    assert keys["shared_key"] not in keys["public_key"]
    assert keys["shared_key"] not in keys["private_key"]
    args = _args(keys, "hi")
    args["shared_key"] = ""
    with pytest.raises(HybridError, match="Shared key is required"):
        run_experiment(**args)


def test_wrong_shared_key_private_key_and_ratchet_do_not_open():
    keys = example_keys()
    report, args = _sealed(keys, "secret note")
    args.pop("message", None)
    opened = open_bundle(report.bundle_json, **args)
    assert opened.recovered_text == "secret note"

    wrong_shared = dict(args)
    wrong_shared["shared_key"] = "ab" * 32
    with pytest.raises(HybridError, match="do not open"):
        open_bundle(report.bundle_json, **wrong_shared)

    advanced = dict(args)
    advanced["shared_key"] = ratchet_shared_key(args["shared_key"])
    with pytest.raises(HybridError, match="do not open"):
        open_bundle(report.bundle_json, **advanced)

    public, private = generate_keypair()
    wrong_private = dict(args)
    wrong_private["public_key"] = public
    wrong_private["private_key"] = private
    with pytest.raises(HybridError, match="do not open"):
        open_bundle(report.bundle_json, **wrong_private)


def test_each_bundle_field_is_authenticated():
    keys = example_keys()
    report, args = _sealed(keys, "field check")
    args.pop("message", None)
    bundle = json.loads(report.bundle_json)
    for name in ("salt", "mlkem_ct", "eph_x25519", "wrapped_seed", "nonce", "ct", "tag"):
        tampered = dict(bundle)
        tampered[name] = ("A" if tampered[name][:1] != "A" else "B") + tampered[name][1:]
        with pytest.raises(HybridError, match="do not open|not valid"):
            open_bundle(json.dumps(tampered), **args)


def test_a_typed_phrase_works_as_the_shared_key():
    keys = example_keys()
    keys["shared_key"] = "my own shared secret phrase 32b!!"
    report = run_experiment(**_args(keys, "phrase"))
    assert report.matched is True
    assert report.recovered_text == "phrase"
    assert EXAMPLE["prime"] == 17
    assert EXAMPLE["k"] == 3
