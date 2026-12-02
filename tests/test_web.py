"""Flask lab checks. The Textual tests stay in test_tui.py."""

import pytest

from encrydecry.hybrid import EXAMPLE, SCALE, HybridError, open_ciphertext, run_experiment
from web.app import create_app


def _client():
    app = create_app()
    app.config["TESTING"] = True
    return app.test_client()


def test_home_redirects_to_rsa():
    response = _client().get("/")
    assert response.status_code == 302
    assert response.location.endswith("/rsa")


def test_rsa_tiny_example_encrypts_and_round_trips():
    client = _client()
    loaded = client.post("/rsa", data={"action": "example"})
    assert b"n = 33" in loaded.data
    assert b"5 should become 26" in loaded.data

    encrypted = client.post(
        "/rsa",
        data={
            "action": "encrypt",
            "p": "3",
            "q": "11",
            "e": "3",
            "mode": "number",
            "message": "5",
            "cipher": "",
        },
    )
    assert b'value="26"' in encrypted.data
    assert b"Encrypted 5" in encrypted.data

    tripped = client.post(
        "/rsa",
        data={
            "action": "roundtrip",
            "p": "3",
            "q": "11",
            "e": "3",
            "mode": "number",
            "message": "5",
            "cipher": "",
        },
    )
    text = tripped.get_data(as_text=True)
    assert "Round-trip matched" in text
    assert "5 → 26 → 5" in text


def test_rsa_text_that_does_not_fit_clears_ciphertext():
    client = _client()
    response = client.post(
        "/rsa",
        data={
            "action": "encrypt",
            "p": "3",
            "q": "11",
            "e": "3",
            "mode": "text",
            "message": "my name is",
            "cipher": "26",
        },
    )
    text = response.get_data(as_text=True)
    assert "not smaller than n = 33" in text
    assert 'name="cipher" value=""' in text


def test_hybrid_text_round_trips_through_each_stage():
    report = run_experiment(**EXAMPLE)
    assert report.recovered_text == "hi"
    assert report.matched is True
    assert report.braid_shown
    assert report.iso_shown
    assert report.fold_after != report.fold_before


def test_hybrid_rejects_text_over_the_limit():
    values = dict(EXAMPLE)
    values["message"] = "a" * 21
    with pytest.raises(HybridError, match="20"):
        run_experiment(**values)


def test_hybrid_decrypt_recovers_the_text():
    report = run_experiment(**EXAMPLE)
    opened = open_ciphertext(
        EXAMPLE["prime"],
        EXAMPLE["a"],
        EXAMPLE["b"],
        EXAMPLE["c"],
        EXAMPLE["d"],
        EXAMPLE["x1"],
        EXAMPLE["k"],
        report.ciphertext,
    )
    assert opened.matched is True
    assert opened.recovered_text == "hi"


def test_hybrid_example_round_trips_on_the_page():
    client = _client()
    response = client.post(
        "/hybrid",
        data={"action": "roundtrip", **{key: str(value) for key, value in EXAMPLE.items()}},
    )
    text = response.get_data(as_text=True)
    assert "Round-trip matched." in text
    assert "not a secure cipher" in text.lower() or "not a secure cipher" in text
    assert "Calabi-Yau" in text
    assert "Braid" in text
    assert "SIKE" in text
    assert "Encryption" in text
    assert "Decryption" in text
    assert "Not in this version" not in text
    assert "<svg" in text


def test_hybrid_noise_bound_too_large_is_not_a_match():
    values = dict(EXAMPLE)
    values["bound"] = SCALE
    report = run_experiment(**values)
    assert report.matched is False
    assert "too large" in report.note

    client = _client()
    response = client.post(
        "/hybrid",
        data={"action": "roundtrip", **{key: str(value) for key, value in values.items()}},
    )
    text = response.get_data(as_text=True)
    assert "too large" in text
    assert "Round-trip matched." not in text
