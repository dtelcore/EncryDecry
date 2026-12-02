"""Flask lab checks. The Textual tests stay in test_tui.py."""

from encrydecry.hybrid import EXAMPLE, SCALE, run_experiment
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
    assert "SIKE" in text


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
