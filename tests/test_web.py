"""Flask lab checks. The Textual tests stay in test_tui.py."""

import html
import re
from io import BytesIO

from encrydecry.hybrid import EXAMPLE
from web.app import create_app


def _client():
    app = create_app()
    app.config["TESTING"] = True
    return app.test_client()


def _form(page: str) -> dict:
    fields = {}
    for name in ("public_key", "private_key", "message", "cipher"):
        match = re.search(rf'<textarea[^>]*name="{name}"[^>]*>(.*?)</textarea>', page, re.S)
        fields[name] = html.unescape(match.group(1)) if match else ""
    for name in ("shared_key", "prime", "a", "b", "c", "d", "x1", "x2", "k"):
        match = re.search(rf'name="{name}" value="([^"]*)"', page)
        fields[name] = html.unescape(match.group(1)) if match else ""
    return fields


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


def test_hybrid_page_round_trips_and_opens():
    client = _client()
    loaded = client.post("/hybrid", data={"action": "example"})
    fields = _form(loaded.get_data(as_text=True))
    assert fields["message"] == EXAMPLE["message"]
    response = client.post("/hybrid", data={"action": "roundtrip", **fields})
    text = response.get_data(as_text=True)
    assert "Round-trip matched." in text
    assert "AES-256-GCM" in text
    assert "ML-KEM" in text
    assert "Calabi-Yau" in text
    assert "Braid" in text
    assert "SIKE" in text
    assert "Encryption" in text
    assert "Decryption" in text
    assert "<svg" in text

    opened = _form(text)
    opened["message"] = "something else"
    opened["action"] = "decrypt"
    decrypted = client.post("/hybrid", data=opened)
    assert "Recovered the text hi." in decrypted.get_data(as_text=True)


def test_hybrid_page_rejects_a_missing_shared_key():
    client = _client()
    loaded = client.post("/hybrid", data={"action": "example"})
    fields = _form(loaded.get_data(as_text=True))
    fields["shared_key"] = ""
    fields["action"] = "encrypt"
    response = client.post("/hybrid", data=fields)
    assert "Shared key is required." in response.get_data(as_text=True)


def test_hybrid_page_generate_keys_for_keeps_the_typed_shared_key():
    client = _client()
    shared = "ab" * 32
    response = client.post(
        "/hybrid",
        data={"action": "keygen_for", "shared_key": shared, "message": "mine"},
    )
    text = response.get_data(as_text=True)
    fields = _form(text)
    assert "Generate keys for" in text
    assert fields["shared_key"] == shared
    assert fields["public_key"].startswith("pk1.")
    assert fields["private_key"].startswith("sk1.")
    assert fields["message"] == "mine"
    assert "for the shared key you typed" in text


def test_system_page_encrypts_and_decrypts_a_file():
    client = _client()
    page = client.get("/system")
    text = page.get_data(as_text=True)
    assert "System — EncryDecry" in text
    assert "Encrypt file" in text
    assert "Decrypt file" in text

    ready = client.post("/system", data={"action": "keygen_for", "shared_key": "desk drawer"})
    fields = _form(ready.get_data(as_text=True))
    assert fields["shared_key"] == "desk drawer"
    assert fields["public_key"].startswith("pk1.")

    sealed = client.post(
        "/system",
        data={
            "action": "encrypt",
            "public_key": fields["public_key"],
            "private_key": fields["private_key"],
            "shared_key": "desk drawer",
            "plain_file": (BytesIO(b"\x00hello file"), "notes.bin"),
        },
    )
    assert sealed.status_code == 200
    assert sealed.data.startswith(b"EDHY")
    assert "notes.bin.ed" in sealed.headers["Content-Disposition"]

    opened = client.post(
        "/system",
        data={
            "action": "decrypt",
            "public_key": fields["public_key"],
            "private_key": fields["private_key"],
            "shared_key": "desk drawer",
            "sealed_file": (BytesIO(sealed.data), "notes.bin.ed"),
        },
    )
    assert opened.data == b"\x00hello file"
    assert 'filename="notes.bin"' in opened.headers["Content-Disposition"] or "notes.bin" in opened.headers["Content-Disposition"]

    rejected = client.post(
        "/system",
        data={
            "action": "decrypt",
            "private_key": fields["private_key"],
            "shared_key": "other phrase",
            "sealed_file": (BytesIO(sealed.data), "notes.bin.ed"),
        },
    )
    assert "do not open" in rejected.get_data(as_text=True)


def test_system_page_saves_keys_before_encryption():
    client = _client()
    ready = client.post("/system", data={"action": "keygen_for", "shared_key": "mysecretkey"})
    fields = _form(ready.get_data(as_text=True))
    saved = client.post(
        "/system",
        data={
            "action": "save_keys",
            "public_key": fields["public_key"],
            "private_key": fields["private_key"],
            "shared_key": "mysecretkey",
        },
    )
    text = saved.data.decode("utf-8")
    assert saved.headers["Content-Type"].startswith("text/plain")
    assert "encrydecry-keys.txt" in saved.headers["Content-Disposition"]
    assert f"public_key\n{fields['public_key']}\n" in text
    assert f"private_key\n{fields['private_key']}\n" in text
    assert "shared_key\nmysecretkey\n" in text

    missing = client.post("/system", data={"action": "save_keys", "shared_key": "mysecretkey"})
    assert "before saving" in missing.get_data(as_text=True)
