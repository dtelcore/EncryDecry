"""File sealing with the hybrid public key and a shared key."""

from pathlib import Path

import pytest

from encrydecry.app import main
from encrydecry.hybrid import HybridError, example_keys, open_file, seal_file


def test_file_bytes_round_trip_and_hide_the_shared_key():
    keys = example_keys()
    plain = b"\x00\xff not utf-8 \xff"
    blob = seal_file(plain, "notes.bin", keys["public_key"], "desk drawer")
    assert blob.startswith(b"EDHY")
    assert b"desk drawer" not in blob
    assert keys["private_key"].encode() not in blob
    opened, name = open_file(blob, keys["private_key"], "desk drawer")
    assert opened == plain
    assert name == "notes.bin"


def test_wrong_shared_key_and_a_flipped_byte_do_not_open():
    keys = example_keys()
    blob = seal_file(b"secret", "notes.bin", keys["public_key"], "desk drawer")
    with pytest.raises(HybridError, match="do not open"):
        open_file(blob, keys["private_key"], "other phrase")
    flipped = bytearray(blob)
    flipped[-1] ^= 0x01
    with pytest.raises(HybridError, match="do not open"):
        open_file(bytes(flipped), keys["private_key"], "desk drawer")


def test_cli_encrypts_and_decrypts_a_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    public = tmp_path / "public.key"
    private = tmp_path / "private.key"
    source = tmp_path / "notes.bin"
    source.write_bytes(b"\x00hello file")
    assert main(["keygen", "--public", str(public), "--private", str(private)]) == 0
    assert main(["encrypt", str(source), "--public", str(public), "--shared", "desk drawer"]) == 0
    sealed = tmp_path / "notes.bin.ed"
    opened = tmp_path / "out.bin"
    assert main(
        [
            "decrypt",
            str(sealed),
            "--private",
            str(private),
            "--shared",
            "desk drawer",
            "-o",
            str(opened),
        ]
    ) == 0
    assert opened.read_bytes() == source.read_bytes()
    text = capsys.readouterr().out
    assert "was not saved" in text
    assert "Sealed" in text
    assert "Opened" in text


def test_cli_refuses_to_replace_an_existing_file(tmp_path: Path):
    public = tmp_path / "public.key"
    private = tmp_path / "private.key"
    assert main(["keygen", "--public", str(public), "--private", str(private)]) == 0
    again = main(["keygen", "--public", str(public), "--private", str(private)])
    assert again == 1
    assert private.is_file()
