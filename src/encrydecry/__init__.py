"""Textbook RSA experiment toolkit."""

__version__ = "0.0.1"

from encrydecry.cipher import (
    CipherError,
    KeyStatus,
    decode_text,
    derive_keys,
    encrypt,
    decrypt,
    encode_text,
    is_prime,
)

__all__ = [
    "CipherError",
    "KeyStatus",
    "decode_text",
    "decrypt",
    "derive_keys",
    "encode_text",
    "encrypt",
    "is_prime",
]


def main() -> None:
    print(f"encrydecry {__version__}")
