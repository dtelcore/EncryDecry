# Changelog

## 0.0.8

- Added two Rust programs under `rust/`. `netcon` is the version 4 chat, and `encrydecry-web` is the lab on `127.0.0.1:5000`. Python `protocol.py` and the Python file seal remain the reference. The Rust programs open the same keys, vectors, and `.ed` version 2 files.
- Added `lightspeed/` as the clone path for testing and reviewing. `bash lightspeed/review.sh` runs the file-seal claims and opens the public fixture.
- Added an MIT license, contributing notes, editor settings, and a GitHub Actions test workflow. `make start` creates the virtualenv and installs the package. `encrydecry-file` is the file seal command after that install. Review fixtures live in `examples/fixtures/`. The textbook write-up is `docs/example.md`.
- Added this changelog, the README, and `requirements.txt`.
- Added a separate Flask lab with an RSA page and an experimental hybrid page. The terminal app is unchanged.
- The hybrid page and the file tool seal with AES-256-GCM. The session key comes from compiled ML-KEM-768, X25519, HKDF-SHA256, and a separate 256-bit shared key. File containers are version 2. The seed is wrapped directly. Version 1 files, which used the mixer, do not open. SIKE is not used. The terminal app is unchanged.
- `python -m encrydecry.app` encrypts and decrypts files with that same hybrid key setup. The sealed file keeps the public key, and leaves the private key and the shared key out.
- The web lab System page encrypts and decrypts a file with those keys and downloads the result. Save keys downloads the public key, private key, and shared key before a file is sealed.
- `docs/REVIEW.md` states the file-seal claim, the container, and the checks in `tests/test_review.py`.
- `build/releases/encrydecry` is a standalone file seal that opens the lab's `.ed` files. `build/releases/netcon-encrydecry` is a separate encrypted connection between a listener and a connector.
- Netcon is now wire version 4, specified in `docs/netcon-v4.md`. It uses X25519, ML-KEM-1024, Classic McEliece, and HQC-256 for key exchange, and Ed25519 plus ML-DSA-87 for connector authentication. A mandatory 256-bit shared key gates every connection, and records are a fixed 4096 bytes with rekeying. `protocol.py` is the reference implementation, `rust/netcon-v4` is the constant-time-oriented core, and `vectors/netcon-v4.json` holds the test vectors. Version 3 keys and peers no longer work.
- `docs/audit/` is the entry point for reviewing the file seal and netcon together.

## 0.0.3

- Reorganized the screen into Keys, Message, and ciphertext sections with plain-language hints.
- A message that does not fit in `n` explains why, disables Encrypt, and clears a stale ciphertext.
- Esc and Ctrl+C quit, including while a field is focused.
- Tests cover the tiny example, a text round-trip, a message that is too long, and both quit keys.

## 0.0.2

- Pointed the `encrydecry` command at the Textual app.
- Ignored the Python 3.11 virtualenv in git.

## 0.0.1

- Initial package layout and the textbook RSA helpers from docs/example.md.
