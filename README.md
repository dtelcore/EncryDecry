# EncryDecry

**This project is an experiment. It has not been audited. Do not use it for production or sensitive data.** [SECURITY.md](SECURITY.md) names which primitives come from vetted libraries. [SPEC.md](SPEC.md) is the hybrid container layout and key schedule.

Interactive terminal app for trying the textbook RSA method in [example.md](example.md). Type two primes and a public exponent, then encrypt a number or a short piece of text and decrypt it again.

The arithmetic lives in [`src/encrydecry/cipher.py`](src/encrydecry/cipher.py). `encrypt` and `decrypt` are the two functions to edit when the method changes. The screen reads those functions, so the rest of the app can stay as it is.

## Requirements

- Python 3.11 or newer
- [Textual](https://textual.textualize.io/) 1.0 or newer, for the terminal app
- [Flask](https://flask.palletsprojects.com/) 3 or newer, for the web lab
- [cryptography](https://cryptography.io/) and [pqcrypto](https://github.com/rustpq/pqcrypto), for the hybrid page

## Install

From the project directory:

```bash
python3.11 -m venv venv
venv/bin/python -m pip install -r requirements.txt
venv/bin/python -m pip install -e .
```

`requirements.txt` installs Textual, Flask, cryptography, and pqcrypto. The second command installs this package, which is what makes both commands work.

## Run the terminal

```bash
venv/bin/python -m encrydecry
```

Quit with Esc or Ctrl+C. Both work while a field is focused.

## Run the web lab

The browser app is a separate program. It does not start the terminal.

```bash
venv/bin/python -m web
```

Open http://127.0.0.1:5000 . RSA is the same textbook lab as the terminal. System — EncryDecry encrypts and decrypts a file with the hybrid public key and your shared key, then downloads the result. Hybrid seals the message with AES-256-GCM. The session key is derived from ML-KEM-768, X25519, a 256-bit shared key, and a seed mixed by the curve walk, braid, 6-node graph, and Calabi-Yau fold. The shared key is separate from the keypair. Generate keys, then Encrypt or Round-trip. Ratchet moves the shared key forward so older bundles stay sealed. The KEM and AES implementations are compiled. The page is a local lab. SIKE is not used.

## Encrypt a file

File sealing uses the same hybrid keys as the web lab. It needs the same installed packages. The whole file is read into memory, sealed, and written as a new `.ed` file. The container stores the public key and the mixer settings. It does not store the private key or the shared key. `encrydecry-keys.txt`, `encrydecry-keys to test.txt`, and the two `.ed` files in the repository root are public fixtures for the review example. The working pair is `encrydecry-keys to test.txt` with `Untitled Design (7) (1).png.ed`. They are not keys to reuse.

```bash
venv/bin/python -m encrydecry.app keygen --public public.key --private private.key
venv/bin/python -m encrydecry.app encrypt notes.txt --public public.key --shared "your shared key"
venv/bin/python -m encrydecry.app decrypt notes.txt.ed --private private.key --shared "your shared key" -o notes-out.txt
```

Type the same shared key on both commands. A phrase is hashed to 32 bytes. A 64-character hex string is the raw key. Leave `--shared` off to type it at a prompt instead. `--shared-file` reads it from a file. Decrypt refuses to replace an existing file unless you pass `--force`.

## Using the screen

The screen has three parts.

**Keys.** Enter the first prime `p`, the second prime `q`, and the public exponent `e`. The app shows the modulus `n = p × q`, the private exponent `d`, and `φ(n) = (p − 1)(q − 1)`. **Tiny example** fills in the values from example.md: `p = 3`, `q = 11`, `e = 3`, and the message `5`. That gives `n = 33`, `φ(n) = 20`, and `d = 7`.

**Message.** Choose **Number** or **Text**.

- Number mode encrypts one whole number. It must be from `0` to `n − 1`. In the tiny example that is `0` to `32`, and `5` encrypts to `26`.
- Text mode stores the whole UTF-8 message as one number. That number also has to be smaller than `n`. A sentence does not fit in `n = 33`. The note under the message says so, and Encrypt stays off. Short text such as `hi` fits with larger primes, for example `p = 251`, `q = 257`, and `e = 3`.

**Open a ciphertext.** Encrypt writes the ciphertext here. You can also paste a ciphertext and press Decrypt. Round-trip encrypts the message and decrypts it again, then reports whether the original came back.

History lists each attempt for the session. It is not saved.

If `p`, `q`, or `e` is cleared or is not a whole number, the last good `n`, `φ(n)`, and `d` stay on screen and the field is marked.

## Releases

`build/releases/encrydecry` is the file tool on its own. It reads and writes the same `.ed` containers as the System page. `build/releases/netcon-encrydecry` is a separate connection tool: a listener with the private key and a connector with the public key. Both sides use the shared key. It binds to `127.0.0.1` unless you choose another host.

```bash
venv/bin/python build/releases/encrydecry/check.py
venv/bin/python build/releases/netcon-encrydecry/check.py
```

## Tests

```bash
venv/bin/python -m pip install -e ".[dev]"
venv/bin/python -m pytest
```

`tests/supertest/` is the hybrid stress suite. The known-answer vectors are in `tests/supertest/kat/hybrid-aead-v2.json`.

A reviewer of the file seal should read [docs/REVIEW.md](docs/REVIEW.md) and run:

```bash
venv/bin/python -m pytest -q tests/test_review.py
```
