# EncryDecry

**This project is an experiment. It has not been audited. Do not use it for production or sensitive data.** [SECURITY.md](SECURITY.md) names which primitives come from vetted libraries. [SPEC.md](SPEC.md) is the hybrid container layout and key schedule. [docs/audit/README.md](docs/audit/README.md) is the map for a reviewer of the file seal and of netcon. After you clone, start testing and reviewing from [lightspeed/README.md](lightspeed/README.md). How to work on the code is in [CONTRIBUTING.md](CONTRIBUTING.md).

Interactive terminal app for trying the textbook RSA method in [docs/example.md](docs/example.md). Type two primes and a public exponent, then encrypt a number or a short piece of text and decrypt it again.

The arithmetic lives in [`src/encrydecry/cipher.py`](src/encrydecry/cipher.py). `encrypt` and `decrypt` are the two functions to edit when the method changes. The screen reads those functions, so the rest of the app can stay as it is.

## Start

Python 3.11 or newer. From the project directory:

```bash
make start
```

That creates `venv` and installs this package with the web and test extras: Textual for the terminal, Flask for the lab, and cryptography plus pqcrypto for the hybrid seal. The same install without Make is:

```bash
python3.11 -m venv venv
venv/bin/python -m pip install -e ".[web,dev]"
```

`requirements.txt` lists the base dependency and the web extra. The editable install is what puts `encrydecry`, `encrydecry-web`, and `encrydecry-file` on `PATH`.

```bash
make tui
make web
make file
```

`make tui` is the terminal. Quit with Esc or Ctrl+C. Both work while a field is focused.

`make web` is the browser lab at http://127.0.0.1:5000 . It does not start the terminal. RSA is the same textbook lab as the terminal. System — EncryDecry encrypts and decrypts a file with the hybrid public key and your shared key, then downloads the result. Hybrid seals the message with AES-256-GCM. The session key is derived from ML-KEM-768, X25519, HKDF-SHA256, and a separate 256-bit shared key. The 32-byte seed is wrapped directly. There is no mixer. The shared key is separate from the keypair. Generate keys, then Encrypt or Round-trip. Ratchet moves the shared key forward so older bundles stay sealed. The KEM and AES implementations are compiled. The page is a local lab. SIKE is not used. Set `ENCRYDECRY_SECRET` to override the lab session secret.

`make file` prints the file-tool help. Pass a real command with `make file ARGS="keygen --help"`, or call `venv/bin/encrydecry-file` after install.

## Layout

```text
lightspeed/         clone, install, test, and review
src/encrydecry/     textbook RSA, hybrid seal, file command line, terminal
web/                Flask lab (RSA, hybrid message, file system page)
tests/              pytest, including tests/supertest/ and the review checks
docs/               textbook example, wire spec, and the audit package
examples/           public review fixtures and a separate decrypt sketch
build/releases/     standalone file tool and the netcon listener
rust/               netcon version 4 core, plus the Rust chat program and web lab
formal/             Tamarin model of netcon version 4
```

A reviewer of the file seal follows [lightspeed/README.md](lightspeed/README.md), then [docs/REVIEW.md](docs/REVIEW.md).

## Using the screen

The screen has three parts.

**Keys.** Enter the first prime `p`, the second prime `q`, and the public exponent `e`. The app shows the modulus `n = p × q`, the private exponent `d`, and `φ(n) = (p − 1)(q − 1)`. **Tiny example** fills in the values from docs/example.md: `p = 3`, `q = 11`, `e = 3`, and the message `5`. That gives `n = 33`, `φ(n) = 20`, and `d = 7`.

**Message.** Choose **Number** or **Text**.

- Number mode encrypts one whole number. It must be from `0` to `n − 1`. In the tiny example that is `0` to `32`, and `5` encrypts to `26`.
- Text mode stores the whole UTF-8 message as one number. That number also has to be smaller than `n`. A sentence does not fit in `n = 33`. The note under the message says so, and Encrypt stays off. Short text such as `hi` fits with larger primes, for example `p = 251`, `q = 257`, and `e = 3`.

**Open a ciphertext.** Encrypt writes the ciphertext here. You can also paste a ciphertext and press Decrypt. Round-trip encrypts the message and decrypts it again, then reports whether the original came back.

History lists each attempt for the session. It is not saved.

If `p`, `q`, or `e` is cleared or is not a whole number, the last good `n`, `φ(n)`, and `d` stay on screen and the field is marked.

## Encrypt a file

File sealing uses the same hybrid keys as the web lab. It needs the web extra from `make start`. The whole file is read into memory, sealed, and written as a new `.ed` file. The container stores the public key. It does not store the private key or the shared key. Version 1 files do not open. The files in `examples/fixtures/` are public fixtures for the review example. The working pair is `encrydecry-keys to test.txt` with `Untitled Design (7) (1).png.ed`. They are not keys to reuse.

```bash
venv/bin/encrydecry-file keygen --public public.key --private private.key
venv/bin/encrydecry-file encrypt notes.txt --public public.key --shared "your shared key"
venv/bin/encrydecry-file decrypt notes.txt.ed --private private.key --shared "your shared key" -o notes-out.txt
```

`python -m encrydecry.app` is the same tool. Type the same shared key on both commands. A phrase is hashed to 32 bytes. A 64-character hex string is the raw key. Leave `--shared` off to type it at a prompt instead. `--shared-file` reads it from a file. Decrypt refuses to replace an existing file unless you pass `--force`.

## Releases

`build/releases/encrydecry` is the file tool on its own. It reads and writes the same `.ed` containers as the System page. `build/releases/netcon-encrydecry` is a separate connection tool, netcon wire version 4 (`docs/netcon-v4.md`). Python `protocol.py` is the reference. `rust/netcon-v4` is the constant-time-oriented core and is checked against the same vectors. A listener holds its secret key and a list of authorized connector fingerprints. A connector holds its own identity and the listener's public key file. Both sides use a 64-hex shared key. It binds to `127.0.0.1` unless you choose another host.

## Run the Rust programs

Python remains the reference. From `rust/`, two binaries are the programs you can run: `netcon` is the version 4 chat, and `encrydecry-web` is the lab on http://127.0.0.1:5000 . The commands match `netcon.py` and the three Flask pages. Details are in [rust/README.md](rust/README.md).

```bash
cd rust
cargo run -p netcon -- --help
cargo run -p encrydecry-web
```

```bash
venv/bin/python build/releases/encrydecry/check.py
venv/bin/python build/releases/netcon-encrydecry/check.py
```

## Tests

```bash
make test
```

`tests/supertest/` is the hybrid stress suite. The known-answer vectors are in `tests/supertest/kat/hybrid-aead-v3.json`.

```bash
venv/bin/python -m pytest -q tests/test_review.py
```
