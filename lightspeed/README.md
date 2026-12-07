# Lightspeed

Start here after you clone. This directory is the path for testing and reviewing. The rest of the repository is the code that path runs.

**This project is an experiment. It has not been audited. Do not use it for production or sensitive data.**

## Clone and install

Python 3.11 or newer. From the repository root (the directory that contains this `lightspeed` folder):

```bash
make start
```

That creates `venv` and installs the package with the web and test extras. Without Make:

```bash
python3.11 -m venv venv
venv/bin/python -m pip install -e ".[web,dev]"
```

## Test and review

From the repository root:

```bash
bash lightspeed/review.sh
```

That script does two things.

1. It runs `tests/test_review.py`. Those tests are the file-seal claims: the right keys restore the bytes, a second seal is different, the shared key and the private key stay out of the file, and a wrong key, a flipped byte, a renamed file, a changed mixer prime, a truncated file, and an empty shared key are refused.
2. It opens the public fixture `examples/fixtures/Untitled Design (7) (1).png.ed` with `examples/fixtures/encrydecry-keys to test.txt` and checks the plaintext against `examples/fixtures/decryptedpng.png`.

A matching decrypt is only the first claim. The script is not finished until the review tests pass as well.

The lab around that seal:

```bash
venv/bin/python -m pytest -q tests/test_hybrid.py tests/test_app.py tests/test_web.py
```

The whole suite, including `tests/supertest/`:

```bash
make test
```

## What to read

Read these before treating a passing run as a security result.

- [SECURITY.md](../SECURITY.md) — which primitives come from vetted libraries, and what this repository does not claim.
- [SPEC.md](../SPEC.md) — hybrid container layout and key schedule.
- [docs/REVIEW.md](../docs/REVIEW.md) — the file-seal claim, the container, and the row each review test checks.
- [docs/example.md](../docs/example.md) — textbook RSA used by the terminal and the RSA page. That screen is one modular exponentiation, with no padding and no tag.

`examples/geminidecrypt.py` is not the implementation under review. The implementation is `seal_file` and `open_file` in `src/encrydecry/hybrid.py`.

## The claim under review

A `.ed` file hides its bytes from someone who lacks either the private key or the shared key. Changing the ciphertext, the tag, the encapsulated key, the ephemeral X25519 public key, the wrapped seed, the salt, the nonce, the stored file name, or a mixer parameter that changes the transcript makes `open_file` reject the file.

That claim uses ML-KEM-768, X25519, HKDF-SHA256, and AES-256-GCM from their libraries. The curve walk, braid, 6-node graph, and Calabi-Yau fold only mix a 32-byte seed. They are not a hardness assumption. SIKE is not used.

The fixtures are public test data. The shared key in the fixture file is the short phrase `mysecretkey2`. Guessing that phrase breaks the phrase. It does not break the construction. Do not reuse these keys.

## Hands-on

Fresh keys, from the repository root:

```bash
venv/bin/encrydecry-file keygen --public public.key --private private.key
printf '%s\n' 'a-phrase-you-can-throw-away' > shared.txt
venv/bin/encrydecry-file encrypt sample.png --public public.key --shared-file shared.txt
venv/bin/encrydecry-file decrypt sample.png.ed --private private.key --shared-file shared.txt -o restored.png
cmp sample.png restored.png
```

Web lab, same checks as [docs/REVIEW.md](../docs/REVIEW.md):

```bash
make web
```

Open http://127.0.0.1:5000/system . Use a shared key you can throw away.

1. Type the shared key. Press **Generate keys for**. Press **Save keys**. Keep `encrydecry-keys.txt`.
2. Encrypt a small PNG. Confirm a `.ed` download. The original PNG and the saved key file stay the only copies of the plaintext and the private key.
3. Decrypt that `.ed` file in a new browser session, pasting the three values from the saved key file. The download must match the PNG byte for byte.
4. Repeat the decrypt with one character changed in the shared key. The page must refuse.
5. Repeat the decrypt with the private key from a second **Generate keys for**. The page must refuse.
6. Flip one byte near the end of the `.ed` file and decrypt again. The page must refuse.

## Where the code lives

```text
src/encrydecry/hybrid.py   seal_file and open_file
src/encrydecry/kem.py      ML-KEM-768, X25519, shared-key parsing
src/encrydecry/app.py      file command line (encrydecry-file)
src/encrydecry/cipher.py   textbook RSA
src/encrydecry/tui.py      terminal
web/                       Flask lab
tests/test_review.py       the claims this quickstart runs
examples/fixtures/         public review files
build/releases/            standalone file tool and the netcon listener
```

`make tui` is the textbook terminal. `make file` prints the file-tool help.
