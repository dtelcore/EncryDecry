# Review notes for the hybrid file seal

This note is the description a reviewer should read before running the tests. It states what the file seal claims, what it does not claim, and which experiment checks each claim. The implementation that this note describes is `seal_file` and `open_file` in `src/encrydecry/hybrid.py`. `examples/geminidecrypt.py` is not that implementation and does not parse this container.

The message page uses the same key schedule with a different info string, `encrydecry-hybrid-aead-v2|`. A file sealed here is not a hybrid-page bundle, and a hybrid-page bundle is not a `.ed` file. The byte layout, HKDF inputs, and additional-data transcript are in [SPEC.md](../SPEC.md). [SECURITY.md](../SECURITY.md) states that this project is un-audited.

## What a reviewer is asked to accept

A `.ed` file hides its bytes from someone who lacks either the private key or the shared key. Changing the ciphertext, the tag, the encapsulated key, the ephemeral X25519 public key, the wrapped seed, the salt, the nonce, the stored file name, or a mixer parameter that changes the transcript makes `open_file` reject the file. The coefficients `a`, `b`, `c`, and `d` enter that transcript after reduction modulo `prime`, so `a` and `a + prime` are the same parameter.

Those two sentences are the whole claim. They rest on four published pieces used as specified by their libraries:

- ML-KEM-768, FIPS 203, through PQClean (`pqcrypto.kem.ml_kem_768`)
- X25519 through OpenSSL (`cryptography`)
- HKDF-SHA256 through OpenSSL
- AES-256-GCM through OpenSSL

The curve walk, the 4-strand braid, the 6-node graph, and the Calabi-Yau fold mix a 32-byte seed under the shared key. They are a keyed permutation with an inverse in `unmix_seed`. They are not a hardness assumption. A review that treats them as the source of confidentiality is reviewing a different design. SIKE is not used.

## What a reviewer should not accept

This note does not claim a reduction proof. It does not claim that the Python process is constant-time. Parsing, JSON, and the mixer run in Python. The compiled KEM and AES calls are the constant-time parts.

It does not claim password strength. A shared key of 64 hex characters is used as 32 raw bytes. Any other text, including `mysecretkey2`, is `SHA-256` of the UTF-8 string with no salt and no stretching. A short phrase is only as strong as a guess of that phrase.

It does not claim forward secrecy for a file. Each seal uses a fresh ML-KEM encapsulation and a fresh ephemeral X25519 key, so a later seal does not reuse that encapsulation. The shared key itself stays the same until the operator changes it. The lab ratchet exists for the hybrid page. File sealing does not advance the shared key.

It does not claim a network protocol. There is no session, no identity binding beyond the keys inside one file, and no replay window. The default mixer field is the small public example: prime 17, `a=1`, `b=0`, `c=1`, `d=1`, `x1=2`, `x2=3`, `k=3`. Those values are stored in the file and checked by the tag. They are not secret, and a prime of 17 is not a security parameter. The prime is read from the header before the tag is checked, so a prime wider than 16 bits is rejected before the primality test and the walk; the tag check is unchanged.

The web **Save keys** button writes the private key and the shared key to a plaintext file. That file is a test aid. A review of confidentiality assumes that file stays with the operator.

The whole file is held in memory. The web lab refuses a body larger than 32 MB.

## Keys

`generate_keypair` returns two text strings.

- `pk1.` plus unpadded URL-safe base64 of a 1184-byte ML-KEM-768 public key and a 32-byte X25519 public key.
- `sk1.` plus unpadded URL-safe base64 of a 2400-byte ML-KEM-768 secret key and a 32-byte X25519 secret key.

The shared key is not an input to key generation and is not written into either string. Encrypt needs the public key and the shared key. Decrypt needs the private key and the same shared key. The public key is stored in the file so the opener can rebuild the transcript. The private key and the shared key are not stored in the file.

## Seal

`seal_file(plain, name, public_key, shared_key)` does the following.

1. Draw a 32-byte seed and a 32-byte salt.
2. Mix the seed with the shared key, the salt, and the mixer parameters. Call the result `mixed`.
3. ML-KEM-768 encapsulate to the public key, producing `ss_pq` and `mlkem_ct`.
4. Generate an ephemeral X25519 key, exchange it with the static X25519 public key, and keep `ss_ecdh` and `eph_x25519`.
5. Wrap `mixed` under HKDF-SHA256 of `ss_pq || ss_ecdh`, salt `salt`, info `encrydecry-seed-wrap-v1`, then AES-256-GCM with a fresh 12-byte nonce and additional data `salt`.
6. Build the transcript, a SHA-256 of length-prefixed parts, in order: the public-key text, `salt`, `mlkem_ct`, `eph_x25519`, the wrapped seed, the ASCII mixer line `prime,a,b,c,d,x1,x2,k` after reducing `a,b,c,d` modulo `prime`, and the file nonce. For a file, one more part is appended: `name` plus a zero byte plus the UTF-8 file name.
7. Derive the session key with HKDF-SHA256. The input keying material is `ss_pq || ss_ecdh || mixed || seed || psk`. The salt is `salt`. The info is `encrydecry-file-aead-v1|` followed by the transcript.
8. Encrypt the file bytes with AES-256-GCM under that session key. The nonce is 12 random bytes. The additional data is the transcript. The last 16 bytes are the tag and are stored separately from the ciphertext.

## Container

```
4 bytes  ASCII EDHY
1 byte   version 1
4 bytes  header length, big-endian
N bytes  JSON header, UTF-8, no extra whitespace
rest     AES-GCM ciphertext, without the tag
```

The header carries `v`, `name`, `public_key`, `prime`, `a`, `b`, `c`, `d`, `x1`, `x2`, `k`, and unpadded URL-safe base64 of `salt`, `mlkem_ct`, `eph_x25519`, `wrapped_seed`, `nonce`, and `tag`. A header longer than 65536 bytes is rejected.

`open_file` reads those fields, decapsulates, unwraps, unmixes, rebuilds the transcript, and checks the tag. A wrong key and a tampered field both end as `HybridError`. Messages that say a required value is missing are left as that missing-value error.

## How a reviewer should test

Install the same tree the operator is running, then run the automated review. It is the list below, encoded as tests:

```bash
venv/bin/python -m pip install -e ".[dev,web]"
venv/bin/python -m pytest -q tests/test_review.py
```

`tests/test_hybrid.py` and `tests/test_app.py` cover the message bundle and the command-line seal. `tests/test_web.py` covers the System page, including **Save keys**. The review file is the one that matches the claims in this note.

Each row is one claim and the observation that supports it.

| Claim | Observation the test requires |
| --- | --- |
| The right private key and shared key restore the bytes | Two different seals of the same PNG-like bytes both open to those bytes |
| Seals are fresh | Those two containers are not equal |
| The shared key is not in the public key, the private key, or the file | The phrase is absent from all three |
| The private key is not in the file | The `sk1.` text is absent from the container |
| The public key is in the file | The `pk1.` text is present |
| A different shared key fails | `open_file` raises |
| A different private key fails | `open_file` raises |
| One flipped ciphertext byte fails | `open_file` raises |
| A changed stored file name fails | `open_file` raises |
| A changed mixer prime fails | `open_file` raises |
| A truncated or non-EDHY file fails | `open_file` raises |
| An empty shared key is refused before sealing | `seal_file` raises |

A review that stops after one successful decrypt has checked the first row only. The decrypt of `examples/fixtures/Untitled Design (7) (1).png.ed` to `examples/fixtures/decryptedpng.png` was that first row.

## Hands-on repeat of the System page

Use a shared key you can afford to throw away. A short phrase is fine for this exercise and is a weak key for anything else.

1. Open http://127.0.0.1:5000/system .
2. Type the shared key. Press **Generate keys for**. Press **Save keys**. Keep `encrydecry-keys.txt`.
3. Encrypt a small PNG. Confirm a `.ed` download, and confirm the original PNG and the saved key file are still the only copies of the plaintext and the private key.
4. Decrypt that `.ed` file in a new browser session, pasting the three values from the saved key file. The download must match the PNG byte for byte.
5. Repeat the decrypt with one character changed in the shared key. The page must refuse.
6. Repeat the decrypt with the private key from a second **Generate keys for**. The page must refuse.
7. Flip one byte near the end of the `.ed` file with a hex editor and decrypt again. The page must refuse.

The command-line form of the same positive check is:

```bash
venv/bin/python -m encrydecry.app encrypt sample.png --public public.key --shared-file shared.txt
venv/bin/python -m encrydecry.app decrypt sample.png.ed --private private.key --shared-file shared.txt -o restored.png
cmp sample.png restored.png
```

## What would count as a break

Any of the following, against this construction rather than against a short passphrase:

- Opening a file with the public key and the file alone.
- Opening a file with the private key while the shared key is wrong.
- Opening a file after a one-byte change that the opener accepts as the original plaintext.
- Finding the shared key, or a 32-byte value that opens the file, inside the public key, the private key, or the container.
- A second implementation of this note that disagrees with `open_file` on a container `seal_file` produced.

Guessing `mysecretkey2` is a break of that phrase, not of ML-KEM-768 or AES-256-GCM.

## What this review still leaves open

Nobody has written a second implementation from this note and compared containers. Nobody has reviewed the Python mixer for timing. The file format has no version negotiation beyond rejecting a version byte other than 1. There is no statement yet for an encrypted connection. A connection would need its own transcript, a fresh encapsulation per session, and a rule for nonces. It should not reuse a file container as a packet.
