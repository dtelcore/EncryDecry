# Hybrid wire format and key schedule

This is the byte layout implemented by `src/encrydecry/hybrid.py` and `src/encrydecry/kem.py`. The known-answer file [tests/supertest/kat/hybrid-aead-v2.json](tests/supertest/kat/hybrid-aead-v2.json) was produced from this text with the coins listed in that file.

The project is an experiment. See [SECURITY.md](SECURITY.md).

## Primitives

| Role | Primitive | Implementation |
| --- | --- | --- |
| Message AEAD | AES-256-GCM | `cryptography` (OpenSSL) |
| Seed wrap | AES-256-GCM | `cryptography` (OpenSSL) |
| Key derivation | HKDF-SHA256, 32-byte output | `cryptography` (OpenSSL), RFC 5869 |
| Static and ephemeral DH | X25519, raw 32-byte keys | `cryptography` (OpenSSL) |
| Post-quantum KEM | ML-KEM-768 | `pqcrypto` (PQClean) |

ML-KEM-768 sizes are 1184 (public), 2400 (secret), 1088 (ciphertext), and 32 (shared secret). X25519 public and secret keys are 32 bytes each. `pqcrypto`'s encapsulate function does not accept coins, so a known-answer vector records one encapsulation and checks it with decapsulation.

HKDF-SHA256 with a 32-byte output is one expand block:

```text
PRK = HMAC-SHA256(salt, IKM)
OKM = HMAC-SHA256(PRK, info || 0x01)
```

When the ratchet omits the salt, the salt is 32 zero bytes, which is RFC 5869's default.

## Keys

A public key is the ASCII string `pk1.` followed by unpadded URL-safe base64 of `mlkem_public || x25519_public` (1216 bytes).

A private key is the ASCII string `sk1.` followed by unpadded URL-safe base64 of `mlkem_secret || x25519_secret` (2432 bytes). The X25519 secret is the raw 32-byte scalar.

URL-safe base64 uses the alphabet `A–Z a–z 0–9 - _` and drops `=` padding. Decoders restore the padding to a multiple of four.

The command-line tool writes each key file with a trailing newline and strips whitespace when it reads the file back. The transcript uses the stripped public-key string.

The shared key is not stored in either key. `parse_shared_key` strips the text. A remaining string of exactly 64 hex characters (`0-9`, `a-f`, `A-F`) is the raw 32-byte PSK. Any other non-empty string is hashed with SHA-256 over its UTF-8 bytes, and that digest is the PSK.

## Coins

Each seal draws:

| Name | Length | Use |
| --- | --- | --- |
| seed | 32 | Mixer input, and a direct HKDF input |
| salt | 32 | Mixer HMAC, both HKDF salts, wrap additional data, transcript |
| ML-KEM coins | internal | Encapsulation randomness inside PQClean |
| ephemeral X25519 secret | 32 | `X25519(eph, recipient_public)` |
| wrap nonce | 12 | AES-GCM nonce for the mixed seed |
| message nonce | 12 | AES-GCM nonce for the plaintext |

## Seed mixer

The mixer turns `seed` into `mixed`. Both values later enter the session-key IKM. `p` is the field prime. It must be greater than 2 and at most 16 bits (`p.bit_length() <= 16`, so `p < 65536`); a larger value is rejected before the primality test and before the walk, on seal and on open. `a`, `b`, `c`, and `d` are reduced modulo `p` before this step. The walk reduces `x1` and `x2`; the transcript below does not.

1. Start at `(x1 mod p, x2 mod p)`.
2. Step `k` times. One step sends `(x1, x2)` to `(x2 mod p, (x1 + poly(x2)) mod p)`, where `poly(x) = x^5 + a x^3 + b x^2 + c x + d` modulo `p`. The final pair is the pair after `k` steps.
3. Copy the 32-byte seed into a buffer.
4. XOR the buffer with `HMAC-SHA256(key=PSK, message=mix || 0x00 || salt)`.
5. Add the low 8 bits of the final `x` coordinate to byte 0, and the low 8 bits of the final `y` coordinate to byte 1, modulo 256.
6. Split the buffer into eight 4-byte blocks. For each block, apply the braid word from left to right. Step `i` (from 0) has generator `(i mod 3) + 1` and sign `+` when `i` is even, `-` when `i` is odd. On a block, generator `g` uses index `|g| - 1`. A positive generator replaces `(left, right)` with `(right, (left + 1) mod 256)`. A negative generator replaces `(left, right)` with `((right - 1) mod 256, left)`.
7. Let `shift` be the 6-node walk below, starting from the final `x` coordinate and taking `k` steps. Add `shift + index` to every byte, modulo 256.
8. Fold bytes `0, 3, 6, …, 27`. For each triple `(x, y, z)`, write `(y, z, (x + y·z + 1) mod 256)`. Bytes 30 and 31 stay as they are.

The 6-node value is an integer in `0..5`:

```text
node = start mod 6
pairs, rest = divmod(steps, 2)
node = (node + 3 * pairs) mod 6
if rest = 1: node = (node + 1) mod 6
```

## Seed wrap

```text
IKM  = ss_pq || ss_ecdh          (32 + 32 bytes)
salt = the 32-byte seal salt
info = "encrydecry-seed-wrap-v1" (ASCII, no trailing bar)
```

`ss_pq` is the ML-KEM-768 shared secret. `ss_ecdh` is the X25519 shared secret `X25519(ephemeral_secret, recipient_public)`.

The wrap key is HKDF-SHA256 of that input. AES-256-GCM then encrypts the 32-byte `mixed` seed with the 12-byte wrap nonce and additional data equal to the raw salt. The stored wrapped seed is:

```text
wrap_nonce (12) || ciphertext (32) || tag (16)    = 60 bytes
```

## Transcript

The transcript is one SHA-256 digest. It is the AES-GCM additional data for the message, and it is appended to the session-key HKDF info. The digest is over length-prefixed parts, each part encoded as a 4-byte big-endian length followed by the bytes:

1. Public key string, UTF-8.
2. Salt, 32 bytes.
3. ML-KEM-768 ciphertext, 1088 bytes.
4. Ephemeral X25519 public key, 32 bytes.
5. Wrapped seed, 60 bytes.
6. Curve string, ASCII `prime,a,b,c,d,x1,x2,k` with `a,b,c,d` already reduced modulo `prime`. `x1`, `x2`, and `k` are the integers passed to seal, printed in decimal. The known-answer curve string is `17,1,0,1,1,2,3,3`.
7. Message nonce, 12 bytes.
8. File extra, only when sealing a file. The bytes are `name` || `0x00` || UTF-8 file name. Message bundles omit this part entirely. They do not write a zero length.

## Session key

```text
IKM  = ss_pq || ss_ecdh || mixed || seed || psk     (five 32-byte values, 160 bytes)
salt = the 32-byte seal salt
info = label || transcript                         (transcript is the 32-byte digest)
```

The label includes the trailing `|` and is different for the two containers:

- Message bundle: `encrydecry-hybrid-aead-v2|`
- EDHY file: `encrydecry-file-aead-v1|`

The session key is the 32-byte HKDF-SHA256 output. AES-256-GCM encrypts the plaintext with the 12-byte message nonce and additional data equal to the transcript digest. `cryptography` returns `ciphertext || tag`. The ciphertext is stored alone. The 16-byte tag is stored alone. An empty plaintext produces an empty ciphertext and a 16-byte tag.

## Message bundle

`seal_message` returns JSON from `json.dumps(bundle, indent=2)`. Parsers accept any JSON encoding of the same object. Object key order in the produced text is:

```text
v, salt, mlkem_ct, eph_x25519, wrapped_seed, nonce, ct, tag
```

`v` is the integer `2`. Every other field is unpadded URL-safe base64. Decoded lengths are salt 32, ML-KEM ciphertext 1088, ephemeral public key 32, wrapped seed 60, nonce 12, ciphertext equal to the plaintext length, and tag 16. The ciphertext field may be an empty string when the plaintext is empty. The other fields may not be empty.

The bundle does not contain the public key, the private key, or the shared key. The opener supplies all three. The public key string is still an input to the transcript, so a different public key string does not open the bundle.

## EDHY file container

The command-line tool writes this container with the suffix `.ed`. The magic inside the file is `EDHY`.

```text
offset 0   magic        4    45 44 48 59     ASCII "EDHY"
offset 4   version      1    0x01
offset 5   header_len   4    uint32, big-endian, at most 65536
offset 9   header       header_len           UTF-8 JSON
offset 9+header_len     ciphertext           plaintext length, no tag
```

The header is `json.dumps(header, separators=(",", ":"))` encoded as UTF-8. `json.dumps` escapes non-ASCII as `\u` sequences (`ensure_ascii` remains on). Produced key order is:

```text
v, name, public_key, prime, a, b, c, d, x1, x2, k,
salt, mlkem_ct, eph_x25519, wrapped_seed, nonce, tag
```

`v` is the integer `1`. `name` and `public_key` are JSON strings. The curve fields are JSON numbers, the same integers passed to `seal_file`, before reduction. The remaining fields are the same base64 strings as in a message bundle. The ciphertext is the raw bytes after the header, not a header field. The tag stays in the header.

On open, the file rebuilds a version-2 message bundle from the parsed header and the raw ciphertext, then uses the file HKDF label and the file-name extra. The private key and the shared key come from the opener. The public key and the curve numbers come from the header.

## What is bound into the additional data

These values are inside the transcript, so they change both the session key and the AES-GCM tag:

- the public key string
- the salt
- the ML-KEM-768 ciphertext
- the ephemeral X25519 public key
- the wrapped seed, which includes the wrap nonce and the wrap tag
- the curve string, with `a`, `b`, `c`, and `d` reduced modulo `prime`
- the message nonce
- for a file, the file name and the `name\x00` prefix

The message ciphertext is authenticated by the GCM tag. The tag is the authenticator, so it is not itself an input to the transcript.

These checks happen before decryption and are not transcript inputs:

- the four magic bytes `EDHY`
- the outer version byte `0x01`
- the header length and the 65536-byte cap
- the file header field `v` equal to `1`
- the message bundle field `v` equal to `2`
- JSON parsing, field types, and the fixed lengths of salt, nonce, and tag

The JSON encoding is not authenticated. Whitespace and key order can change and the file still opens, as long as the parsed values are unchanged. `a`, `b`, `c`, and `d` are authenticated after reduction, so replacing `a` with `a + prime` is the same field element and still opens. Replacing `a` with `a + 1` does not. `x1` and `x2` are authenticated as written, so replacing `x1` with `x1 + prime` does not open, even though the walk would reduce it.

## Ratchet

The ratchet is a separate HKDF, not a seal:

```text
IKM  = current PSK
salt = 32 zero bytes
info = "encrydecry-psk-ratchet-v1"
```

The result is lowercase hex. Older bundles stay sealed under the previous PSK.

## Domain separation

- `encrydecry-hybrid-aead-v2|` is the session-key info for a message bundle.
- `encrydecry-file-aead-v1|` is the session-key info for an EDHY file.
- `encrydecry-seed-wrap-v1` is the HKDF info for the key that wraps the mixed seed.
- `encrydecry-psk-ratchet-v1` is the HKDF info for the shared-key ratchet.
- `mix`, a zero byte, and the salt are the HMAC-SHA256 message. The HMAC key is the PSK, and the digest is XORed into the seed.

The two session labels keep a message bundle from opening as a file, and the reverse. The wrap key does not reuse the session label. The wrap additional data is the raw salt. The message additional data is the transcript digest.
