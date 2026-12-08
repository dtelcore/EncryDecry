# Security

**EncryDecry is an experiment. It has not been audited. Do not use it to protect real, private, or production data until it has been independently reviewed.**

A passing test suite means the code round-trips, rejects the tampering cases it checks, and matches its published vectors. It is not a proof that the design is safe.

## Libraries that implement the primitives

The hybrid seal calls these implementations:

- **AES-256-GCM, X25519, and HKDF-SHA256** come from the [`cryptography`](https://cryptography.io/) package, which uses OpenSSL.
- **ML-KEM-768** comes from the [`pqcrypto`](https://github.com/rustpq/pqcrypto) package, which uses PQClean.

The textbook RSA screen is the schoolbook cipher in [docs/example.md](docs/example.md): one modular exponentiation, with no padding and no authentication tag. SIKE is not used. File containers are version 2. The seed is wrapped directly and there is no mixer. Version 1 files do not open.

AES-256-GCM authenticates its plaintext and its additional data under one key. It is not a key-committing AEAD. This project does not add a second committing MAC. Header fields that the spec lists are bound into the transcript, which is both the AES-GCM additional data and part of the HKDF info. A change to one of those fields does not open under the same key. That is header binding, not a claim of key commitment against an attacker who chooses two keys.

## Layout

The byte layout, the HKDF inputs, and the additional-data transcript are written down in [SPEC.md](SPEC.md). Known-answer vectors, including the fixed test keys, are in [tests/supertest/kat/hybrid-aead-v3.json](tests/supertest/kat/hybrid-aead-v3.json). Those keys are test data and are public.
