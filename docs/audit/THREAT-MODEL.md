# Threat model

Two separate claims. A break of one is not a break of the other.

## Hybrid file seal

Lifted from [docs/REVIEW.md](../REVIEW.md). The implementation is `seal_file` / `open_file`.

A `.ed` file hides its bytes from someone who lacks either the private key or the shared key. Changing the ciphertext, the tag, the encapsulated key, the ephemeral X25519 public key, the wrapped seed, the salt, the nonce, or the stored file name makes `open_file` reject the file. Containers are version 2. Version 1 files do not open.

That rests on ML-KEM-768, X25519, HKDF-SHA256, and AES-256-GCM, used as their libraries specify. The 32-byte seed is wrapped under the KEM shared secrets and is also an input to the session key. There is no mixer and no extra hardness assumption.

Not claimed:

- A reduction proof.
- Constant-time behavior of the Python process. Parsing and JSON run in Python.
- Password strength. A 64-hex shared key is 32 raw bytes. Any other text is unsalted SHA-256 of the UTF-8 string.
- Forward secrecy of the shared key. Each seal uses a fresh encapsulation and a fresh ephemeral X25519 key. The shared key stays until the operator changes it.
- A network protocol, a session, or a replay window. The file name, the public key, and the file size are visible.
- The web **Save keys** file. It stores the private key and the shared key in the clear.

## Netcon version 4

Goals G1–G5 are stated in [docs/netcon-v4.md](../netcon-v4.md) section 9. An honest session is one between an honest listener and an honest connector.

- **G1, key secrecy.** Traffic keys stay secret unless the adversary can compute every input of `SS`. Any one of the PSK, X25519, ML-KEM-1024, Classic McEliece, or HQC-256, kept secret against an honest peer, is enough.
- **G2, connector authentication with injective agreement.** A completed listener session matches exactly one connector run with the same keys, unless both Ed25519 and ML-DSA-87 are broken or both of that connector's signing keys were revealed.
- **G3, listener authentication with injective agreement.** A connector that opens M3 matches exactly one listener run, under the static-key restriction of G1.
- **G4, forward secrecy.** Revealing long-term keys and the PSK after the session ends does not reveal its traffic keys, unless the adversary also breaks X25519, ML-KEM, and HQC, or learns the matching ephemeral secrets.
- **G5, replay.** No M2 is accepted twice.

The connector identity box is encrypted under `kid`. That encryption is part of agreement, not only of identity hiding. A model that sent the identity in the clear allowed an identity swap when both signature schemes were broken. The gate does not cover the box. Integrity of the box is the ChaCha20-Poly1305 tag under `kid`.

### What the Tamarin proofs do not cover

The model is symbolic. See [netcon/FORMAL.md](netcon/FORMAL.md).

- **G6, identity hiding, is not a lemma.** A passive adversary's view of `CPUB` is not proved.
- **X25519 is a KEM, not a Diffie-Hellman equation.** The model has no algebraic relation between the two X25519 shares beyond the KEM rules. A Diffie-Hellman equation search exhausted memory, so that algebra is not in the proof.
- **The record layer is not in the model.** Rekey, padding, direction, and record replay are in `check.py` and the Rust tests, not in Tamarin.
- **Partial cryptanalysis is not modeled.** "Broken" means the adversary can invert that primitive for any key.
- **The oracle only orders goals.** `formal/oracle.py` changes how fast Tamarin searches. It does not change the lemma. A result that needed the oracle is still a result about the lemma. A run that skips already-proved lemmas does not re-prove them.
- **G1–G5 as single formulas are comments, not lemmas.** Tamarin ran out of memory on the combined statements. The file ends with the propositional argument from the piece lemmas `sl_*`, `sc_*`, `al_*`, and `ac_*`. An auditor should check that argument, not look for a lemma named `secrecy_listener`.
- **Code, side channels, and the Python process** are outside the model. Section 10 of the spec asks the Rust core for constant-time compares and zeroizing. The Python reference cannot wipe secrets and is not constant-time.
