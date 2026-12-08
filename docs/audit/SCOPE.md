# Scope

## In scope

- The hybrid file seal in `src/encrydecry/hybrid.py` and `src/encrydecry/kem.py`, and the same seal in `build/releases/encrydecry/core.py`. Containers are version 2. Message bundles are version 3.
- The file-seal tests in `tests/test_review.py`, `tests/test_hybrid.py`, `tests/supertest/`, and `lightspeed/review.sh`.
- The known-answer file `tests/supertest/kat/hybrid-aead-v3.json` and the public fixtures in `examples/fixtures/`.
- Netcon version 4: `docs/netcon-v4.md`, `build/releases/netcon-encrydecry/protocol.py`, `netcon.py`, `check.py`, and `vectors/netcon-v4.json`.
- The Rust protocol core in `rust/netcon-v4`, checked by `rust/netcon-v4-tests` against those vectors.
- The Tamarin model `formal/netcon-v4.spthy`, the oracle `formal/oracle.py`, and `formal/run-proofs.sh`.

## Out of scope

- The textbook RSA lab (`src/encrydecry/cipher.py`, the terminal screen, the web RSA page). It is schoolbook RSA with no padding.
- `examples/geminidecrypt.py`. It calls `open_file`. It is not a second implementation of the container.
- Web layout, copy, and figure polish.
- Whether this should replace TLS, SSH, or WireGuard. The specs do not claim that.
- Availability of the listener under load, beyond the backoff described in `docs/netcon-v4.md` section 8. The formal model does not cover denial of service.
- Proof dumps under `formal/out/`. Regenerate them. Do not treat a committed log as evidence unless you produced it.

`audit/evidence/` is gitignored for logs an auditor keeps locally.
