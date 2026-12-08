# Hybrid file seal

Normative layout: [SPEC.md](../../../SPEC.md).

What a reviewer is asked to accept, and the table of checks: [docs/REVIEW.md](../../REVIEW.md).

Library boundaries and the experiment warning: [SECURITY.md](../../../SECURITY.md).

Clone path and the public fixture: [lightspeed/README.md](../../../lightspeed/README.md). `bash lightspeed/review.sh` runs `tests/test_review.py` and opens `examples/fixtures/Untitled Design (7) (1).png.ed`.

Known answers, including the fixed test keys: [tests/supertest/kat/hybrid-aead-v3.json](../../../tests/supertest/kat/hybrid-aead-v3.json). Those keys are public.

Code: `src/encrydecry/hybrid.py`, `src/encrydecry/kem.py`, and the standalone copy `build/releases/encrydecry/core.py`.

Version 2 wraps the seed directly. The session input is `ss_pq || ss_ecdh || seed || psk`. The file label is `encrydecry-file-aead-v2|`. The message label is `encrydecry-hybrid-aead-v3|`. A version 1 container is refused.
