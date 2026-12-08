# Audit package

Two tracks, one entry point. Neither track is a replacement for TLS, SSH, or WireGuard until an independent reviewer says so. This directory only points at the artifacts. The normative text stays in [SPEC.md](../../SPEC.md) and [docs/netcon-v4.md](../netcon-v4.md).

| Track | What it is | Start here |
| --- | --- | --- |
| Hybrid file seal | `.ed` version 2 and message bundles version 3. ML-KEM-768, X25519, HKDF-SHA256, AES-256-GCM. The seed is wrapped directly. Version 1 does not open. | [hybrid/README.md](hybrid/README.md) |
| Netcon v4 | One suite, no negotiation. X25519, ML-KEM-1024, Classic McEliece 6688128, HQC-256, Ed25519, ML-DSA-87. Python is the reference. Rust is the constant-time-oriented core. | [netcon/README.md](netcon/README.md) |

## Status

Not independently audited. The checks in [REPRODUCE.md](REPRODUCE.md) are what this repository can run itself. Fill [MANIFEST.md](MANIFEST.md) with the commit and tool versions you actually ran. Write findings in [templates/FINDINGS.md](templates/FINDINGS.md).

Scope is [SCOPE.md](SCOPE.md). Claims and the limits of those claims are [THREAT-MODEL.md](THREAT-MODEL.md).

## Map

| Question | Artifact |
| --- | --- |
| What is in scope? | [SCOPE.md](SCOPE.md) |
| What is claimed, and what is not? | [THREAT-MODEL.md](THREAT-MODEL.md) |
| How do I reproduce the checks? | [REPRODUCE.md](REPRODUCE.md) |
| Which commit and tools? | [MANIFEST.md](MANIFEST.md) |
| File-seal bytes | [SPEC.md](../../SPEC.md), [docs/REVIEW.md](../REVIEW.md), `tests/supertest/kat/hybrid-aead-v3.json` |
| Netcon bytes | [docs/netcon-v4.md](../netcon-v4.md), `build/releases/netcon-encrydecry/protocol.py`, `rust/netcon-v4`, `vectors/netcon-v4.json` |
| Symbolic proofs | [netcon/FORMAL.md](netcon/FORMAL.md), `formal/netcon-v4.spthy` |
