# Netcon v4 in Rust

`netcon-v4` is the protocol core for [docs/netcon-v4.md](../docs/netcon-v4.md): keys, the HKDF-SHA-512 schedule, both handshake roles, and 4096-byte records. That crate does not open sockets. The `netcon` program and the `encrydecry-web` lab in this workspace do.

Python [`protocol.py`](../build/releases/netcon-encrydecry/protocol.py) remains the reference. This crate is the constant-time-oriented core. Gate and fingerprint compares use `subtle`. Ephemeral secrets are zeroized when the handshake finishes and when the values are dropped.

ML-KEM-1024 and ML-DSA-87 (context `netcon-v4`) use libcrux on serialized keys. X25519 uses x25519-dalek; libcrux does not publish a standalone X25519 with this 32-byte layout. Classic McEliece 6688128 and HQC-256 use `backbone-mceliece` and `backbone-hqc` 0.2.0, the same crates as Python `pqcrypto` 1.0.0. The rustpq HQC crate is a different parameter set (public key 7245 bytes, not 7237) and does not open these vectors.

```bash
cargo test -p netcon-v4-tests
```

McEliece decapsulation needs a large stack. `rust/.cargo/config.toml` sets `RUST_MIN_STACK` for that.

## Run

Python stays the reference for the wire and for `.ed` version 2. From this directory, the two programs you can run are the chat and the lab:

```bash
cargo run -p netcon -- keygen-listener --public listener.pub --secret listener.key
cargo run -p netcon -- keygen-connector --public me.pub --secret me.key
cargo run -p netcon -- genpsk --out shared.txt
cargo run -p netcon -- fingerprint me.pub
cargo run -p netcon -- listen --secret listener.key --shared-file shared.txt --authorized authorized.txt
cargo run -p netcon -- connect 127.0.0.1:4701 --identity me.key --listener-key listener.pub --shared-file shared.txt
cargo run -p encrydecry-web
```

`netcon` uses the same commands as `build/releases/netcon-encrydecry/netcon.py` and talks to that program. Enter sends a line. Ctrl+D closes your side. Listener key generation stays slow because of Classic McEliece.

`encrydecry-web` listens on http://127.0.0.1:5000 . `/` redirects to the textbook RSA page. `/hybrid` seals a message. `/system` seals and opens a file, with a 32 MB cap. `ENCRYDECRY_SECRET` overrides the lab session secret; otherwise it is `encrydecry-lab`.
