# Netcon EncryDecry

Encrypted connection between two programs you run. This is wire version 4, specified in [`docs/netcon-v4.md`](../../../docs/netcon-v4.md). `protocol.py` is the reference implementation of that specification. The Rust crate in [`rust/netcon-v4`](../../../rust/netcon-v4) is the constant-time-oriented core and is checked against the same vectors. Python remains the reference. `netcon.py` is the command-line program built on the Python reference. Versions 1 to 3 cannot talk to version 4.

## Suite

There is one suite and no negotiation:

- Key exchange: X25519, ML-KEM-1024, Classic McEliece 6688128 (listener static key), and HQC-256 (listener ephemeral key). The session key is safe if any one of these shared secrets, or the shared key, stays secret.
- Connector authentication: Ed25519 and ML-DSA-87 signatures over the transcript. Both must verify.
- Key derivation: HKDF-SHA-512 and HMAC-SHA-512.
- Records: ChaCha20-Poly1305. Every record is exactly 4096 bytes on the wire, and keys change every 1024 records.

A listener public key is about 1 MB, because a Classic McEliece key is that size. It is copied to the connector once, as a file.

## Keys

```bash
python netcon.py keygen-listener --public listener.pub --secret listener.key
python netcon.py keygen-connector --public me.pub --secret me.key
python netcon.py genpsk --out shared.txt
python netcon.py fingerprint me.pub
```

Secret files and the shared key file are written readable by your user only. The shared key must be exactly 64 hex characters (256 bits); passphrases are refused.

The listener operator puts each allowed connector fingerprint (`nc4:…`) in an authorized file, one per line. Text after the fingerprint and lines starting with `#` are ignored. The connector receives `listener.pub` and `shared.txt` over a channel you trust.

## Run

```bash
python netcon.py listen --secret listener.key --shared-file shared.txt --authorized authorized.txt --port 4701
python netcon.py connect 127.0.0.1:4701 --identity me.key --listener-key listener.pub --shared-file shared.txt
```

Leave out `--shared-file` to type the shared key at a prompt. `--rate 20` sends 20 records per second in each direction and fills idle time with padding records, so an observer cannot tell typing from silence.

The connector pins the listener fingerprint for each `host:port` in `~/.encrydecry/netcon4_known_hosts` (folder 0700, file 0600). If a different listener key is given later for the same address, the connector refuses with a warning. Use `--known-hosts PATH` for a different pin file.

When the handshake finishes, both sides open a chat screen. Enter sends a message. Ctrl+D closes your side; the screen closes after both sides have closed. Ctrl+C after you have closed leaves without waiting.

## Handshake properties

- The listener checks a 32-byte HMAC over the whole first two messages, keyed by the shared key, before it does any public-key work. Without the shared key, a connection costs the listener one HMAC.
- Every connection uses a fresh challenge and fresh listener ephemeral keys (X25519, ML-KEM-1024, HQC-256). A recorded handshake does not open a later connection, and the listener's static key plus the shared key do not open a recorded session.
- The connector's identity and signatures travel encrypted, so an observer without the shared key cannot learn who connected.
- The listener binds to `127.0.0.1` unless you pass `--host`. Each handshake has 10 seconds. A wrong shared key, a bad signature, or an unauthorized connector makes the next accept wait 2, 4, 8, and up to 60 seconds. Junk connections are refused without that wait.

## Not covered

Python cannot guarantee constant-time code or wipe secrets from memory. The record layer hides message lengths, not the session's duration or total volume unless `--rate` is used. The design and the code have not been independently reviewed or formally verified yet.

## Check and vectors

```bash
python check.py
python make_vectors.py
```

`check.py` runs the handshake and data in both directions, and checks every message size against the specification. It confirms that the following are refused:

- a wrong shared key, before any expensive work
- a replayed handshake
- an unauthorized connector
- a tampered message that still carries a valid gate
- a recorded handshake opened with the static key and shared key but without the ephemeral secrets
- out-of-order, replayed, wrong-direction, nonzero-padded, and after-close records

It also covers rekeying across 2053 records, constant-rate padding, known_hosts pinning, and the command line. A real listener survives junk and a wrong shared key, then accepts an authorized connector. It also replays `vectors/netcon-v4.json`.

`make_vectors.py` rewrites that file. The key-schedule vector is deterministic. The handshake vector records one handshake with all of the listener's secrets, so another implementation can rebuild every message and key. The keys in it are public test data.
