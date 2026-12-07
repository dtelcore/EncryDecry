# Netcon wire version 4

This is the normative description of the netcon handshake and record layer, version 4. The Python reference in `build/releases/netcon-encrydecry/` implements it. The Tamarin model in `formal/` and the Rust port in `rust/` are checked against this text. Where code and this text disagree, this text is right and the code has a bug.

The project has not been independently reviewed. See [SECURITY.md](../SECURITY.md).

## 1. Design rules

1. One suite, one version. There is no negotiation, so there is nothing to downgrade.
2. Every long-term secret has two independent post-quantum families behind it, plus X25519. Every per-connection secret has the same. Breaking one family does not open a session.
3. The shared key is a random 256-bit value. A passphrase is refused.
4. The listener spends no expensive work on a peer that cannot show knowledge of the shared key.
5. Every field either side sends is in the transcript that the keys depend on.
6. All lengths are fixed. Nothing is parsed by delimiter.

## 2. Primitives

| Name | Use | Specification |
| --- | --- | --- |
| X25519 | static and ephemeral Diffie-Hellman | RFC 7748. An all-zero output is a handshake failure. |
| ML-KEM-1024 | static and ephemeral KEM | FIPS 203 |
| Classic McEliece 6688128 | static KEM only | NIST round 4 submission, `mceliece6688128` |
| HQC-256 | ephemeral KEM only | NIST selection, March 2025 |
| Ed25519 | connector signature | RFC 8032, pure |
| ML-DSA-87 | connector signature | FIPS 204, pure, context string `netcon-v4` |
| SHA-512 | transcript hash, fingerprints | FIPS 180-4 |
| HKDF-SHA-512 | key derivation | RFC 5869 |
| HMAC-SHA-512 | shared-key gate | RFC 2104 |
| ChaCha20-Poly1305 | handshake and record encryption | RFC 8439 |

Classic McEliece is static only because its public key is 1,044,992 bytes and key generation takes about 135 ms. HQC-256 is ephemeral only because it is the fast code-based KEM. The static side therefore rests on lattices (ML-KEM) and binary Goppa codes (McEliece). The ephemeral side rests on lattices (ML-KEM) and quasi-cyclic codes (HQC). X25519 sits on both sides as the classical floor.

ChaCha20-Poly1305 is used instead of AES-GCM because it is constant-time in software on every CPU, not only on CPUs with AES instructions.

## 3. Sizes

| Item | Bytes |
| --- | --- |
| X25519 public, secret, output | 32 |
| ML-KEM-1024 encapsulation key, decapsulation key, ciphertext, secret | 1568, 3168, 1568, 32 |
| McEliece 6688128 public, secret, ciphertext, secret | 1044992, 13932, 208, 32 |
| HQC-256 public, secret, ciphertext, secret | 7237, 7333, 14421, 32 |
| Ed25519 public, secret, signature | 32, 32, 64 |
| ML-DSA-87 public, secret, signature | 2592, 4896, 4627 |
| Shared key | 32 |

## 4. Keys and identities

**Listener static key.** `LX` (X25519), `LK` (ML-KEM-1024), `LM` (McEliece).

- Public bundle `LPUB = LX.pub || LK.ek || LM.pub` (1046592 bytes). Text form: `nl4.` followed by unpadded URL-safe base64.
- Fingerprint `FP_L = SHA-512("netcon-v4 listener" || LPUB)[0:32]`. Shown as `nl4:` plus unpadded standard base64.
- Secret bundle `LSEC = LX.sec || LK.dk || LM.sec || FP_L` (17164 bytes). Text form: `nls4.` followed by unpadded URL-safe base64. `FP_L` is stored because the McEliece public key cannot be recomputed cheaply from its secret key. `LX.pub` is recomputed from `LX.sec`, and `LK.ek` is bytes 1536 to 3104 of `LK.dk` (FIPS 203).

**Connector identity.** `CE` (Ed25519), `CD` (ML-DSA-87).

- Public bundle `CPUB = CE.pub || CD.pub` (2624 bytes). Text form: `nc4.` plus unpadded URL-safe base64.
- Secret bundle `CSEC = CE.sec || CD.sec || CD.pub` (7520 bytes). Text form: `ncs4.` plus unpadded URL-safe base64. `CD.pub` is stored because the library does not recompute it from `CD.sec`.
- Fingerprint `FP_C = SHA-512("netcon-v4 connector" || CPUB)[0:32]`. Shown as `nc4:` plus unpadded standard base64.

**Shared key.** `PSK`, exactly 32 bytes, written as 64 hexadecimal characters. Any other text is refused.

**Listener configuration.** The listener holds `LSEC`, `PSK`, and an authorized-connectors file. Each non-empty line that does not start with `#` holds one `nc4:` fingerprint, optionally followed by a space and a comment.

**Connector configuration.** The connector holds `CSEC`, `PSK`, and the listener's `LPUB`. It pins `FP_L` per `host:port` in a known-hosts file on first use, and refuses a different `LPUB` for that address afterwards.

## 5. Handshake

All strings in quotes are ASCII with no terminator. `||` is concatenation.

### 5.1 M1, listener to connector (8906 bytes)

The listener accepts a TCP connection and immediately draws fresh:

- `challenge`, 32 random bytes
- `EX`, an X25519 key pair
- `EK`, an ML-KEM-1024 key pair
- `EH`, an HQC-256 key pair

```
M1 = "EDN4" || 0x04 || challenge || FP_L || EX.pub || EK.ek || EH.pub
     4         1      32           32     32        1568     7237
```

### 5.2 M2, connector to listener (25165 bytes)

The connector checks the magic, the version, and that `FP_L` matches the `LPUB` it holds and its known-hosts pin. Then it draws an X25519 key pair `ec` and computes:

```
es        = X25519(ec.sec, LX.pub)
ee        = X25519(ec.sec, EX.pub)
ct_ks, ks = ML-KEM-1024.Encaps(LK.ek)
ct_ms, ms = McEliece.Encaps(LM.pub)
ct_ke, ke = ML-KEM-1024.Encaps(EK.ek)
ct_he, he = HQC-256.Encaps(EH.pub)

M2a  = "EDN4" || 0x04 || ec.pub || ct_ks || ct_ms || ct_ke || ct_he
        4         1      32        1568     208      1568     14421

kgate = HKDF-SHA-512(IKM = PSK, salt = empty, info = "netcon-v4 gate", L = 32)
gate  = HMAC-SHA-512(kgate, M1 || M2a)[0:32]
```

The key schedule (section 6) gives `kid` and `th1`. The connector signs and seals its identity:

```
msg    = "netcon-v4 connector signature" || th1
sig_e  = Ed25519.Sign(CE.sec, msg)
sig_d  = ML-DSA-87.Sign(CD.sec, msg, context = "netcon-v4")
idbox  = ChaCha20-Poly1305.Seal(key = kid, nonce = 12 zero bytes, aad = th1,
                                plaintext = CPUB || sig_e || sig_d)        7315 + 16 bytes

M2 = M2a || gate || idbox
```

| Field | Offset | Length |
| --- | --- | --- |
| magic, version | 0 | 5 |
| `ec.pub` | 5 | 32 |
| `ct_ks` | 37 | 1568 |
| `ct_ms` | 1605 | 208 |
| `ct_ke` | 1813 | 1568 |
| `ct_he` | 3381 | 14421 |
| `gate` | 17802 | 32 |
| `idbox` | 17834 | 7331 |
| total | | 25165 |

`kid` is used for exactly one encryption, so the fixed zero nonce never repeats under one key.

### 5.3 Listener processing of M2

The listener reads exactly 25165 bytes, then performs these steps in order. Any failure closes the connection without a reply. Steps 1 and 2 are the only work done for a peer without the shared key.

1. Check magic and version.
2. Recompute `gate` and compare in constant time. A mismatch counts as a failed attempt (section 8).
3. Compute `es = X25519(LX.sec, ec.pub)`, `ee = X25519(EX.sec, ec.pub)`, and decapsulate `ks`, `ms`, `ke`, `he`. An all-zero X25519 output fails.
4. Run the key schedule. Open `idbox` with `kid` and `aad = th1`.
5. Compute `FP_C` from the `CPUB` inside. It must be in the authorized-connectors file.
6. Verify `sig_e` and `sig_d` over `msg`. Both must verify.
7. Derive the traffic keys and destroy `EX.sec`, `EK.dk`, `EH.sec`, and the handshake secrets.
8. Send M3.

### 5.4 M3, listener to connector

M3 is the first record from the listener to the connector, type `CONFIRM`, with no data (section 7). The connector accepts no data and sends none until M3 opens. A connector that receives anything else first closes the connection.

## 6. Key schedule

```
SS   = es || ee || ks || ms || ke || he || PSK            224 bytes, fixed order
th1  = SHA-512("netcon-v4 th1" || M1 || M2a || gate)
th2  = SHA-512("netcon-v4 th2" || M1 || M2)
PRK  = HKDF-Extract(SHA-512, salt = th1, IKM = SS)
kid  = HKDF-Expand(SHA-512, PRK, "netcon-v4 identity", 32)
OKM  = HKDF-Expand(SHA-512, PRK, "netcon-v4 traffic" || th2, 64)
k_c2l = OKM[0:32]
k_l2c = OKM[32:64]
```

Every secret has a fixed length and a fixed position in `SS`, so no two different secret tuples give the same `SS`. `th1` covers every byte of M1 and every byte of M2 before the sealed identity. `th2` covers both messages in full. Because `th1` includes `challenge` and the listener's fresh ephemeral keys, an M2 recorded on one connection fails the gate check on every other connection.

## 7. Records

After M2, each direction is a sequence of records of exactly 4096 bytes on the wire. There is no length field outside the encryption.

```
plain  = type || length || data || zero padding           4080 bytes
         1       2 (big-endian)   length bytes
record = ChaCha20-Poly1305.Seal(key = k_dir, nonce = 0x00000000 || counter (8 bytes, big-endian),
                                aad = "netcon-v4 record", plaintext = plain)      4096 bytes
```

| Type | Meaning |
| --- | --- |
| 0 `DATA` | `data` is application bytes, at most 4077 |
| 1 `CLOSE` | this side sends nothing more; `length` is 0 |
| 2 `CONFIRM` | M3 only; `length` is 0 |
| 3 `PAD` | cover traffic; the receiver drops it; `length` is 0 |

A receiver rejects a record whose tag fails, whose type is unknown, whose `length` exceeds 4077, whose padding is not all zero, or that arrives after `CLOSE`. Any rejection ends the connection.

**Counters and rekeying.** Each direction keeps its own key and counter, both starting at the traffic key and 0. After 1024 records in one direction, that direction's key becomes `HKDF-SHA-512(IKM = k_dir, salt = empty, info = "netcon-v4 rekey", L = 32)` and the counter returns to 0. The old key is destroyed. A key captured from memory later therefore does not open earlier records.

**Traffic shape.** Every record is the same size, so an observer learns only how many records were sent and when. A sender in constant-rate mode sends one record per tick: queued data if there is any, otherwise `PAD`. Then the observer learns only the session's duration.

## 8. Listener limits

- 10 seconds to receive M2 after M1 is sent.
- One handshake at a time.
- After a failed gate, signature, or authorization check, the next handshake waits `min(2^n, 60)` seconds, where `n` counts failures since the listener started.
- A connection that sends the wrong magic, the wrong version, or too few bytes is closed and does not count as a failure.

## 9. Security goals

These are the properties the formal model must prove. An honest session is one between an honest listener and an honest connector. "Broken" means the adversary can invert that primitive for any key, and "revealed" means the adversary learned a specific secret.

- **G1, key secrecy.** The traffic keys of an honest session stay secret unless the adversary can compute every input to `SS`: the `PSK`; `es` (X25519 broken or `LX.sec` revealed); `ee` (X25519 broken or `EX.sec` revealed); `ks` (ML-KEM broken or `LK.dk` revealed); `ms` (McEliece broken or `LM.sec` revealed); `ke` (ML-KEM broken or `EK.dk` revealed); and `he` (HQC broken or `EH.sec` revealed). Keeping any single one of them secret keeps the keys secret.
- **G2, connector authentication with injective agreement.** When a listener completes a session with connector `C` and keys `k`, then `C` ran exactly one session with that listener, with the same `th2` and `k`. This holds unless both Ed25519 and ML-DSA-87 are broken, or both of `C`'s signing keys are revealed.
- **G3, listener authentication with injective agreement.** When a connector completes a session (M3 opened), the listener holding `LPUB` ran exactly one matching session. This holds under the same condition as G1, restricted to the static keys and the `PSK`.
- **G4, forward secrecy.** Revealing `LSEC`, `CSEC`, and `PSK` after a session ends does not reveal its traffic keys, unless the adversary also has: X25519 broken or `EX.sec` revealed; ML-KEM broken or `EK.dk` revealed; HQC broken or `EH.sec` revealed.
- **G5, replay.** No M2 is accepted twice, on the same connection or across connections.
- **G6, identity hiding.** A passive adversary does not learn `CPUB`.

Not goals: hiding that a connection exists, hiding its duration, post-compromise recovery within a session after the traffic keys are taken, and denial of service by a party that holds the `PSK`.

## 10. Implementation requirements

- Compare `gate`, tags, and fingerprints in constant time.
- Keep secret-dependent branches and memory accesses out of the key schedule and record layer in the Rust port. The Python reference cannot meet this and is not for production use.
- Zero `SS`, `PRK`, `kid`, ephemeral secrets, and retired record keys when they are no longer needed. The Python reference cannot guarantee this.
- Write secret files with mode 0600 and pin files with mode 0600 in a 0700 directory.

## 11. Changes from version 3

Version 3 used one KEM family per side, the seed mixer, a passphrase-capable shared key, AES-256-GCM, variable-size frames, no connector identity, and a listener static key sent in every hello. Version 4 removes the mixer, adds Classic McEliece and HQC-256, requires a 256-bit shared key checked before expensive work, adds signed and encrypted connector identity, pads every record to 4096 bytes, rekeys every 1024 records, and switches to ChaCha20-Poly1305 and SHA-512.
