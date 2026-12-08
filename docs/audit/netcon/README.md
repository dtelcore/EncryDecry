# Netcon version 4

Normative text: [docs/netcon-v4.md](../../netcon-v4.md). Where that text and the code disagree, the text is right.

Python reference, no sockets: [protocol.py](../../../build/releases/netcon-encrydecry/protocol.py). The command-line program is `netcon.py` in the same directory. Its README is the operator note. `check.py` is the Python self-check. Vectors are [vectors/netcon-v4.json](../../../build/releases/netcon-encrydecry/vectors/netcon-v4.json). `make_vectors.py` is how that file was built. The key-schedule half is deterministic. The handshake half records one listener secret and one ephemeral so another implementation can rebuild M1 and open M2.

Rust core: [rust/netcon-v4](../../../rust/netcon-v4). It is not a second CLI. `cargo test -p netcon-v4-tests` replays the key schedule, rebuilds M1 from the recorded listener secret and ephemeral, finishes the recorded M2, checks M3, and opens the first connector record. Wire sizes are M1 = 8906, M2 = 25165, record = 4096. Python remains the reference. See [rust/README.md](../../../rust/README.md).

Symbolic model: [FORMAL.md](FORMAL.md).
