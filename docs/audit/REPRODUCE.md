# Reproduce

Run these from the repository root. Python is `venv/bin/python` after `make start`. Rust is a stable toolchain (`rustup`). Tamarin is optional and is not started by the other commands.

| Check | Command | Pass |
| --- | --- | --- |
| File-seal and lab tests | `venv/bin/python -m pytest -q` | all tests passed |
| Standalone file seal | `venv/bin/python build/releases/encrydecry/check.py` | `file check passed` |
| Public fixture | `bash lightspeed/review.sh` | opened PNG matches `decryptedpng.png` |
| Netcon reference | `venv/bin/python build/releases/netcon-encrydecry/check.py` | the script exits 0 |
| Rust core | `cargo test -p netcon-v4-tests` from `rust/` | key schedule, handshake, sizes |
| Symbolic proofs | `bash formal/run-proofs.sh` | `formal/out/summary.txt` lists 37 lemmas, each verified or a stated falsification |

Attach `formal/out/summary.txt` to a finding packet. Do not commit `formal/out/`. The script runs one `tamarin-prover` at a time, caps the heap (`HEAP`, default `3g`), and refuses to start if Tamarin or Maude is already running. Details are in [netcon/FORMAL.md](netcon/FORMAL.md).

`cargo test` needs the stack size in `rust/.cargo/config.toml`. Classic McEliece decapsulation uses a large C stack.

Record the commit and the tool versions in [MANIFEST.md](MANIFEST.md) before you rely on a run.
