# Formal model

Model: [formal/netcon-v4.spthy](../../../formal/netcon-v4.spthy).

Runner: [formal/run-proofs.sh](../../../formal/run-proofs.sh). Oracle: [formal/oracle.py](../../../formal/oracle.py). The oracle ranks goals. It does not change what a lemma says.

## Install

Tamarin 1.12.0 and Maude 3.5.1 are what this model was proved with. On macOS, after trusting the formulas you actually install:

```bash
brew install tamarin-prover maude
tamarin-prover test
```

`tamarin-prover test` should report `checking installation: OK`.

One Tamarin process only. A second process, or several lemmas at once, will exhaust an 8 GB machine. The script exits if `tamarin-prover` or Maude is already running.

## Run

From the repository root:

```bash
bash formal/run-proofs.sh
```

Defaults: heap `3g`, memory watchdog 4500 MB, three hours per lemma, oracle on. Override with `HEAP`, `MEM_LIMIT_MB`, `TIME_LIMIT_S`, and `ORACLE`. Watch `formal/out/progress.txt`. The summary is `formal/out/summary.txt`. Copy that file into the evidence packet. Do not commit `formal/out/`.

If the model file changes, the script moves the old output aside and proves again. A comment-only change still changes the checksum.

## Lemmas

37 lemmas: 13 `secret_*` helpers, `executable`, nine `sl_*` listener-secrecy pieces, five `sc_*` connector-secrecy pieces, four `al_*` listener-agreement pieces, and five `ac_*` connector-agreement pieces. Each security piece is marked `[reuse]`.

G1–G5 as single formulas are the comment at the end of the model, derived from those pieces. They are not lemmas. Tamarin exhausted a 3 GB heap on the combined statements.

## Gaps

- G6 (identity hiding) is not modeled.
- The record layer is not modeled.
- X25519 is a KEM. There is no Diffie-Hellman equation.
- "Broken" is total inversion, not a partial attack.
- The oracle affects search order only.
- A cleartext identity box was falsified: an attacker who breaks both signature schemes can swap another authorized connector into an honest M2. The model seals the box under `kid`. That matches the specification. Agreement depends on that encryption.
