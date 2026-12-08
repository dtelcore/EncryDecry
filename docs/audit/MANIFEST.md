# Manifest

Fill this in for the tree you reviewed. Do not leave another person's versions in place of your own run.

| Field | Value |
| --- | --- |
| Commit | |
| Date | |
| Python | |
| `pqcrypto` | |
| `cryptography` | |
| rustc | |
| Tamarin | |
| Maude | |
| Host | |

Commands:

```bash
git rev-parse HEAD
venv/bin/python -V
venv/bin/python -c 'import pqcrypto,cryptography; print(pqcrypto.__version__ if hasattr(pqcrypto,"__version__") else "see pip"); print(cryptography.__version__)'
venv/bin/python -m pip show pqcrypto cryptography
rustc --version
tamarin-prover --version
maude --version
```

`pqcrypto` may not expose `__version__`. The `pip show` line is the one to copy.

Proof logs, if you generated them: `formal/out/summary.txt`. That directory is gitignored.
