# Contributing

This project is an experiment. Read [SECURITY.md](SECURITY.md) before treating any result as a security claim.

## Setup

From a clean clone:

```bash
make start
```

That creates `venv` with Python 3.11 and installs the package with the web and test extras. The same install is `pip install -e ".[web,dev]"`.

## Where the code lives

- `src/encrydecry/cipher.py` is the textbook RSA arithmetic. `encrypt` and `decrypt` are the two functions to edit when that method changes. The terminal screen in `src/encrydecry/tui.py` calls them.
- `src/encrydecry/hybrid.py` and `src/encrydecry/kem.py` are the hybrid file seal. The byte layout is [SPEC.md](SPEC.md).
- `src/encrydecry/app.py` is the file command line. After install it is also `encrydecry-file`.
- `web/` is the Flask lab. It does not start the terminal. The RSA page uses the textbook helpers. The System page seals files with the hybrid keys.

## Tests

```bash
make test
```

That runs `pytest` over `tests/`, including `tests/supertest/`. A reviewer of the file seal starts at [lightspeed/README.md](lightspeed/README.md) and runs:

```bash
bash lightspeed/review.sh
```

## Run

```bash
make tui
make web
make file
```

`make web` serves http://127.0.0.1:5000 . `make file` prints the file-tool help. Pass arguments with `make file ARGS="keygen --help"`.
