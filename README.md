# EncryDecry

Interactive terminal app for trying the textbook RSA method in [example.md](example.md). Type two primes and a public exponent, then encrypt a number or a short piece of text and decrypt it again.

The arithmetic lives in [`src/encrydecry/cipher.py`](src/encrydecry/cipher.py). `encrypt` and `decrypt` are the two functions to edit when the method changes. The screen reads those functions, so the rest of the app can stay as it is.

## Requirements

- Python 3.11 or newer
- [Textual](https://textual.textualize.io/) 1.0 or newer, for the terminal app
- [Flask](https://flask.palletsprojects.com/) 3 or newer, for the web lab

## Install

From the project directory:

```bash
python3.11 -m venv venv
venv/bin/python -m pip install -r requirements.txt
venv/bin/python -m pip install -e .
```

`requirements.txt` installs Textual and Flask. The second command installs this package, which is what makes both commands work.

## Run the terminal

```bash
venv/bin/python -m encrydecry
```

Quit with Esc or Ctrl+C. Both work while a field is focused.

## Run the web lab

The browser app is a separate program. It does not start the terminal.

```bash
venv/bin/python -m web
```

Open http://127.0.0.1:5000 . RSA is the same textbook lab as the terminal. Hybrid is an experiment: type a short text, then watch it move through a genus-2 style walk, a 4-strand braid, a 6-node supersingular graph, a 3-coordinate fold, and a 24-dimensional lattice. Encrypt and decrypt are drawn as those stages. It is not a secure cipher. SIKE is not used.

## Using the screen

The screen has three parts.

**Keys.** Enter the first prime `p`, the second prime `q`, and the public exponent `e`. The app shows the modulus `n = p × q`, the private exponent `d`, and `φ(n) = (p − 1)(q − 1)`. **Tiny example** fills in the values from example.md: `p = 3`, `q = 11`, `e = 3`, and the message `5`. That gives `n = 33`, `φ(n) = 20`, and `d = 7`.

**Message.** Choose **Number** or **Text**.

- Number mode encrypts one whole number. It must be from `0` to `n − 1`. In the tiny example that is `0` to `32`, and `5` encrypts to `26`.
- Text mode stores the whole UTF-8 message as one number. That number also has to be smaller than `n`. A sentence does not fit in `n = 33`. The note under the message says so, and Encrypt stays off. Short text such as `hi` fits with larger primes, for example `p = 251`, `q = 257`, and `e = 3`.

**Open a ciphertext.** Encrypt writes the ciphertext here. You can also paste a ciphertext and press Decrypt. Round-trip encrypts the message and decrypts it again, then reports whether the original came back.

History lists each attempt for the session. It is not saved.

If `p`, `q`, or `e` is cleared or is not a whole number, the last good `n`, `φ(n)`, and `d` stay on screen and the field is marked.

## Tests

```bash
venv/bin/python -m pip install -e ".[dev]"
venv/bin/python -m pytest
```
