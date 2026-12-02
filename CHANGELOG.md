# Changelog

## Unreleased

- Added this changelog, the README, and `requirements.txt`.
- Added a separate Flask lab with an RSA page and an experimental hybrid page. The terminal app is unchanged.
- The hybrid page now takes a short text and shows the encryption and decryption stages: a braid, a 6-node supersingular graph, and a 3-coordinate fold, then the lattice. SIKE is not used.

## 0.0.3

- Reorganized the screen into Keys, Message, and ciphertext sections with plain-language hints.
- A message that does not fit in `n` explains why, disables Encrypt, and clears a stale ciphertext.
- Esc and Ctrl+C quit, including while a field is focused.
- Tests cover the tiny example, a text round-trip, a message that is too long, and both quit keys.

## 0.0.2

- Pointed the `encrydecry` command at the Textual app.
- Ignored the Python 3.11 virtualenv in git.

## 0.0.1

- Initial package layout and the textbook RSA helpers from example.md.
