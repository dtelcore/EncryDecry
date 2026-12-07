# Netcon EncryDecry

Standalone encrypted connection for two programs you run. The listener holds the private key and the shared key. The connector holds the public key and the same shared key.

The listener opens every connection with a fresh 32-byte challenge. The connector's handshake binds that challenge, and uses a fresh ML-KEM-768 encapsulation plus a fresh X25519 exchange, bound to the shared key. A recorded handshake does not open a later connection, because the challenge differs. The confirmation message is AES-256-GCM. Frames after that use a separate HKDF key and a counter nonce, so a frame cannot be replayed or moved earlier in the stream. A `.ed` file is not a handshake, and a handshake is not a `.ed` file.

This is wire version 2. A version 1 connector or listener cannot talk to it.

The listener binds to `127.0.0.1` unless you pass `--host`. It waits for one good handshake. A connection that is not a handshake is refused and the listener keeps waiting. A handshake that the keys do not open is refused too, and the next one waits 2, 4, 8, and up to 60 seconds, which slows down guessing a shared key.

## Run

```bash
python netcon.py keygen --public public.key --private private.key
python netcon.py listen --private private.key --shared-file shared.txt --port 4701
python netcon.py connect 127.0.0.1:4701 --public public.key --shared-file shared.txt
```

Leave out `--shared-file` to type the shared key at a prompt. `--shared` also works, but the text is visible in the process list and the shell history. Use a random 64-character hex string as the shared key; a short phrase is only as strong as a guess of that phrase.

When the handshake finishes, both sides open a chat screen. Enter sends a message. Messages keep flowing until each side closes with Ctrl+D. One side closing does not end the chat. The screen closes after both sides have closed. Ctrl+C after you have already closed leaves without waiting.

## Check

```bash
python check.py
```

The check opens a localhost socket, echoes a payload that contains a zero byte, refuses a different shared key, refuses a replayed frame, refuses a recorded handshake under a new challenge, and confirms that a running listener survives a junk connection and a wrong-key handshake.
