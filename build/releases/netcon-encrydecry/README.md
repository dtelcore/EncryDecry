# Netcon EncryDecry

Standalone encrypted connection for two programs you run. The listener holds the private key and the shared key. The connector holds the same shared key, and either the listener's public key or a pinned fingerprint of it.

## Handshake

The listener opens every connection with a fresh 32-byte challenge, its static public key, and a fresh ephemeral ML-KEM-768 key and X25519 key made for that connection only. The connector encapsulates to the static key, which proves it is talking to the holder of the private key, and also to the ephemeral keys. The handshake is AES-256-GCM under a key bound to the shared key, and its additional data covers every field of the listener's opening and the connector's reply.

- A recorded handshake does not open a later connection, because the challenge and the ephemeral keys differ.
- The frame key is HKDF over the static-key session secret and the ephemeral secrets. The listener drops its ephemeral secrets once the handshake ends. Someone who records a session and later steals the private key and the shared key still cannot open it. Python cannot wipe memory, so this holds once the process has exited or the objects have been collected.
- Frames use a counter nonce in each direction, so a frame cannot be replayed or moved earlier in the stream.

A `.ed` file is not a handshake, and a handshake is not a `.ed` file. This is wire version 3. A version 1 or 2 connector or listener cannot talk to it.

## Listener key fingerprints

`keygen` and `listen` print the key fingerprint, for example `SHA256:Xq3…`. The connector remembers the fingerprint of each listener in `~/.encrydecry/netcon_known_hosts`, one `host:port fingerprint` line each, readable by your user only.

- With `--public`, the listener must present that exact key. The first connection pins it.
- Without `--public`, a pinned fingerprint is used. If there is no pin yet, the connector shows the fingerprint and asks you to type `yes`. Compare it with the fingerprint the listener operator reads to you over a separate channel, such as a phone call.
- If a pinned listener presents a different key, the connector refuses with a warning. Remove that line only after you have confirmed the new fingerprint with the operator.

`--known-hosts PATH` uses a different pin file.

## Listener behaviour

The listener binds to `127.0.0.1` unless you pass `--host`. It waits for one good handshake. A connection that is not a handshake is refused and the listener keeps waiting. A handshake that the keys do not open is refused too, and the next one waits 2, 4, 8, and up to 60 seconds, which slows down guessing a shared key.

## Run

```bash
python netcon.py keygen --public public.key --private private.key
python netcon.py listen --private private.key --shared-file shared.txt --port 4701
python netcon.py connect 127.0.0.1:4701 --public public.key --shared-file shared.txt
```

Leave out `--shared-file` to type the shared key at a prompt. `--shared` also works, but the text is visible in the process list and the shell history. Use a random 64-character hex string as the shared key; a short phrase is only as strong as a guess of that phrase.

When the handshake finishes, both sides open a chat screen. Enter sends a message. Messages keep flowing until each side closes with Ctrl+D. One side closing does not end the chat. The screen closes after both sides have closed. Ctrl+C after you have already closed leaves without waiting.

## Not covered

The listener does not learn who the connector is beyond knowing the shared key. Long sessions do not rekey. The code has not been independently reviewed.

## Check

```bash
python check.py
```

The check echoes a payload with a zero byte over localhost and refuses a different shared key. It refuses a replayed frame and a recorded handshake under a new opening. It confirms that the static keys alone cannot open a recorded frame, and that `known_hosts` pins a key, refuses a changed key, and refuses a key that differs from `--public`. It also confirms that a running listener survives a junk connection and a wrong-key handshake.
