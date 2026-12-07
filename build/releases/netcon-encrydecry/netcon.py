"""Encrypt a connection between a listener and a connector.

The listener holds the private key and the shared key. The connector holds
the public key and the same shared key. The listener opens with a fresh
32-byte challenge. The handshake binds that challenge and uses a fresh
ML-KEM-768 encapsulation and a fresh X25519 key, so a recorded handshake does
not open a later connection. Later frames use a separate HKDF key and a
counter nonce, so a frame cannot be replayed or reordered.

The listener binds to 127.0.0.1 unless --host says otherwise. This is a
channel for two programs you run. It is not a proxy.

    python netcon.py keygen --public public.key --private private.key
    python netcon.py listen --private private.key --shared-file shared.txt --port 4701
    python netcon.py connect 127.0.0.1:4701 --public public.key --shared-file shared.txt
"""

from __future__ import annotations

import argparse
import curses
import getpass
import json
import os
import queue
import socket
import sys
import threading
import time
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from core import (
    HEADER_LIMIT,
    HybridError,
    _parse_private,
    generate_keypair,
    open_plain,
    parse_shared_key,
    seal_plain,
)

NET_MAGIC = b"EDNC"
NET_VERSION = 2
NET_INFO = b"encrydecry-netcon-aead-v2|"
FRAME_INFO = b"encrydecry-netcon-frame-v2"
CONFIRM = b"encrydecry-netcon-ok"
EXTRA = b"netcon\x00handshake\x00challenge\x00"
CHALLENGE_LEN = 32
MAX_FRAME = 256 * 1024
HANDSHAKE_TIMEOUT = 10
MAX_BACKOFF = 60
_CLIENT = 0x01
_SERVER = 0x02


class KeyMismatch(HybridError):
    """A well-formed handshake that these keys do not open."""


class Channel:
    """One direction counter for each side of an accepted handshake."""

    def __init__(self, frame_key: bytes, role: str):
        if role not in ("client", "server"):
            raise HybridError("The channel role is not valid.")
        self.frame_key = frame_key
        self.role = role
        self.send_counter = 0
        self.recv_counter = 0

    def seal(self, payload: bytes, close: bool = False) -> bytes:
        direction = _CLIENT if self.role == "client" else _SERVER
        nonce = bytes([direction]) + self.send_counter.to_bytes(11, "big")
        body = bytes([1 if close else 0]) + payload
        sealed = AESGCM(self.frame_key).encrypt(nonce, body, nonce)
        packet = nonce + sealed
        self.send_counter += 1
        return len(packet).to_bytes(4, "big") + packet

    def open(self, packet: bytes) -> tuple[bool, bytes]:
        if len(packet) < 12 + 16:
            raise HybridError("This frame was rejected.")
        nonce, sealed = packet[:12], packet[12:]
        direction = _SERVER if self.role == "client" else _CLIENT
        expected = bytes([direction]) + self.recv_counter.to_bytes(11, "big")
        if nonce != expected:
            raise HybridError("This frame was rejected.")
        try:
            body = AESGCM(self.frame_key).decrypt(nonce, sealed, nonce)
        except Exception as exc:
            raise HybridError("This frame was rejected.") from exc
        if not body or body[0] not in (0, 1):
            raise HybridError("This frame was rejected.")
        self.recv_counter += 1
        return body[0] == 1, body[1:]


def new_challenge() -> bytes:
    return os.urandom(CHALLENGE_LEN)


def hello(challenge: bytes) -> bytes:
    return NET_MAGIC + bytes([NET_VERSION]) + challenge


def read_hello(sock: socket.socket) -> bytes:
    raw = _exact(sock, 5 + CHALLENGE_LEN)
    if raw[:4] != NET_MAGIC or raw[4] != NET_VERSION:
        raise HybridError("The listener did not offer an EncryDecry handshake.")
    return raw[5:]


def client_handshake(public_key: str, shared_key: str, challenge: bytes) -> tuple[bytes, Channel]:
    sealed = seal_plain(CONFIRM, public_key, shared_key, info=NET_INFO, extra=_extra(challenge))
    blob = _pack_handshake(sealed, public_key)
    return blob, Channel(_frame_key(sealed.session, sealed.salt), "client")


def server_handshake(blob: bytes, private_key: str, shared_key: str, challenge: bytes) -> Channel:
    header, ciphertext = _unpack_handshake(blob)
    try:
        plain, session, salt = open_plain(
            header["public_key"],
            private_key,
            shared_key,
            header["salt"],
            header["mlkem_ct"],
            header["eph_x25519"],
            header["wrapped_seed"],
            header["nonce"],
            header["tag"],
            ciphertext,
            info=NET_INFO,
            extra=_extra(challenge),
            prime=int(header["prime"]),
            a=int(header["a"]),
            b=int(header["b"]),
            c=int(header["c"]),
            d=int(header["d"]),
            x1=int(header["x1"]),
            x2=int(header["x2"]),
            k=int(header["k"]),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise HybridError("This connection did not offer an EncryDecry handshake.") from exc
    except HybridError as exc:
        if str(exc) == "These keys do not open this ciphertext.":
            raise KeyMismatch("These keys do not open this connection.") from exc
        raise
    if plain != CONFIRM:
        raise KeyMismatch("These keys do not open this connection.")
    return Channel(_frame_key(session, salt), "server")


def read_handshake(sock: socket.socket) -> bytes:
    prefix = _exact(sock, 9)
    if prefix[:4] != NET_MAGIC or prefix[4] != NET_VERSION:
        raise HybridError("This connection did not offer an EncryDecry handshake.")
    header_len = int.from_bytes(prefix[5:9], "big")
    if header_len > HEADER_LIMIT:
        raise HybridError("This connection did not offer an EncryDecry handshake.")
    header = _exact(sock, header_len)
    ct_len_bytes = _exact(sock, 4)
    ct_len = int.from_bytes(ct_len_bytes, "big")
    if ct_len > HEADER_LIMIT:
        raise HybridError("This connection did not offer an EncryDecry handshake.")
    ciphertext = _exact(sock, ct_len)
    return prefix + header + ct_len_bytes + ciphertext


def read_frame(sock: socket.socket, channel: Channel) -> tuple[bool, bytes]:
    raw_len = _exact(sock, 4)
    length = int.from_bytes(raw_len, "big")
    if length < 12 + 16 or length > MAX_FRAME + 12 + 16:
        raise HybridError("This frame was rejected.")
    return channel.open(_exact(sock, length))


def client_connect(sock: socket.socket, public_key: str, shared_key: str) -> Channel:
    challenge = read_hello(sock)
    blob, channel = client_handshake(public_key, shared_key, challenge)
    sock.sendall(blob)
    closed, payload = read_frame(sock, channel)
    if closed or payload != b"":
        raise HybridError("The listener did not accept this connection.")
    return channel


def server_accept(sock: socket.socket, private_key: str, shared_key: str) -> Channel:
    challenge = new_challenge()
    sock.sendall(hello(challenge))
    channel = server_handshake(read_handshake(sock), private_key, shared_key, challenge)
    sock.sendall(channel.seal(b""))
    return channel


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="netcon", description="Encrypt a connection you run yourself.")
    commands = parser.add_subparsers(dest="command", required=True)

    keygen = commands.add_parser("keygen", help="Write a public key and a private key.")
    keygen.add_argument("--public", required=True, type=Path)
    keygen.add_argument("--private", required=True, type=Path)
    keygen.add_argument("--force", action="store_true")

    listen = commands.add_parser("listen", help="Accept one connection and open the chat.")
    listen.add_argument("--private", required=True, type=Path)
    listen.add_argument("--shared", help="Shared key text. Visible in the process list; prefer --shared-file or the prompt.")
    listen.add_argument("--shared-file", type=Path)
    listen.add_argument("--host", default="127.0.0.1")
    listen.add_argument("--port", type=int, default=4701)

    connect = commands.add_parser("connect", help="Connect and open the chat.")
    connect.add_argument("address", help="host:port")
    connect.add_argument("--public", required=True, type=Path)
    connect.add_argument("--shared", help="Shared key text. Visible in the process list; prefer --shared-file or the prompt.")
    connect.add_argument("--shared-file", type=Path)

    args = parser.parse_args(argv)
    try:
        if args.command == "keygen":
            return _keygen(args)
        if args.command == "listen":
            return _listen(args)
        return _connect(args)
    except HybridError as exc:
        print(exc, file=sys.stderr)
        return 1
    except OSError as exc:
        print(exc, file=sys.stderr)
        return 1


def _listen(args: argparse.Namespace) -> int:
    private = _read_text(args.private)
    shared = _shared(args)
    _parse_private(private)
    parse_shared_key(shared)
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((args.host, args.port))
    server.listen(1)
    print(f"Listening on {args.host}:{args.port}. Waiting for one connection.", flush=True)
    failures = 0
    with server:
        while True:
            conn, addr = server.accept()
            try:
                conn.settimeout(HANDSHAKE_TIMEOUT)
                channel = server_accept(conn, private, shared)
            except KeyMismatch as exc:
                conn.close()
                failures += 1
                wait = min(2**failures, MAX_BACKOFF)
                print(f"Refused {addr[0]}:{addr[1]}: {exc} Next handshake in {wait} s.", file=sys.stderr, flush=True)
                time.sleep(wait)
                continue
            except (HybridError, OSError) as exc:
                conn.close()
                print(f"Refused {addr[0]}:{addr[1]}: {exc}", file=sys.stderr, flush=True)
                continue
            break
    with conn:
        conn.settimeout(None)
        print(f"Accepted {addr[0]}:{addr[1]}. Opening the chat.", flush=True)
        _chat_session(conn, channel)
    return 0


def _connect(args: argparse.Namespace) -> int:
    host, port = _split_address(args.address)
    public = _read_text(args.public)
    shared = _shared(args)
    conn = socket.create_connection((host, port), timeout=30)
    with conn:
        channel = client_connect(conn, public, shared)
        conn.settimeout(None)
        print(f"Connected to {host}:{port}. Opening the chat.", flush=True)
        _chat_session(conn, channel)
    return 0


def _chat_session(conn: socket.socket, channel: Channel) -> None:
    try:
        curses.wrapper(lambda screen: _chat(screen, conn, channel))
    except KeyboardInterrupt:
        pass
    print("Connection closed.")


def _chat(screen: curses.window, conn: socket.socket, channel: Channel) -> None:
    screen.keypad(True)
    screen.timeout(100)
    try:
        curses.curs_set(1)
    except curses.error:
        pass
    events: queue.Queue[tuple[str, str]] = queue.Queue()

    def receive() -> None:
        try:
            while True:
                closed, payload = read_frame(conn, channel)
                text = payload.decode("utf-8", "replace")
                if text:
                    events.put(("peer", text))
                if closed:
                    events.put(("peer_closed", ""))
                    return
        except (OSError, HybridError) as exc:
            events.put(("error", str(exc)))

    threading.Thread(target=receive, daemon=True).start()
    lines: list[tuple[str, str]] = []
    draft = ""
    local_closed = False
    peer_closed = False
    forced = False

    def send_close() -> None:
        nonlocal local_closed
        if local_closed:
            return
        conn.sendall(channel.seal(b"", close=True))
        local_closed = True
        lines.append(("status", "You closed."))

    while not (local_closed and peer_closed) and not forced:
        while True:
            try:
                kind, text = events.get_nowait()
            except queue.Empty:
                break
            if kind == "peer":
                lines.append(("peer", text))
            elif kind == "peer_closed":
                peer_closed = True
                lines.append(("status", "Peer closed."))
            else:
                lines.append(("status", text))
                forced = True
        _draw_chat(screen, lines, draft, local_closed, peer_closed)
        if local_closed and peer_closed or forced:
            break
        try:
            key = screen.get_wch()
        except curses.error:
            continue
        except KeyboardInterrupt:
            if local_closed:
                forced = True
            else:
                try:
                    send_close()
                except (OSError, HybridError) as exc:
                    lines.append(("status", str(exc)))
                    forced = True
            continue
        if key in ("\x04", "\x1b"):
            try:
                send_close()
            except (OSError, HybridError) as exc:
                lines.append(("status", str(exc)))
                forced = True
            continue
        if local_closed:
            continue
        if key in ("\n", "\r", curses.KEY_ENTER):
            text = draft.strip()
            draft = ""
            if text == "":
                continue
            try:
                conn.sendall(channel.seal(text.encode("utf-8")))
            except (OSError, HybridError) as exc:
                lines.append(("status", str(exc)))
                forced = True
                continue
            lines.append(("you", text))
            continue
        if key in (curses.KEY_BACKSPACE, "\b", "\x7f"):
            draft = draft[:-1]
            continue
        if isinstance(key, str) and key.isprintable():
            if len(draft) < 500:
                draft += key
    try:
        conn.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def _draw_chat(
    screen: curses.window,
    lines: list[tuple[str, str]],
    draft: str,
    local_closed: bool,
    peer_closed: bool,
) -> None:
    screen.erase()
    height, width = screen.getmaxyx()
    if height < 5 or width < 12:
        screen.addnstr(0, 0, "Window too small", max(1, width - 1))
        screen.refresh()
        return
    limit = width - 1
    screen.addnstr(0, 0, "EncryDecry chat", limit, curses.A_BOLD)
    if local_closed and peer_closed:
        status = "Both sides closed."
    elif local_closed:
        status = "You closed. Waiting for the peer. Ctrl+C leaves now."
    elif peer_closed:
        status = "Peer closed. Enter still sends. Ctrl+D closes your side."
    else:
        status = "Enter sends. Ctrl+D closes your side."
    screen.addnstr(1, 0, status, limit)
    body = height - 4
    visible = lines[-body:] if body > 0 else []
    for index, (kind, text) in enumerate(visible):
        if kind == "you":
            shown = "You: " + text
        elif kind == "peer":
            shown = "Peer: " + text
        else:
            shown = text
        try:
            screen.addnstr(2 + index, 0, shown, limit)
        except curses.error:
            pass
    try:
        screen.hline(height - 2, 0, curses.ACS_HLINE, limit)
    except curses.error:
        pass
    prompt = "" if local_closed else "> " + draft
    try:
        screen.addnstr(height - 1, 0, prompt, limit)
    except curses.error:
        pass
    screen.refresh()


def _pack_handshake(sealed, public_key: str) -> bytes:
    header = {
        "v": NET_VERSION,
        "public_key": public_key,
        "prime": sealed.prime,
        "a": sealed.a,
        "b": sealed.b,
        "c": sealed.c,
        "d": sealed.d,
        "x1": sealed.x1,
        "x2": sealed.x2,
        "k": sealed.k,
        "salt": sealed.salt_b64,
        "mlkem_ct": sealed.mlkem_ct_b64,
        "eph_x25519": sealed.eph_b64,
        "wrapped_seed": sealed.wrapped_b64,
        "nonce": _b64(sealed.nonce),
        "tag": _b64(sealed.tag),
    }
    raw = json.dumps(header, separators=(",", ":")).encode("utf-8")
    ciphertext = sealed.ciphertext
    return (
        NET_MAGIC
        + bytes([NET_VERSION])
        + len(raw).to_bytes(4, "big")
        + raw
        + len(ciphertext).to_bytes(4, "big")
        + ciphertext
    )


def _unpack_handshake(blob: bytes) -> tuple[dict, bytes]:
    if len(blob) < 13 or not blob.startswith(NET_MAGIC) or blob[4] != NET_VERSION:
        raise HybridError("This connection did not offer an EncryDecry handshake.")
    header_len = int.from_bytes(blob[5:9], "big")
    if header_len > HEADER_LIMIT or len(blob) < 13 + header_len:
        raise HybridError("This connection did not offer an EncryDecry handshake.")
    try:
        header = json.loads(blob[9 : 9 + header_len])
    except json.JSONDecodeError as exc:
        raise HybridError("This connection did not offer an EncryDecry handshake.") from exc
    ct_at = 9 + header_len
    ct_len = int.from_bytes(blob[ct_at : ct_at + 4], "big")
    ciphertext = blob[ct_at + 4 : ct_at + 4 + ct_len]
    if not isinstance(header, dict) or len(ciphertext) != ct_len:
        raise HybridError("This connection did not offer an EncryDecry handshake.")
    return header, ciphertext


def _extra(challenge: bytes) -> bytes:
    if len(challenge) != CHALLENGE_LEN:
        raise HybridError("The listener challenge must be 32 bytes.")
    return EXTRA + challenge


def _frame_key(session: bytes, salt: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=FRAME_INFO).derive(session)


def _b64(data: bytes) -> str:
    import base64

    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _exact(sock: socket.socket, count: int) -> bytes:
    chunks = []
    remaining = count
    while remaining:
        piece = sock.recv(remaining)
        if not piece:
            raise HybridError("The connection closed.")
        chunks.append(piece)
        remaining -= len(piece)
    return b"".join(chunks)


def _keygen(args: argparse.Namespace) -> int:
    public, private = generate_keypair()
    _write_secret(args.public, public + "\n", args.force)
    try:
        _write_secret(args.private, private + "\n", args.force)
    except HybridError:
        if not args.force:
            args.public.unlink(missing_ok=True)
        raise
    print(f"Wrote {args.public} and {args.private}.")
    print("The connector needs the public key. The listener needs the private key. Both need the shared key.")
    return 0


def _shared(args: argparse.Namespace) -> str:
    if args.shared is not None and args.shared_file is not None:
        raise HybridError("Pass the shared key as text or as a file, not both.")
    if args.shared_file is not None:
        return _read_text(args.shared_file)
    if args.shared is not None:
        return args.shared
    typed = getpass.getpass("Shared key: ")
    if typed == "":
        raise HybridError("Shared key is required.")
    return typed


def _split_address(address: str) -> tuple[str, int]:
    host, separator, port = address.rpartition(":")
    if separator != ":" or host == "" or not port.isdigit():
        raise HybridError("The address must look like host:port.")
    return host, int(port)


def _read_text(path: Path) -> str:
    if not path.is_file():
        raise HybridError(f"No such file: {path}")
    return path.read_text(encoding="utf-8").strip()


def _write_secret(path: Path, text: str, force: bool) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if not force:
        flags |= os.O_EXCL
    try:
        fd = os.open(path, flags, 0o600)
    except FileExistsError:
        raise HybridError(f"{path} already exists. Pass --force to replace it.") from None
    try:
        os.write(fd, text.encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(path, 0o600)


if __name__ == "__main__":
    raise SystemExit(main())
