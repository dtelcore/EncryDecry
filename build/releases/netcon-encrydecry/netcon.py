"""Netcon: an encrypted chat between two programs you run, wire version 4.

docs/netcon-v4.md is the specification and protocol.py implements it. This
file opens sockets, reads key files, pins listener keys, and runs the chat.

    python netcon.py keygen-listener --public listener.pub --secret listener.key
    python netcon.py keygen-connector --public me.pub --secret me.key
    python netcon.py genpsk --out shared.txt
    python netcon.py listen --secret listener.key --shared-file shared.txt --authorized authorized.txt
    python netcon.py connect 127.0.0.1:4701 --identity me.key --listener-key listener.pub --shared-file shared.txt
"""

from __future__ import annotations

import argparse
import base64
import curses
import getpass
import os
import queue
import socket
import sys
import threading
import time
from pathlib import Path

import protocol as p

HANDSHAKE_TIMEOUT = 10
MAX_BACKOFF = 60
DEFAULT_KNOWN_HOSTS = Path.home() / ".encrydecry" / "netcon4_known_hosts"


class NetconError(Exception):
    """A local problem with files or arguments."""


# Wire helpers.


def server_accept(sock: socket.socket, handshake: p.ListenerHandshake) -> tuple[p.Session, bytes]:
    sock.sendall(handshake.start())
    session, fp = handshake.finish(_exact(sock, p.M2_LEN))
    sock.sendall(handshake.confirm(session))
    return session, fp


def client_connect(sock: socket.socket, handshake: p.ConnectorHandshake) -> p.Session:
    sock.sendall(handshake.respond(_exact(sock, p.M1_LEN)))
    return handshake.finish(_exact(sock, p.RECORD_LEN))


def read_record(sock: socket.socket, session: p.Session) -> tuple[int, bytes]:
    return session.open(_exact(sock, p.RECORD_LEN))


class Sender:
    """Send records now, or at a constant rate with padding when idle."""

    def __init__(self, conn: socket.socket, session: p.Session, rate: float | None):
        self._conn = conn
        self._session = session
        self._lock = threading.Lock()
        self._rate = rate
        self._queue: queue.Queue[tuple[int, bytes]] = queue.Queue()
        self.error: Exception | None = None
        if rate is not None:
            if rate <= 0:
                raise NetconError("The rate must be above zero.")
            threading.Thread(target=self._run, daemon=True).start()

    def send(self, kind: int, data: bytes = b"") -> None:
        if self.error is not None:
            raise self.error
        if self._rate is None:
            with self._lock:
                self._conn.sendall(self._session.seal(kind, data))
        else:
            self._queue.put((kind, data))

    def _run(self) -> None:
        interval = 1.0 / self._rate
        due = time.monotonic()
        try:
            while True:
                try:
                    kind, data = self._queue.get_nowait()
                except queue.Empty:
                    kind, data = p.PAD, b""
                with self._lock:
                    self._conn.sendall(self._session.seal(kind, data))
                if kind == p.CLOSE:
                    return
                due += interval
                time.sleep(max(0.0, due - time.monotonic()))
        except (OSError, p.ProtocolError) as exc:
            self.error = exc


# Command line.


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="netcon", description="Encrypted chat, netcon wire version 4.")
    commands = parser.add_subparsers(dest="command", required=True)

    kl = commands.add_parser("keygen-listener", help="Write a listener public key and secret key.")
    kl.add_argument("--public", required=True, type=Path)
    kl.add_argument("--secret", required=True, type=Path)
    kl.add_argument("--force", action="store_true")

    kc = commands.add_parser("keygen-connector", help="Write a connector identity.")
    kc.add_argument("--public", required=True, type=Path)
    kc.add_argument("--secret", required=True, type=Path)
    kc.add_argument("--force", action="store_true")

    gp = commands.add_parser("genpsk", help="Write a random 256-bit shared key.")
    gp.add_argument("--out", required=True, type=Path)
    gp.add_argument("--force", action="store_true")

    fp = commands.add_parser("fingerprint", help="Show the fingerprint of a public key file.")
    fp.add_argument("path", type=Path)

    listen = commands.add_parser("listen", help="Accept one authorized connector and open the chat.")
    listen.add_argument("--secret", required=True, type=Path)
    listen.add_argument("--shared-file", type=Path, help="File holding the 64-hex shared key. Without it, a prompt asks.")
    listen.add_argument("--authorized", required=True, type=Path, help="One nc4: fingerprint per line.")
    listen.add_argument("--host", default="127.0.0.1")
    listen.add_argument("--port", type=int, default=4701)
    listen.add_argument("--rate", type=float, help="Send this many records per second, padding when idle.")

    connect = commands.add_parser("connect", help="Connect to a listener and open the chat.")
    connect.add_argument("address", help="host:port")
    connect.add_argument("--identity", required=True, type=Path)
    connect.add_argument("--listener-key", required=True, type=Path)
    connect.add_argument("--shared-file", type=Path, help="File holding the 64-hex shared key. Without it, a prompt asks.")
    connect.add_argument("--known-hosts", type=Path, default=DEFAULT_KNOWN_HOSTS)
    connect.add_argument("--rate", type=float, help="Send this many records per second, padding when idle.")

    args = parser.parse_args(argv)
    handlers = {
        "keygen-listener": _keygen_listener,
        "keygen-connector": _keygen_connector,
        "genpsk": _genpsk,
        "fingerprint": _fingerprint,
        "listen": _listen,
        "connect": _connect,
    }
    try:
        return handlers[args.command](args)
    except (NetconError, p.ProtocolError, OSError) as exc:
        print(exc, file=sys.stderr)
        return 1


def _keygen_listener(args: argparse.Namespace) -> int:
    secret, lpub = p.listener_keygen()
    _write(args.secret, secret.encode() + "\n", args.force, 0o600)
    try:
        _write(args.public, p.encode_listener_public(lpub) + "\n", args.force, 0o644)
    except NetconError:
        if not args.force:
            args.secret.unlink(missing_ok=True)
        raise
    print(f"Wrote {args.secret} and {args.public}.")
    print(f"Listener fingerprint {p.show_fingerprint('nl4', secret.fp)}")
    print("Give the public file to each connector. Read them the fingerprint over a separate channel.")
    return 0


def _keygen_connector(args: argparse.Namespace) -> int:
    secret = p.connector_keygen()
    cpub = secret.public()
    _write(args.secret, secret.encode() + "\n", args.force, 0o600)
    try:
        _write(args.public, p.encode_connector_public(cpub) + "\n", args.force, 0o644)
    except NetconError:
        if not args.force:
            args.secret.unlink(missing_ok=True)
        raise
    shown = p.show_fingerprint("nc4", p.connector_fingerprint(cpub))
    print(f"Wrote {args.secret} and {args.public}.")
    print(f"Connector fingerprint {shown}")
    print("The listener operator adds that line to the authorized file.")
    return 0


def _genpsk(args: argparse.Namespace) -> int:
    _write(args.out, p.new_psk() + "\n", args.force, 0o600)
    print(f"Wrote {args.out}. Both sides need the same file. Move it only over a channel you trust.")
    return 0


def _fingerprint(args: argparse.Namespace) -> int:
    text = _read_text(args.path)
    if text.startswith("nl4."):
        print(p.show_fingerprint("nl4", p.listener_fingerprint(p.decode_listener_public(text))))
    elif text.startswith("nc4."):
        body = text[4:]
        cpub = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
        if len(cpub) != p.CPUB_LEN:
            raise NetconError("This is not a connector public key.")
        print(p.show_fingerprint("nc4", p.connector_fingerprint(cpub)))
    else:
        raise NetconError("This is not a netcon version 4 public key.")
    return 0


def _listen(args: argparse.Namespace) -> int:
    secret = p.ListenerSecret.decode(_read_text(args.secret))
    psk = p.parse_psk(_shared(args))
    authorized = _read_authorized(args.authorized)
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((args.host, args.port))
    server.listen(1)
    print(
        f"Listening on {args.host}:{args.port}. Waiting for one connection. "
        f"Listener fingerprint {p.show_fingerprint('nl4', secret.fp)}",
        flush=True,
    )
    failures = 0
    with server:
        while True:
            conn, addr = server.accept()
            try:
                conn.settimeout(HANDSHAKE_TIMEOUT)
                session, peer = server_accept(conn, p.ListenerHandshake(secret, psk, authorized))
            except p.Refused as exc:
                conn.close()
                failures += 1
                wait = min(2**failures, MAX_BACKOFF)
                print(f"Refused {addr[0]}:{addr[1]}: {exc} Next handshake in {wait} s.", file=sys.stderr, flush=True)
                time.sleep(wait)
                continue
            except (p.ProtocolError, OSError) as exc:
                conn.close()
                print(f"Refused {addr[0]}:{addr[1]}: {exc}", file=sys.stderr, flush=True)
                continue
            break
    with conn:
        conn.settimeout(None)
        print(f"Accepted {p.show_fingerprint('nc4', peer)} from {addr[0]}:{addr[1]}. Opening the chat.", flush=True)
        _chat_session(conn, session, args.rate)
    return 0


def _connect(args: argparse.Namespace) -> int:
    host, port = _split_address(args.address)
    identity = p.ConnectorSecret.decode(_read_text(args.identity))
    lpub = p.decode_listener_public(_read_text(args.listener_key))
    psk = p.parse_psk(_shared(args))
    pin_listener(args.known_hosts, f"{host}:{port}", p.listener_fingerprint(lpub))
    conn = socket.create_connection((host, port), timeout=HANDSHAKE_TIMEOUT)
    with conn:
        session = client_connect(conn, p.ConnectorHandshake(identity, psk, lpub))
        conn.settimeout(None)
        print(f"Connected to {host}:{port}. Opening the chat.", flush=True)
        _chat_session(conn, session, args.rate)
    return 0


def pin_listener(known_hosts: Path, address: str, fp: bytes) -> None:
    """Pin the listener fingerprint for ``address`` on first use; refuse a change after."""
    shown = p.show_fingerprint("nl4", fp)
    pinned = _known_key(known_hosts, address)
    if pinned is None:
        _remember_key(known_hosts, address, shown)
        print(f"Pinned {shown} for {address} in {known_hosts}.", file=sys.stderr)
        return
    if pinned != shown:
        raise NetconError(
            f"WARNING: the listener key for {address} has changed. Pinned {pinned}, the key file has {shown}. "
            f"Someone may have replaced the key file or be intercepting this connection. Refusing. "
            f"If the listener really has a new key, confirm its fingerprint with the operator and remove "
            f"the {address} line from {known_hosts}."
        )


# Chat.


def _chat_session(conn: socket.socket, session: p.Session, rate: float | None) -> None:
    sender = Sender(conn, session, rate)
    try:
        curses.wrapper(lambda screen: _chat(screen, conn, session, sender))
    except KeyboardInterrupt:
        pass
    print("Connection closed.")


def _chat(screen: curses.window, conn: socket.socket, session: p.Session, sender: Sender) -> None:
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
                kind, payload = read_record(conn, session)
                if kind == p.DATA:
                    events.put(("peer", payload.decode("utf-8", "replace")))
                elif kind == p.CLOSE:
                    events.put(("peer_closed", ""))
                    return
        except (OSError, p.ProtocolError, NetconError) as exc:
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
        sender.send(p.CLOSE)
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
        if sender.error is not None and not forced:
            lines.append(("status", str(sender.error)))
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
                except (OSError, p.ProtocolError) as exc:
                    lines.append(("status", str(exc)))
                    forced = True
            continue
        if key in ("\x04", "\x1b"):
            try:
                send_close()
            except (OSError, p.ProtocolError) as exc:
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
                sender.send(p.DATA, text.encode("utf-8"))
            except (OSError, p.ProtocolError) as exc:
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


# Files.


def _read_authorized(path: Path) -> frozenset[bytes]:
    found = set()
    for number, line in enumerate(_read_text(path).splitlines(), start=1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            found.add(p.parse_fingerprint("nc4", line.split()[0]))
        except p.ProtocolError as exc:
            raise NetconError(f"{path} line {number}: {exc}") from None
    if not found:
        raise NetconError(f"{path} lists no connector fingerprints.")
    return frozenset(found)


def _known_key(path: Path, address: str) -> str | None:
    if not path.is_file():
        return None
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] == address:
            return parts[1]
    return None


def _remember_key(path: Path, address: str, shown: str) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, f"{address} {shown}\n".encode("utf-8"))
    finally:
        os.close(fd)


def _shared(args: argparse.Namespace) -> str:
    if args.shared_file is not None:
        return _read_text(args.shared_file)
    return getpass.getpass("Shared key (64 hex characters): ")


def _split_address(address: str) -> tuple[str, int]:
    host, separator, port = address.rpartition(":")
    if separator != ":" or host == "" or not port.isdigit():
        raise NetconError("The address must look like host:port.")
    return host, int(port)


def _read_text(path: Path) -> str:
    if not path.is_file():
        raise NetconError(f"No such file: {path}")
    return path.read_text(encoding="utf-8").strip()


def _write(path: Path, text: str, force: bool, mode: int) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if not force:
        flags |= os.O_EXCL
    try:
        fd = os.open(path, flags, mode)
    except FileExistsError:
        raise NetconError(f"{path} already exists. Pass --force to replace it.") from None
    try:
        os.fchmod(fd, mode)
        data = memoryview(text.encode("utf-8"))
        while data:
            data = data[os.write(fd, data) :]
    finally:
        os.close(fd)


def _exact(sock: socket.socket, count: int) -> bytes:
    chunks = []
    remaining = count
    while remaining:
        piece = sock.recv(min(remaining, 65536))
        if not piece:
            raise p.ProtocolError("The connection closed.")
        chunks.append(piece)
        remaining -= len(piece)
    return b"".join(chunks)


if __name__ == "__main__":
    raise SystemExit(main())
