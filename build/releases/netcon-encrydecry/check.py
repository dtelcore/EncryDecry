"""Open a localhost connection, echo bytes, and reject wrong keys and replays."""

from __future__ import annotations

import importlib.util
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def main() -> int:
    core = load("core", "core.py")
    netcon = load("netcon_release", "netcon.py")
    public, private = core.generate_keypair()
    shared = "netcon-check"
    payload = b"ping\x00pong"

    if not _echo(netcon, public, private, shared, payload):
        return 1
    if not _conversation_stays_up_until_both_close(netcon, public, private, shared):
        return 1
    if not _reject_wrong_shared_key(core, netcon, public, private, shared):
        return 1
    if not _reject_replay(core, netcon, public, private, shared):
        return 1
    if not _reject_replayed_handshake(core, netcon, public, private, shared):
        return 1
    if not _listener_survives_bad_connections(core, netcon, public, private):
        return 1
    print("connection check passed")
    return 0


def _echo(netcon, public: str, private: str, shared: str, payload: bytes) -> bool:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]
    box: dict[str, object] = {}

    def serve() -> None:
        conn, _addr = server.accept()
        with conn:
            conn.settimeout(5)
            try:
                channel = netcon.server_accept(conn, private, shared)
                chunks = []
                while True:
                    closed, data = netcon.read_frame(conn, channel)
                    chunks.append(data)
                    if closed:
                        break
                conn.sendall(channel.seal(b"".join(chunks)))
                conn.sendall(channel.seal(b"", close=True))
            except Exception as exc:
                box["error"] = exc

    thread = threading.Thread(target=serve)
    thread.start()
    client = socket.create_connection(("127.0.0.1", port), timeout=5)
    with client:
        client.settimeout(5)
        channel = netcon.client_connect(client, public, shared)
        client.sendall(channel.seal(payload, close=True))
        closed, echo = netcon.read_frame(client, channel)
        end, _rest = netcon.read_frame(client, channel)
    thread.join(timeout=5)
    server.close()
    if box.get("error") is not None or closed or echo != payload or not end:
        print(box.get("error") or "echo mismatch", file=sys.stderr)
        return False
    return True


def _conversation_stays_up_until_both_close(netcon, public: str, private: str, shared: str) -> bool:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]
    seen: dict[str, object] = {}

    def serve() -> None:
        conn, _addr = server.accept()
        with conn:
            conn.settimeout(5)
            channel = netcon.server_accept(conn, private, shared)
            first_closed, first = netcon.read_frame(conn, channel)
            second_closed, second = netcon.read_frame(conn, channel)
            conn.sendall(channel.seal(b"reply"))
            third_closed, third = netcon.read_frame(conn, channel)
            seen["frames"] = (
                (first_closed, first),
                (second_closed, second),
                (third_closed, third),
            )
            conn.sendall(channel.seal(b"", close=True))

    thread = threading.Thread(target=serve)
    thread.start()
    client = socket.create_connection(("127.0.0.1", port), timeout=5)
    with client:
        client.settimeout(5)
        channel = netcon.client_connect(client, public, shared)
        client.sendall(channel.seal(b"one"))
        client.sendall(channel.seal(b"two"))
        closed, reply = netcon.read_frame(client, channel)
        client.sendall(channel.seal(b"", close=True))
        end, leftover = netcon.read_frame(client, channel)
    thread.join(timeout=5)
    server.close()
    frames = seen.get("frames")
    if frames != ((False, b"one"), (False, b"two"), (True, b"")):
        print(f"conversation frames were {frames}", file=sys.stderr)
        return False
    if closed or reply != b"reply" or not end or leftover != b"":
        print("the reply did not survive one side closing", file=sys.stderr)
        return False
    return True


def _reject_wrong_shared_key(core, netcon, public: str, private: str, shared: str) -> bool:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]
    box: dict[str, object] = {}

    def serve() -> None:
        conn, _addr = server.accept()
        with conn:
            conn.settimeout(5)
            try:
                netcon.server_accept(conn, private, "wrong-phrase")
                box["opened"] = True
            except core.HybridError:
                return

    thread = threading.Thread(target=serve)
    thread.start()
    client = socket.create_connection(("127.0.0.1", port), timeout=5)
    with client:
        client.settimeout(5)
        try:
            netcon.client_connect(client, public, shared)
        except core.HybridError:
            refused = True
        else:
            refused = False
    thread.join(timeout=5)
    server.close()
    if box.get("opened") or not refused:
        print("a wrong shared key was accepted", file=sys.stderr)
        return False
    return True


def _reject_replayed_handshake(core, netcon, public: str, private: str, shared: str) -> bool:
    first = netcon.new_challenge()
    blob, _client = netcon.client_handshake(public, shared, first)
    netcon.server_handshake(blob, private, shared, first)
    try:
        netcon.server_handshake(blob, private, shared, netcon.new_challenge())
    except netcon.KeyMismatch:
        return True
    print("a recorded handshake opened a new connection", file=sys.stderr)
    return False


def _listener_survives_bad_connections(core, netcon, public: str, private: str) -> bool:
    with tempfile.TemporaryDirectory() as folder:
        key = Path(folder) / "private.key"
        key.write_text(private)
        shared = Path(folder) / "shared.txt"
        shared.write_text("netcon-check")
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        listener = subprocess.Popen(
            [sys.executable, str(HERE / "netcon.py"), "listen", "--private", str(key), "--shared-file", str(shared), "--port", str(port)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            if "Listening" not in listener.stdout.readline():
                print("the listener did not start", file=sys.stderr)
                return False
            with socket.create_connection(("127.0.0.1", port), timeout=5) as junk:
                junk.sendall(b"GET / HTTP/1.0\r\n\r\n")
            with socket.create_connection(("127.0.0.1", port), timeout=5) as wrong:
                wrong.settimeout(5)
                try:
                    netcon.client_connect(wrong, public, "wrong-phrase")
                except core.HybridError:
                    pass
                else:
                    print("the listener accepted a wrong shared key", file=sys.stderr)
                    return False
            with socket.create_connection(("127.0.0.1", port), timeout=10) as again:
                again.settimeout(10)
                netcon.read_hello(again)
            if listener.poll() is not None:
                print("the listener stopped after a bad connection", file=sys.stderr)
                return False
            return True
        finally:
            listener.kill()
            listener.wait()


def _reject_replay(core, netcon, public: str, private: str, shared: str) -> bool:
    challenge = netcon.new_challenge()
    blob, client = netcon.client_handshake(public, shared, challenge)
    server = netcon.server_handshake(blob, private, shared, challenge)
    packet = client.seal(b"once")
    if server.open(packet[4:]) != (False, b"once"):
        print("the first frame did not open", file=sys.stderr)
        return False
    try:
        server.open(packet[4:])
    except core.HybridError:
        return True
    print("a replayed frame was accepted", file=sys.stderr)
    return False


if __name__ == "__main__":
    raise SystemExit(main())
