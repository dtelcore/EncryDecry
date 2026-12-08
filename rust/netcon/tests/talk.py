"""Open two netcon programs on pseudo-terminals and check that one chat line arrives."""

import os
import pathlib
import pty
import re
import select
import struct
import subprocess
import sys
import termios
import time

import fcntl

rust, python, netcon_py, work = sys.argv[1:5]
work = pathlib.Path(work).resolve()
netcon_py = pathlib.Path(netcon_py).resolve()
os.environ["TERM"] = "xterm-256color"
os.chdir(work)


def run(argv, timeout=180):
    proc = subprocess.run(argv, cwd=work, timeout=timeout, check=False, capture_output=True, text=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stdout)
        sys.stderr.write(proc.stderr)
        raise SystemExit(f"command failed ({proc.returncode}): {' '.join(argv)}")
    return proc.stdout


def spawn(argv, cwd):
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
    proc = subprocess.Popen(argv, stdin=slave, stdout=slave, stderr=slave, cwd=cwd, start_new_session=True)
    os.close(slave)
    return proc, master


class Peer:
    def __init__(self, argv, cwd):
        self.proc, self.fd = spawn(argv, cwd)
        self.buf = bytearray()

    def pump(self, seconds):
        end = time.time() + seconds
        while time.time() < end:
            if self.proc.poll() is not None:
                self._drain()
                return
            ready, _, _ = select.select([self.fd], [], [], 0.1)
            if ready:
                self._drain()

    def _drain(self):
        while True:
            ready, _, _ = select.select([self.fd], [], [], 0)
            if not ready:
                return
            try:
                chunk = os.read(self.fd, 65536)
            except OSError:
                return
            if not chunk:
                return
            self.buf.extend(chunk)

    def until(self, needle, seconds):
        end = time.time() + seconds
        while time.time() < end:
            if needle in self.buf or needle in visible(self.buf):
                return True
            self.pump(0.2)
        return needle in self.buf or needle in visible(self.buf)

    def until_line(self, text, seconds):
        end = time.time() + seconds
        while time.time() < end:
            shown = visible(self.buf)
            if b"Peer:" in shown and text in shown:
                return True
            self.pump(0.2)
        shown = visible(self.buf)
        return b"Peer:" in shown and text in shown

    def send(self, data):
        os.write(self.fd, data)

    def close(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=3)
        os.close(self.fd)


_ANSI = re.compile(rb"\x1b\[[0-9;?]*[A-Za-z]")


def visible(buf):
    return _ANSI.sub(b"", bytes(buf))


def fail(label, listener, connector):
    sys.stderr.write(f"\n{label} did not show the chat line\n")
    if listener is not None:
        sys.stderr.write("--- listener ---\n")
        sys.stderr.buffer.write(listener.buf[-4000:])
        sys.stderr.write("\n")
    if connector is not None:
        sys.stderr.write("--- connector ---\n")
        sys.stderr.buffer.write(connector.buf[-4000:])
        sys.stderr.write("\n")
    raise SystemExit(1)


def exchange(label, listen_argv, listen_cwd, connect_argv, connect_cwd, text):
    listener = Peer(listen_argv, listen_cwd)
    connector = None
    try:
        if not listener.until(b"Waiting for one connection", 20):
            fail(label + " (no listener)", listener, connector)
        connector = Peer(connect_argv, connect_cwd)
        if not listener.until(b"Opening the chat", 30):
            fail(label + " (listener handshake)", listener, connector)
        if not connector.until(b"Opening the chat", 15):
            fail(label + " (connector handshake)", listener, connector)
        time.sleep(0.4)
        connector.send(text + b"\r")
        if not listener.until_line(text, 15):
            fail(label, listener, connector)
        print(label, "ok", flush=True)
    finally:
        if connector is not None:
            connector.close()
        listener.close()


run([rust, "keygen-listener", "--public", "listener.pub", "--secret", "listener.key"])
run([rust, "keygen-connector", "--public", "me.pub", "--secret", "me.key"])
run([rust, "genpsk", "--out", "shared.txt"])
fingerprint = run([rust, "fingerprint", "me.pub"]).strip()
(work / "authorized.txt").write_text(fingerprint + "\n", encoding="utf-8")

bad = work / "known-bad"
bad.write_text("127.0.0.1:9 nl4:not-the-real-fingerprint\n", encoding="utf-8")
warned = subprocess.run(
    [
        rust,
        "connect",
        "127.0.0.1:9",
        "--identity",
        "me.key",
        "--listener-key",
        "listener.pub",
        "--shared-file",
        "shared.txt",
        "--known-hosts",
        str(bad),
    ],
    cwd=work,
    capture_output=True,
    text=True,
    timeout=30,
)
if warned.returncode == 0 or "WARNING: the listener key for 127.0.0.1:9 has changed" not in warned.stderr:
    sys.stderr.write(warned.stdout)
    sys.stderr.write(warned.stderr)
    raise SystemExit("changed fingerprint was not refused")
print("changed fingerprint refused", flush=True)

release = netcon_py.parent
keys = {
    "secret": str(work / "listener.key"),
    "shared": str(work / "shared.txt"),
    "authorized": str(work / "authorized.txt"),
    "identity": str(work / "me.key"),
    "listener": str(work / "listener.pub"),
}


def rust_listen(port):
    return [
        rust,
        "listen",
        "--secret",
        "listener.key",
        "--shared-file",
        "shared.txt",
        "--authorized",
        "authorized.txt",
        "--host",
        "127.0.0.1",
        "--port",
        str(port),
    ]


def rust_connect(port, known):
    return [
        rust,
        "connect",
        f"127.0.0.1:{port}",
        "--identity",
        "me.key",
        "--listener-key",
        "listener.pub",
        "--shared-file",
        "shared.txt",
        "--known-hosts",
        known,
        "--rate",
        "10",
    ]


def python_listen(port):
    return [
        python,
        str(netcon_py),
        "listen",
        "--secret",
        keys["secret"],
        "--shared-file",
        keys["shared"],
        "--authorized",
        keys["authorized"],
        "--host",
        "127.0.0.1",
        "--port",
        str(port),
    ]


def python_connect(port, known):
    return [
        python,
        str(netcon_py),
        "connect",
        f"127.0.0.1:{port}",
        "--identity",
        keys["identity"],
        "--listener-key",
        keys["listener"],
        "--shared-file",
        keys["shared"],
        "--known-hosts",
        known,
    ]


exchange("rust-to-rust", rust_listen(18711), work, rust_connect(18711, "known-rust"), work, b"hello-from-rust")
exchange(
    "rust-to-python",
    python_listen(18712),
    release,
    rust_connect(18712, "known-py"),
    work,
    b"hello-from-rust",
)
exchange(
    "python-to-rust",
    rust_listen(18713),
    work,
    python_connect(18713, str(work / "known-rust-py")),
    release,
    b"hello-from-python",
)
print("all chats ok", flush=True)
