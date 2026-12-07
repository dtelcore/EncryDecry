"""Check the netcon version 4 reference against docs/netcon-v4.md."""

from __future__ import annotations

import json
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import make_vectors  # noqa: E402
import netcon  # noqa: E402
import protocol as p  # noqa: E402

FAILURES: list[str] = []


def check(condition: bool, message: str) -> None:
    if not condition:
        FAILURES.append(message)


def refused(call, kind=p.ProtocolError) -> bool:
    try:
        call()
    except kind:
        return True
    return False


class World:
    def __init__(self) -> None:
        self.secret, self.lpub = p.listener_keygen()
        self.identity = p.connector_keygen()
        self.psk = p.parse_psk(p.new_psk())
        self.fp_c = p.connector_fingerprint(self.identity.public())

    def listener(self, psk: bytes | None = None, authorized: frozenset[bytes] | None = None) -> p.ListenerHandshake:
        return p.ListenerHandshake(self.secret, psk or self.psk, authorized or frozenset({self.fp_c}))

    def connector(self, psk: bytes | None = None, identity: p.ConnectorSecret | None = None) -> p.ConnectorHandshake:
        return p.ConnectorHandshake(identity or self.identity, psk or self.psk, self.lpub)

    def pair(self) -> tuple[p.Session, p.Session]:
        listener, connector = self.listener(), self.connector()
        session_l, _fp = listener.finish(connector.respond(listener.start()))
        return session_l, connector.finish(listener.confirm(session_l))


def sizes() -> None:
    check(p.M1_LEN == 8906, f"M1 is {p.M1_LEN} bytes, the specification says 8906")
    check(p.M2A_LEN == 17802, f"M2a is {p.M2A_LEN} bytes, the specification says 17802")
    check(p.M2_LEN == 25165, f"M2 is {p.M2_LEN} bytes, the specification says 25165")
    check(p.LPUB_LEN == 1046592 and p.LSEC_LEN == 17164, "listener key sizes differ from the specification")
    check(p.CPUB_LEN == 2624 and p.CSEC_LEN == 7520, "connector key sizes differ from the specification")


def handshake_and_data(world: World) -> None:
    listener, connector = world.listener(), world.connector()
    m1 = listener.start()
    m2 = connector.respond(m1)
    session_l, fp = listener.finish(m2)
    m3 = listener.confirm(session_l)
    session_c = connector.finish(m3)
    check((len(m1), len(m2), len(m3)) == (p.M1_LEN, p.M2_LEN, p.RECORD_LEN), "a handshake message has the wrong size")
    check(fp == world.fp_c, "the listener saw the wrong connector fingerprint")
    record = session_c.seal(p.DATA, b"ping\x00pong")
    check(len(record) == p.RECORD_LEN, "a record is not 4096 bytes")
    check(session_l.open(record) == (p.DATA, b"ping\x00pong"), "connector data did not arrive")
    check(session_c.open(session_l.seal(p.DATA, b"reply")) == (p.DATA, b"reply"), "listener data did not arrive")
    check(session_c.open(session_l.seal(p.DATA, b"")) == (p.DATA, b""), "an empty data record did not arrive")
    long = b"x" * p.MAX_DATA
    check(session_l.open(session_c.seal(p.DATA, long)) == (p.DATA, long), "a full record did not arrive")
    check(refused(lambda: session_c.seal(p.DATA, long + b"x")), "an oversized record was sealed")


def wrong_shared_key(world: World) -> None:
    other = p.parse_psk(p.new_psk())
    listener = world.listener()
    m2 = world.connector(psk=other).respond(listener.start())
    started = time.perf_counter()
    try:
        listener.finish(m2)
    except p.Refused as exc:
        check("shared key" in str(exc), f"a wrong shared key gave the wrong refusal: {exc}")
        check(time.perf_counter() - started < 0.02, "a wrong shared key reached the expensive steps")
    else:
        FAILURES.append("a wrong shared key was accepted")
    check(refused(lambda: p.parse_psk("mysecretkey")), "a passphrase was accepted as a shared key")
    check(refused(lambda: p.parse_psk("ab" * 31)), "a 31-byte shared key was accepted")


def replayed_handshake(world: World) -> None:
    listener = world.listener()
    m2 = world.connector().respond(listener.start())
    listener.finish(m2)
    later = world.listener()
    later.start()
    check(refused(lambda: later.finish(m2), p.Refused), "a recorded M2 opened a later connection")


def unauthorized_connector(world: World) -> None:
    stranger = p.connector_keygen()
    listener = world.listener()
    m2 = world.connector(identity=stranger).respond(listener.start())
    check(refused(lambda: listener.finish(m2), p.Refused), "an unauthorized connector was accepted")


def insider_tamper(world: World) -> None:
    listener = world.listener()
    m1 = listener.start()
    m2 = bytearray(world.connector().respond(m1))
    m2[100] ^= 1
    m2a = bytes(m2[: p.M2A_LEN])
    m2[p.M2A_LEN : p.M2A_LEN + p.GATE_LEN] = p.gate_for(world.psk, m1, m2a)
    check(refused(lambda: listener.finish(bytes(m2)), p.Refused), "a tampered ciphertext with a valid gate was accepted")
    listener = world.listener()
    m1 = listener.start()
    m2 = bytearray(world.connector().respond(m1))
    m2[-1] ^= 1
    check(refused(lambda: listener.finish(bytes(m2)), p.Refused), "a tampered identity box was accepted")


def forward_secrecy(world: World) -> None:
    listener = world.listener()
    m1 = listener.start()
    m2 = world.connector().respond(m1)
    listener.finish(m2)
    thief = world.listener()
    thief.start()
    thief._m1 = m1
    check(
        refused(lambda: thief.finish(m2), p.Refused),
        "the static secret and the shared key opened a recorded handshake without its ephemeral secrets",
    )


def records(world: World) -> None:
    session_l, session_c = world.pair()
    first = session_c.seal(p.DATA, b"one")
    second = session_c.seal(p.DATA, b"two")
    check(refused(lambda: session_l.open(second)), "a record was accepted out of order")
    session_l, session_c = world.pair()
    record = session_c.seal(p.DATA, b"one")
    session_l.open(record)
    check(refused(lambda: session_l.open(record)), "a replayed record was accepted")
    session_l, session_c = world.pair()
    check(refused(lambda: session_c.open(session_c.seal(p.DATA, b"self"))), "a record was accepted in the wrong direction")
    session_l, session_c = world.pair()
    session_l.open(session_c.seal(p.CLOSE))
    check(session_l.peer_closed, "CLOSE did not mark the peer closed")
    check(refused(lambda: session_c.seal(p.DATA, b"late")), "a side sent data after its own CLOSE")
    check(refused(lambda: session_l.seal(p.CONFIRM)), "CONFIRM was sealed after the first record")
    session_l, session_c = world.pair()
    plain = bytes([p.DATA]) + (1).to_bytes(2, "big") + b"a" + b"\x01" + bytes(p.RECORD_PLAIN - 5)
    forged = p.ChaCha20Poly1305(session_c._send.key).encrypt(session_c._send.nonce(), plain, p._RECORD_AAD)
    check(refused(lambda: session_l.open(forged)), "a record with nonzero padding was accepted")
    session_l, session_c = world.pair()
    for index in range(p.REKEY_EVERY * 2 + 5):
        if session_l.open(session_c.seal(p.DATA, index.to_bytes(4, "big"))) != (p.DATA, index.to_bytes(4, "big")):
            FAILURES.append(f"record {index} did not survive rekeying")
            return
    check(session_c._send.counter == 5, "the send counter did not reset at rekey")


def vectors() -> None:
    path = HERE / "vectors" / "netcon-v4.json"
    if not path.is_file():
        FAILURES.append("vectors/netcon-v4.json is missing; run make_vectors.py")
        return
    data = json.loads(path.read_text(encoding="utf-8"))
    check(data["key_schedule"] == make_vectors.key_schedule_vector(), "the key-schedule vector no longer matches")
    vector = data["handshake"]
    secret = p.ListenerSecret.decode(vector["listener_secret"])
    eph_data = vector["ephemeral"]
    eph = p.Ephemeral(
        bytes.fromhex(eph_data["challenge"]),
        bytes.fromhex(eph_data["x_sec"]),
        bytes.fromhex(eph_data["k_dk"]),
        bytes.fromhex(eph_data["h_sec"]),
        bytes.fromhex(eph_data["h_pub"]),
    )
    fp_c = p.parse_fingerprint("nc4", vector["connector_fingerprint"])
    listener = p.ListenerHandshake(secret, bytes.fromhex(vector["psk"]), frozenset({fp_c}))
    check(listener.start(eph).hex() == vector["m1"], "the recorded M1 does not rebuild")
    session, fp = listener.finish(bytes.fromhex(vector["m2"]))
    check(fp == fp_c, "the recorded handshake has the wrong connector")
    check(listener.confirm(session).hex() == vector["m3"], "the recorded M3 does not rebuild")
    opened = session.open(bytes.fromhex(vector["c2l_record_0"]))
    check(opened == (p.DATA, bytes.fromhex(vector["c2l_plain_0"])), "the recorded record does not open")


def known_hosts() -> None:
    with tempfile.TemporaryDirectory() as folder:
        pins = Path(folder) / "pins" / "known_hosts"
        first, second = b"\x01" * 32, b"\x02" * 32
        netcon.pin_listener(pins, "h:1", first)
        netcon.pin_listener(pins, "h:1", first)
        try:
            netcon.pin_listener(pins, "h:1", second)
        except netcon.NetconError as exc:
            check("has changed" in str(exc), f"a changed key gave the wrong refusal: {exc}")
        else:
            FAILURES.append("a changed listener key was accepted")
        netcon.pin_listener(pins, "h:2", second)
        check(stat.S_IMODE(pins.stat().st_mode) == 0o600, "known_hosts is readable by other users")
        check(stat.S_IMODE(pins.parent.stat().st_mode) == 0o700, "the known_hosts folder is open to other users")


def constant_rate(world: World) -> None:
    session_l, session_c = world.pair()
    left, right = socket.socketpair()
    with left, right:
        right.settimeout(5)
        sender = netcon.Sender(left, session_c, rate=50)
        time.sleep(0.1)
        sender.send(p.DATA, b"queued")
        sender.send(p.CLOSE)
        kinds = []
        while True:
            kind, data = netcon.read_record(right, session_l)
            kinds.append(kind)
            if kind == p.CLOSE:
                break
            if kind == p.DATA:
                check(data == b"queued", "constant-rate data changed")
    check(kinds.count(p.PAD) >= 2, f"constant-rate mode sent no padding while idle: {kinds}")
    check(kinds[-2:] == [p.DATA, p.CLOSE], f"constant-rate mode reordered records: {kinds}")


def command_line(world: World) -> None:
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        run = lambda *args: subprocess.run([sys.executable, str(HERE / "netcon.py"), *args], cwd=work, capture_output=True, text=True)  # noqa: E731
        for args in (
            ("keygen-listener", "--public", "l.pub", "--secret", "l.key"),
            ("keygen-connector", "--public", "c.pub", "--secret", "c.key"),
            ("genpsk", "--out", "psk.txt"),
        ):
            done = run(*args)
            if done.returncode != 0:
                FAILURES.append(f"{args[0]} failed: {done.stderr.strip()}")
                return
        for name in ("l.key", "c.key", "psk.txt"):
            check(stat.S_IMODE((work / name).stat().st_mode) == 0o600, f"{name} is readable by other users")
        connector_fp = run("fingerprint", "c.pub").stdout.strip()
        check(connector_fp.startswith("nc4:"), "fingerprint did not show a connector fingerprint")
        (work / "authorized.txt").write_text(f"# test\n{connector_fp} me\n")
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        listener = subprocess.Popen(
            [sys.executable, str(HERE / "netcon.py"), "listen", "--secret", "l.key", "--shared-file", "psk.txt",
             "--authorized", "authorized.txt", "--port", str(port)],
            cwd=work, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            if "Listening" not in listener.stdout.readline():
                FAILURES.append("the listener did not start")
                return
            with socket.create_connection(("127.0.0.1", port), timeout=5) as junk:
                junk.sendall(b"GET / HTTP/1.0\r\n\r\n")
            identity = p.ConnectorSecret.decode((work / "c.key").read_text())
            lpub = p.decode_listener_public((work / "l.pub").read_text())
            with socket.create_connection(("127.0.0.1", port), timeout=10) as wrong:
                wrong.settimeout(10)
                bad = p.ConnectorHandshake(identity, p.parse_psk(p.new_psk()), lpub)
                check(refused(lambda: netcon.client_connect(wrong, bad)), "the listener accepted a wrong shared key")
            psk = p.parse_psk((work / "psk.txt").read_text())
            with socket.create_connection(("127.0.0.1", port), timeout=15) as good:
                good.settimeout(15)
                session = netcon.client_connect(good, p.ConnectorHandshake(identity, psk, lpub))
                check(session is not None, "the authorized connector was not accepted")
        finally:
            listener.kill()
            listener.wait()


def main() -> int:
    world = World()
    for step in (sizes, vectors, known_hosts):
        step()
    for step in (handshake_and_data, wrong_shared_key, replayed_handshake, unauthorized_connector,
                 insider_tamper, forward_secrecy, records, constant_rate, command_line):
        step(world)
    if FAILURES:
        for failure in FAILURES:
            print(failure, file=sys.stderr)
        return 1
    print("netcon v4 check passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
