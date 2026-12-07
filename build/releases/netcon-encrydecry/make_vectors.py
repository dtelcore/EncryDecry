"""Write vectors/netcon-v4.json for other implementations of docs/netcon-v4.md.

The key-schedule vector is deterministic and is rebuilt by check.py. The
handshake vector records one real handshake with the listener's secrets, so
another implementation can run the listener side and compare every key.
These keys are test data and are public.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import protocol as p  # noqa: E402

OUT = HERE / "vectors" / "netcon-v4.json"


def stream(label: str, length: int) -> bytes:
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha512(f"netcon-v4 vector {label} {counter}".encode()).digest()
        counter += 1
    return out[:length]


def key_schedule_vector() -> dict:
    psk = stream("psk", 32)
    parts = {name: stream(name, 32) for name in ("es", "ee", "ks", "ms", "ke", "he")}
    m1 = p.MAGIC + bytes([p.VERSION]) + stream("m1", p.M1_LEN - 5)
    m2a = p.MAGIC + bytes([p.VERSION]) + stream("m2a", p.M2A_LEN - 5)
    gate = p.gate_for(psk, m1, m2a)
    ss = b"".join(parts[name] for name in ("es", "ee", "ks", "ms", "ke", "he")) + psk
    th1, prk, kid = p.schedule(ss, m1, m2a, gate)
    idbox = stream("idbox", p.IDBOX_LEN)
    m2 = m2a + gate + idbox
    k_c2l, k_l2c = p.traffic(prk, m1, m2)
    listener = p.Session(send_key=k_l2c, recv_key=k_c2l, role="listener")
    connector = p.Session(send_key=k_c2l, recv_key=k_l2c, role="connector")
    m3 = listener.seal(p.CONFIRM)
    first_c2l = connector.seal(p.DATA, b"netcon-v4")
    for _ in range(p.REKEY_EVERY - 1):
        connector.seal(p.PAD)
    after_rekey = connector.seal(p.DATA, b"after rekey")
    return {
        "psk": psk.hex(),
        **{name: value.hex() for name, value in parts.items()},
        "m1_sha512": hashlib.sha512(m1).hexdigest(),
        "m2a_sha512": hashlib.sha512(m2a).hexdigest(),
        "idbox_sha512": hashlib.sha512(idbox).hexdigest(),
        "gate": gate.hex(),
        "th1": th1.hex(),
        "kid": kid.hex(),
        "k_c2l": k_c2l.hex(),
        "k_l2c": k_l2c.hex(),
        "m3": m3.hex(),
        "c2l_record_0": first_c2l.hex(),
        "c2l_record_1024": after_rekey.hex(),
        "note": "m1, m2a, and idbox are stream(label, length) from make_vectors.py, prefixed by magic and version where shown.",
    }


def handshake_vector() -> dict:
    secret, lpub = p.listener_keygen()
    identity = p.connector_keygen()
    psk = bytes.fromhex(p.new_psk())
    fp_c = p.connector_fingerprint(identity.public())
    eph = p.new_ephemeral()
    listener = p.ListenerHandshake(secret, psk, frozenset({fp_c}))
    connector = p.ConnectorHandshake(identity, psk, lpub)
    m1 = listener.start(eph)
    m2 = connector.respond(m1)
    session, _fp = listener.finish(m2)
    m3 = listener.confirm(session)
    client = connector.finish(m3)
    record = client.seal(p.DATA, b"hello listener")
    return {
        "listener_secret": secret.encode(),
        "listener_fingerprint": p.show_fingerprint("nl4", secret.fp),
        "connector_fingerprint": p.show_fingerprint("nc4", fp_c),
        "psk": psk.hex(),
        "ephemeral": {
            "challenge": eph.challenge.hex(),
            "x_sec": eph.x_sec.hex(),
            "k_dk": eph.k_dk.hex(),
            "h_sec": eph.h_sec.hex(),
            "h_pub": eph.h_pub.hex(),
        },
        "m1": m1.hex(),
        "m2": m2.hex(),
        "m3": m3.hex(),
        "c2l_record_0": record.hex(),
        "c2l_plain_0": b"hello listener".hex(),
    }


def main() -> int:
    OUT.parent.mkdir(exist_ok=True)
    data = {
        "spec": "docs/netcon-v4.md",
        "key_schedule": key_schedule_vector(),
        "handshake": handshake_vector(),
    }
    OUT.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
    print(f"Wrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
