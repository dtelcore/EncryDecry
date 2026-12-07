"""Netcon wire version 4, without sockets.

docs/netcon-v4.md is the specification. Section numbers below refer to it.
This module is the reference implementation. It is not constant-time and it
cannot wipe secrets from memory.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from pqcrypto.kem import hqc_256, mceliece_6688128, ml_kem_1024
from pqcrypto.sign import ml_dsa_87

MAGIC = b"EDN4"
VERSION = 4

X_LEN = 32
KEM_EK = 1568
KEM_DK = 3168
KEM_CT = 1568
KEM_EK_AT = 1536
MCE_PK = 1_044_992
MCE_SK = 13_932
MCE_CT = 208
HQC_PK = 7237
HQC_SK = 7333
HQC_CT = 14_421
ED_LEN = 32
ED_SIG = 64
DSA_PK = 2592
DSA_SK = 4896
DSA_SIG = 4627
SECRET_LEN = 32
FP_LEN = 32
PSK_LEN = 32

LPUB_LEN = X_LEN + KEM_EK + MCE_PK
LSEC_LEN = X_LEN + KEM_DK + MCE_SK + FP_LEN
CPUB_LEN = ED_LEN + DSA_PK
CSEC_LEN = ED_LEN + DSA_SK + DSA_PK

M1_LEN = 4 + 1 + 32 + FP_LEN + X_LEN + KEM_EK + HQC_PK
M2A_LEN = 4 + 1 + X_LEN + KEM_CT + MCE_CT + KEM_CT + HQC_CT
GATE_LEN = 32
IDBOX_PLAIN = CPUB_LEN + ED_SIG + DSA_SIG
IDBOX_LEN = IDBOX_PLAIN + 16
M2_LEN = M2A_LEN + GATE_LEN + IDBOX_LEN

RECORD_LEN = 4096
RECORD_PLAIN = RECORD_LEN - 16
MAX_DATA = RECORD_PLAIN - 3
REKEY_EVERY = 1024

DATA = 0
CLOSE = 1
CONFIRM = 2
PAD = 3

SIG_CONTEXT = b"netcon-v4"
_SIG_PREFIX = b"netcon-v4 connector signature"
_RECORD_AAD = b"netcon-v4 record"
_ZERO_NONCE = bytes(12)

for _have, _want in (
    (ml_kem_1024.PUBLIC_KEY_SIZE, KEM_EK),
    (ml_kem_1024.SECRET_KEY_SIZE, KEM_DK),
    (ml_kem_1024.CIPHERTEXT_SIZE, KEM_CT),
    (mceliece_6688128.PUBLIC_KEY_SIZE, MCE_PK),
    (mceliece_6688128.SECRET_KEY_SIZE, MCE_SK),
    (mceliece_6688128.CIPHERTEXT_SIZE, MCE_CT),
    (hqc_256.PUBLIC_KEY_SIZE, HQC_PK),
    (hqc_256.SECRET_KEY_SIZE, HQC_SK),
    (hqc_256.CIPHERTEXT_SIZE, HQC_CT),
    (ml_dsa_87.PUBLIC_KEY_SIZE, DSA_PK),
    (ml_dsa_87.SECRET_KEY_SIZE, DSA_SK),
    (ml_dsa_87.SIGNATURE_SIZE, DSA_SIG),
):
    if _have != _want:
        raise ImportError(f"pqcrypto reports size {_have}, the specification says {_want}.")


class ProtocolError(Exception):
    """The peer did not follow netcon version 4. Not counted as an attempt."""


class Refused(ProtocolError):
    """A handshake failed the shared-key gate, the signatures, or authorization."""


# Section 4: keys and identities.


@dataclass(frozen=True)
class ListenerSecret:
    x_sec: bytes
    k_dk: bytes
    m_sec: bytes
    fp: bytes

    def encode(self) -> str:
        return "nls4." + _b64u(self.x_sec + self.k_dk + self.m_sec + self.fp)

    @classmethod
    def decode(cls, text: str) -> ListenerSecret:
        raw = _decode_marked(text, "nls4.", LSEC_LEN, "listener secret key")
        at = X_LEN + KEM_DK
        return cls(raw[:X_LEN], raw[X_LEN:at], raw[at : at + MCE_SK], raw[at + MCE_SK :])


@dataclass(frozen=True)
class ConnectorSecret:
    e_sec: bytes
    d_sec: bytes
    d_pub: bytes

    def public(self) -> bytes:
        return _ed_public(self.e_sec) + self.d_pub

    def encode(self) -> str:
        return "ncs4." + _b64u(self.e_sec + self.d_sec + self.d_pub)

    @classmethod
    def decode(cls, text: str) -> ConnectorSecret:
        raw = _decode_marked(text, "ncs4.", CSEC_LEN, "connector secret key")
        return cls(raw[:ED_LEN], raw[ED_LEN : ED_LEN + DSA_SK], raw[ED_LEN + DSA_SK :])


def listener_keygen() -> tuple[ListenerSecret, bytes]:
    """Return the listener secret and the public bundle LPUB."""
    x = X25519PrivateKey.generate()
    k_ek, k_dk = ml_kem_1024.keygen()
    m_pub, m_sec = mceliece_6688128.keygen()
    lpub = _x_public(x) + bytes(k_ek) + bytes(m_pub)
    return ListenerSecret(_x_secret(x), bytes(k_dk), bytes(m_sec), listener_fingerprint(lpub)), lpub


def connector_keygen() -> ConnectorSecret:
    e = Ed25519PrivateKey.generate()
    d_pub, d_sec = ml_dsa_87.keygen()
    raw = e.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    return ConnectorSecret(raw, bytes(d_sec), bytes(d_pub))


def encode_listener_public(lpub: bytes) -> str:
    if len(lpub) != LPUB_LEN:
        raise ProtocolError("A listener public key is 1046592 bytes.")
    return "nl4." + _b64u(lpub)


def decode_listener_public(text: str) -> bytes:
    return _decode_marked(text, "nl4.", LPUB_LEN, "listener public key")


def encode_connector_public(cpub: bytes) -> str:
    return "nc4." + _b64u(cpub)


def listener_fingerprint(lpub: bytes) -> bytes:
    return hashlib.sha512(b"netcon-v4 listener" + lpub).digest()[:FP_LEN]


def connector_fingerprint(cpub: bytes) -> bytes:
    return hashlib.sha512(b"netcon-v4 connector" + cpub).digest()[:FP_LEN]


def show_fingerprint(prefix: str, fp: bytes) -> str:
    return f"{prefix}:" + base64.b64encode(fp).decode("ascii").rstrip("=")


def parse_fingerprint(prefix: str, text: str) -> bytes:
    mark = prefix + ":"
    if not text.startswith(mark):
        raise ProtocolError(f"A fingerprint must start with {mark}")
    body = text[len(mark) :]
    try:
        fp = base64.b64decode(body + "=" * (-len(body) % 4), validate=True)
    except ValueError as exc:
        raise ProtocolError(f"{text} is not a fingerprint.") from exc
    if len(fp) != FP_LEN:
        raise ProtocolError(f"{text} is not a fingerprint.")
    return fp


def parse_psk(text: str) -> bytes:
    value = (text or "").strip()
    if len(value) != 2 * PSK_LEN or any(char not in "0123456789abcdefABCDEF" for char in value):
        raise ProtocolError("The shared key must be exactly 64 hexadecimal characters. Make one with genpsk.")
    return bytes.fromhex(value)


def new_psk() -> str:
    return os.urandom(PSK_LEN).hex()


# Section 6: key schedule.


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha512).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out = b""
    block = b""
    counter = 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha512).digest()
        out += block
        counter += 1
    return out[:length]


def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    return hkdf_expand(hkdf_extract(salt, ikm), info, length)


def gate_for(psk: bytes, m1: bytes, m2a: bytes) -> bytes:
    kgate = hkdf(psk, b"", b"netcon-v4 gate", 32)
    return hmac.new(kgate, m1 + m2a, hashlib.sha512).digest()[:GATE_LEN]


def schedule(ss: bytes, m1: bytes, m2a: bytes, gate: bytes) -> tuple[bytes, bytes, bytes]:
    """Return ``(th1, prk, kid)``."""
    if len(ss) != 7 * SECRET_LEN:
        raise ProtocolError("SS must be 224 bytes.")
    th1 = hashlib.sha512(b"netcon-v4 th1" + m1 + m2a + gate).digest()
    prk = hkdf_extract(th1, ss)
    return th1, prk, hkdf_expand(prk, b"netcon-v4 identity", 32)


def traffic(prk: bytes, m1: bytes, m2: bytes) -> tuple[bytes, bytes]:
    """Return ``(k_c2l, k_l2c)``."""
    th2 = hashlib.sha512(b"netcon-v4 th2" + m1 + m2).digest()
    okm = hkdf_expand(prk, b"netcon-v4 traffic" + th2, 64)
    return okm[:32], okm[32:]


# Section 5: handshake.


@dataclass(frozen=True)
class Ephemeral:
    challenge: bytes
    x_sec: bytes
    k_dk: bytes
    h_sec: bytes
    h_pub: bytes

    @property
    def k_ek(self) -> bytes:
        return self.k_dk[KEM_EK_AT : KEM_EK_AT + KEM_EK]


def new_ephemeral() -> Ephemeral:
    x = X25519PrivateKey.generate()
    _k_ek, k_dk = ml_kem_1024.keygen()
    h_pub, h_sec = hqc_256.keygen()
    return Ephemeral(os.urandom(32), _x_secret(x), bytes(k_dk), bytes(h_sec), bytes(h_pub))


class ListenerHandshake:
    def __init__(self, secret: ListenerSecret, psk: bytes, authorized: frozenset[bytes]):
        if len(psk) != PSK_LEN:
            raise ProtocolError("The shared key must be 32 bytes.")
        self._secret = secret
        self._psk = psk
        self._authorized = authorized
        self._ephemeral: Ephemeral | None = None
        self._m1: bytes | None = None

    def start(self, ephemeral: Ephemeral | None = None) -> bytes:
        eph = ephemeral or new_ephemeral()
        self._ephemeral = eph
        self._m1 = (
            MAGIC
            + bytes([VERSION])
            + eph.challenge
            + self._secret.fp
            + _x_public(X25519PrivateKey.from_private_bytes(eph.x_sec))
            + eph.k_ek
            + eph.h_pub
        )
        return self._m1

    def finish(self, m2: bytes) -> tuple[Session, bytes]:
        """Check M2 (section 5.3). Return the session and the connector fingerprint."""
        eph, m1 = self._ephemeral, self._m1
        if eph is None or m1 is None:
            raise ProtocolError("start() must run before finish().")
        if len(m2) != M2_LEN or m2[:4] != MAGIC or m2[4] != VERSION:
            raise ProtocolError("This connection did not send a netcon version 4 handshake.")
        m2a, gate, idbox = m2[:M2A_LEN], m2[M2A_LEN : M2A_LEN + GATE_LEN], m2[M2A_LEN + GATE_LEN :]
        if not hmac.compare_digest(gate, gate_for(self._psk, m1, m2a)):
            raise Refused("The shared key did not match.")
        ec_pub, ct_ks, ct_ms, ct_ke, ct_he = _split_m2a(m2a)
        try:
            es = _dh(self._secret.x_sec, ec_pub)
            ee = _dh(eph.x_sec, ec_pub)
            ks = bytes(ml_kem_1024.decaps(self._secret.k_dk, ct_ks))
            ms = bytes(mceliece_6688128.decaps(self._secret.m_sec, ct_ms))
            ke = bytes(ml_kem_1024.decaps(eph.k_dk, ct_ke))
            he = bytes(hqc_256.decaps(eph.h_sec, ct_he))
        except ValueError as exc:
            raise Refused("The handshake did not open.") from exc
        th1, prk, kid = schedule(es + ee + ks + ms + ke + he + self._psk, m1, m2a, gate)
        try:
            plain = ChaCha20Poly1305(kid).decrypt(_ZERO_NONCE, idbox, th1)
        except InvalidTag as exc:
            raise Refused("The handshake did not open.") from exc
        cpub = plain[:CPUB_LEN]
        sig_e = plain[CPUB_LEN : CPUB_LEN + ED_SIG]
        sig_d = plain[CPUB_LEN + ED_SIG :]
        fp = connector_fingerprint(cpub)
        if not any(hmac.compare_digest(fp, allowed) for allowed in self._authorized):
            raise Refused(f"Connector {show_fingerprint('nc4', fp)} is not authorized.")
        _verify(cpub, _SIG_PREFIX + th1, sig_e, sig_d)
        k_c2l, k_l2c = traffic(prk, m1, m2)
        self._ephemeral = None
        return Session(send_key=k_l2c, recv_key=k_c2l, role="listener"), fp

    def confirm(self, session: Session) -> bytes:
        """M3 (section 5.4)."""
        return session.seal(CONFIRM)


class ConnectorHandshake:
    def __init__(self, secret: ConnectorSecret, psk: bytes, lpub: bytes):
        if len(psk) != PSK_LEN:
            raise ProtocolError("The shared key must be 32 bytes.")
        if len(lpub) != LPUB_LEN:
            raise ProtocolError("A listener public key is 1046592 bytes.")
        self._secret = secret
        self._psk = psk
        self._lpub = lpub
        self._keys: tuple[bytes, bytes] | None = None

    def respond(self, m1: bytes) -> bytes:
        if len(m1) != M1_LEN or m1[:4] != MAGIC or m1[4] != VERSION:
            raise ProtocolError("The listener did not send a netcon version 4 hello.")
        at = 5 + 32
        fp_l = m1[at : at + FP_LEN]
        at += FP_LEN
        ex_pub = m1[at : at + X_LEN]
        at += X_LEN
        ek_pub = m1[at : at + KEM_EK]
        eh_pub = m1[at + KEM_EK :]
        expected = listener_fingerprint(self._lpub)
        if not hmac.compare_digest(fp_l, expected):
            raise ProtocolError(
                f"The listener presented {show_fingerprint('nl4', fp_l)}, "
                f"not {show_fingerprint('nl4', expected)} from the listener key file."
            )
        lx_pub = self._lpub[:X_LEN]
        lk_ek = self._lpub[X_LEN : X_LEN + KEM_EK]
        lm_pub = self._lpub[X_LEN + KEM_EK :]
        ec = X25519PrivateKey.generate()
        ec_sec = _x_secret(ec)
        try:
            es = _dh(ec_sec, lx_pub)
            ee = _dh(ec_sec, ex_pub)
            ct_ks, ks = ml_kem_1024.encaps(lk_ek)
            ct_ms, ms = mceliece_6688128.encaps(lm_pub)
            ct_ke, ke = ml_kem_1024.encaps(ek_pub)
            ct_he, he = hqc_256.encaps(eh_pub)
        except ValueError as exc:
            raise ProtocolError("The listener sent an unusable key.") from exc
        m2a = (
            MAGIC + bytes([VERSION]) + _x_public(ec)
            + bytes(ct_ks) + bytes(ct_ms) + bytes(ct_ke) + bytes(ct_he)
        )
        gate = gate_for(self._psk, m1, m2a)
        ss = es + ee + bytes(ks) + bytes(ms) + bytes(ke) + bytes(he) + self._psk
        th1, prk, kid = schedule(ss, m1, m2a, gate)
        message = _SIG_PREFIX + th1
        sig_e = Ed25519PrivateKey.from_private_bytes(self._secret.e_sec).sign(message)
        sig_d = bytes(ml_dsa_87.sign(self._secret.d_sec, message, context=SIG_CONTEXT))
        idbox = ChaCha20Poly1305(kid).encrypt(_ZERO_NONCE, self._secret.public() + sig_e + sig_d, th1)
        m2 = m2a + gate + idbox
        self._keys = traffic(prk, m1, m2)
        return m2

    def finish(self, m3: bytes) -> Session:
        if self._keys is None:
            raise ProtocolError("respond() must run before finish().")
        k_c2l, k_l2c = self._keys
        self._keys = None
        session = Session(send_key=k_c2l, recv_key=k_l2c, role="connector")
        kind, _data = session.open(m3)
        if kind != CONFIRM:
            raise ProtocolError("The listener did not confirm the handshake.")
        return session


# Section 7: records.


class _Direction:
    def __init__(self, key: bytes):
        self.key = key
        self.counter = 0

    def nonce(self) -> bytes:
        return bytes(4) + self.counter.to_bytes(8, "big")

    def advance(self) -> None:
        self.counter += 1
        if self.counter == REKEY_EVERY:
            self.key = hkdf(self.key, b"", b"netcon-v4 rekey", 32)
            self.counter = 0


class Session:
    def __init__(self, send_key: bytes, recv_key: bytes, role: str):
        if role not in ("listener", "connector"):
            raise ProtocolError("The session role is not valid.")
        self._send = _Direction(send_key)
        self._recv = _Direction(recv_key)
        self._role = role
        self._sent = 0
        self._received = 0
        self._broken = False
        self.sent_close = False
        self.peer_closed = False

    def seal(self, kind: int, data: bytes = b"") -> bytes:
        if self._broken:
            raise ProtocolError("This session has failed.")
        if self.sent_close:
            raise ProtocolError("This side already closed.")
        if kind not in (DATA, CLOSE, CONFIRM, PAD):
            raise ProtocolError("Unknown record type.")
        if kind != DATA and data:
            raise ProtocolError("Only a data record carries bytes.")
        if len(data) > MAX_DATA:
            raise ProtocolError(f"A record carries at most {MAX_DATA} bytes.")
        if (kind == CONFIRM) != (self._role == "listener" and self._sent == 0):
            raise ProtocolError("The listener's first record confirms, and no other record does.")
        plain = bytes([kind]) + len(data).to_bytes(2, "big") + data
        plain += bytes(RECORD_PLAIN - len(plain))
        record = ChaCha20Poly1305(self._send.key).encrypt(self._send.nonce(), plain, _RECORD_AAD)
        self._send.advance()
        self._sent += 1
        if kind == CLOSE:
            self.sent_close = True
        return record

    def open(self, record: bytes) -> tuple[int, bytes]:
        if self._broken:
            raise ProtocolError("This session has failed.")
        try:
            kind, data = self._open(record)
        except ProtocolError:
            self._broken = True
            raise
        return kind, data

    def _open(self, record: bytes) -> tuple[int, bytes]:
        if len(record) != RECORD_LEN:
            raise ProtocolError("A record is 4096 bytes.")
        if self.peer_closed:
            raise ProtocolError("The peer sent a record after closing.")
        try:
            plain = ChaCha20Poly1305(self._recv.key).decrypt(self._recv.nonce(), record, _RECORD_AAD)
        except InvalidTag as exc:
            raise ProtocolError("A record was rejected.") from exc
        kind = plain[0]
        length = int.from_bytes(plain[1:3], "big")
        if kind not in (DATA, CLOSE, CONFIRM, PAD) or length > MAX_DATA:
            raise ProtocolError("A record was rejected.")
        if kind != DATA and length:
            raise ProtocolError("A record was rejected.")
        if any(plain[3 + length :]):
            raise ProtocolError("A record was rejected.")
        first = self._received == 0
        if self._role == "connector" and first and kind != CONFIRM:
            raise ProtocolError("The listener did not confirm the handshake.")
        if kind == CONFIRM and not (self._role == "connector" and first):
            raise ProtocolError("A record was rejected.")
        self._recv.advance()
        self._received += 1
        if kind == CLOSE:
            self.peer_closed = True
        return kind, plain[3 : 3 + length]


# Helpers.


def _split_m2a(m2a: bytes) -> tuple[bytes, bytes, bytes, bytes, bytes]:
    at = 5
    parts = []
    for size in (X_LEN, KEM_CT, MCE_CT, KEM_CT, HQC_CT):
        parts.append(m2a[at : at + size])
        at += size
    return tuple(parts)  # type: ignore[return-value]


def _verify(cpub: bytes, message: bytes, sig_e: bytes, sig_d: bytes) -> None:
    try:
        Ed25519PublicKey.from_public_bytes(cpub[:ED_LEN]).verify(sig_e, message)
    except InvalidSignature as exc:
        raise Refused("The connector signature did not verify.") from exc
    try:
        ml_dsa_87.verify(cpub[ED_LEN:], message, sig_d, context=SIG_CONTEXT)
    except Exception as exc:
        raise Refused("The connector signature did not verify.") from exc


def _dh(secret: bytes, public: bytes) -> bytes:
    out = X25519PrivateKey.from_private_bytes(secret).exchange(X25519PublicKey.from_public_bytes(public))
    if not any(out):
        raise ValueError("X25519 produced zero.")
    return out


def _x_secret(key: X25519PrivateKey) -> bytes:
    return key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())


def _x_public(key: X25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _ed_public(secret: bytes) -> bytes:
    return (
        Ed25519PrivateKey.from_private_bytes(secret)
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _decode_marked(text: str, mark: str, length: int, label: str) -> bytes:
    value = (text or "").strip()
    if not value.startswith(mark):
        raise ProtocolError(f"This is not a {label}.")
    body = value[len(mark) :]
    try:
        raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    except ValueError as exc:
        raise ProtocolError(f"This is not a {label}.") from exc
    if len(raw) != length:
        raise ProtocolError(f"This is not a {label}.")
    return raw
