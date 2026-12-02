"""Form handling for the RSA and hybrid pages."""

from __future__ import annotations

import secrets
from pathlib import Path

from encrydecry.cipher import (
    CipherError,
    KeyStatus,
    decode_text,
    decrypt,
    derive_keys,
    encode_text,
    encrypt,
)
from encrydecry.hybrid import (
    HybridError,
    example_keys,
    open_bundle,
    open_file,
    ratchet_shared_key,
    run_experiment,
    seal_file,
    seal_message,
)
from encrydecry.kem import generate_keypair, generate_shared_key

HISTORY_LIMIT = 12
_HYBRID_LIMIT = 32
_HYBRID: dict[str, dict] = {}
_HYBRID_ORDER: list[str] = []


def blank_rsa() -> dict:
    return {
        "p": "",
        "q": "",
        "e": "",
        "mode": "number",
        "message": "",
        "cipher": "",
        "n": None,
        "phi": None,
        "d": None,
        "status": "Enter two primes and a public exponent, or load the tiny example.",
        "guide": "Choose Number or Text, then type a message.",
        "guide_state": "info",
        "result": "Press Tiny example, or type p, q, and e.",
        "result_ok": None,
        "history": [],
    }


def blank_hybrid() -> dict:
    return {
        "public_key": "",
        "private_key": "",
        "shared_key": "",
        "auto_ratchet": False,
        "prime": "",
        "a": "",
        "b": "",
        "c": "",
        "d": "",
        "x1": "",
        "x2": "",
        "k": "",
        "message": "",
        "cipher": "",
        "result": "Generate keys, or load the example, then run a round-trip.",
        "result_ok": None,
        "report": None,
        "elapsed_ms": None,
        "history": [],
    }


def recall_hybrid(session) -> dict:
    session.pop("hybrid", None)
    hid = session.get("hybrid_id")
    if isinstance(hid, str) and hid in _HYBRID:
        return _HYBRID[hid]
    return remember_hybrid(session, blank_hybrid())


def remember_hybrid(session, state: dict) -> dict:
    hid = session.get("hybrid_id")
    if not isinstance(hid, str):
        hid = secrets.token_hex(16)
        session["hybrid_id"] = hid
    _HYBRID[hid] = state
    if hid in _HYBRID_ORDER:
        _HYBRID_ORDER.remove(hid)
    _HYBRID_ORDER.append(hid)
    while len(_HYBRID_ORDER) > _HYBRID_LIMIT:
        _HYBRID.pop(_HYBRID_ORDER.pop(0), None)
    session.modified = True
    return state


def handle_rsa(form: dict, state: dict) -> dict:
    state = dict(state or blank_rsa())
    state["history"] = list(state.get("history") or [])
    action = form.get("action", "")

    if action == "example":
        state.update(
            p="3",
            q="11",
            e="3",
            mode="number",
            message="5",
            cipher="",
            result="Tiny example loaded. Press Encrypt. 5 should become 26.",
            result_ok=None,
        )
        _apply_keys(state, 3, 11, 3)
        state["guide"] = "5 fits in n = 33."
        state["guide_state"] = "ok"
        return state

    mode = "text" if form.get("mode") == "text" else "number"
    state["mode"] = mode
    state["p"] = form.get("p", "")
    state["q"] = form.get("q", "")
    state["e"] = form.get("e", "")
    state["message"] = form.get("message", "")
    state["cipher"] = form.get("cipher", "")

    parsed, errors = _parse_keys(state["p"], state["q"], state["e"])
    if errors:
        state["guide"] = " · ".join(errors)
        state["guide_state"] = "bad"
        state["result"] = " · ".join(errors)
        state["result_ok"] = False
        _remember(state, f"{action or 'check'}  fail: {state['result']}")
        return state

    p, q, e = parsed
    keys = _apply_keys(state, p, q, e)
    guide, guide_state, message_int = _message_status(mode, state["message"], keys.n)
    state["guide"] = guide
    state["guide_state"] = guide_state

    if action == "encrypt":
        _rsa_encrypt(state, e, keys, message_int, guide, guide_state)
    elif action == "decrypt":
        _rsa_decrypt(state, keys)
    elif action == "roundtrip":
        _rsa_round_trip(state, e, keys, message_int, guide, guide_state)
    elif guide_state == "bad":
        state["cipher"] = ""
        state["result"] = "Can't encrypt this message yet."
        state["result_ok"] = False
    elif guide_state == "ok":
        state["result"] = "Press Encrypt."
        state["result_ok"] = None
    return state


def handle_hybrid(form: dict, state: dict) -> dict:
    state = dict(state or blank_hybrid())
    state["history"] = list(state.get("history") or [])
    state["report"] = None
    action = form.get("action", "")
    _read_form(state, form)

    if action == "keygen":
        public, private = generate_keypair()
        state["public_key"] = public
        state["private_key"] = private
        state["shared_key"] = generate_shared_key()
        state["cipher"] = ""
        state["result"] = "New keys and a new shared key are ready."
        state["result_ok"] = None
        state["elapsed_ms"] = None
        return state

    if action == "keygen_for":
        public, private = generate_keypair()
        state["public_key"] = public
        state["private_key"] = private
        state["cipher"] = ""
        typed = state.get("shared_key", "").strip()
        if typed:
            state["result"] = "Public and private keys are ready for the shared key you typed."
        else:
            state["result"] = "Public and private keys are ready. Type your shared key."
        state["result_ok"] = None
        state["elapsed_ms"] = None
        return state

    if action == "example":
        state.update(example_keys())
        state["cipher"] = ""
        state["auto_ratchet"] = False
        state["result"] = "Example loaded. Press Round-trip to seal the message and open it again."
        state["result_ok"] = None
        state["elapsed_ms"] = None
        return state

    if action == "ratchet":
        return _ratchet(state)

    try:
        values = _hybrid_values(state)
    except HybridError as err:
        state["result"] = str(err)
        state["result_ok"] = False
        state["elapsed_ms"] = None
        _remember(state, f"{action or 'check'}  fail: {err}")
        return state

    try:
        if action == "decrypt":
            report = open_bundle(state["cipher"], **values)
        elif action == "roundtrip":
            report = run_experiment(message=state["message"], **values)
        elif action == "encrypt":
            sealing = {key: value for key, value in values.items() if key != "private_key"}
            report = seal_message(state["message"], **sealing)
        else:
            state["result"] = "Choose Encrypt, Decrypt, or Round-trip."
            state["result_ok"] = None
            return state
    except HybridError as err:
        state["result"] = str(err)
        state["result_ok"] = False
        state["elapsed_ms"] = None
        _remember(state, f"{action}  fail: {err}")
        return state

    state["report"] = _report_view(report)
    state["elapsed_ms"] = report.elapsed_ms
    if action != "decrypt":
        state["cipher"] = report.bundle_json
    state["result"] = f"{report.note} {report.elapsed_ms:.2f} ms."
    state["result_ok"] = report.matched
    _remember(state, f"{action}  {report.note}  {report.elapsed_ms:.2f} ms")
    if state.get("auto_ratchet") and report.matched:
        state["shared_key"] = ratchet_shared_key(state["shared_key"])
        state["result"] += " Shared key advanced."
    return state


def _parse_keys(p_text: str, q_text: str, e_text: str) -> tuple[tuple[int, int, int] | None, list[str]]:
    errors: list[str] = []
    values: dict[str, int] = {}
    for name, text in (("p", p_text), ("q", q_text), ("e", e_text)):
        value, error = _parse_int(text, name)
        if error:
            errors.append(error)
        else:
            assert value is not None
            values[name] = value
    if errors:
        return None, errors
    return (values["p"], values["q"], values["e"]), []


def _parse_int(text: str, name: str) -> tuple[int | None, str | None]:
    stripped = text.strip()
    if stripped == "":
        return None, f"{name} is required"
    try:
        return int(stripped, 10), None
    except ValueError:
        return None, f"{name} must be an integer"


def _apply_keys(state: dict, p: int, q: int, e: int) -> KeyStatus:
    keys = derive_keys(p, q, e)
    state["n"] = keys.n
    state["phi"] = keys.phi
    state["d"] = keys.d
    if keys.ok and keys.n is not None:
        state["status"] = (
            f"n = {keys.n}    private d = {keys.d}    φ(n) = {keys.phi}\n"
            f"Ready. A number from 0 to {keys.n - 1} can be encrypted."
        )
    else:
        state["status"] = (
            f"n = {_show(keys.n)}    private d = {_show(keys.d)}    φ(n) = {_show(keys.phi)}\n"
            f"{keys.status_line()}"
        )
    state["keys_ok"] = keys.ok
    state["issues"] = list(keys.issues)
    return keys


def _message_status(mode: str, plain: str, n: int | None) -> tuple[str, str, int | None]:
    if n is None:
        return "n is not available yet.", "bad", None
    if mode == "text":
        if plain == "":
            return f"Type some text. With n = {n}, only a very small message will fit.", "info", None
        value = int.from_bytes(plain.encode("utf-8"), "big") if plain else 0
        if value < n:
            return "This text fits.", "ok", value
        if value.bit_length() <= 80:
            return (
                f"This text is the number {value}, which is not smaller than n = {n}. "
                f"Switch to Number (0 to {n - 1}), or choose larger primes.",
                "bad",
                None,
            )
        return (
            f"This text does not fit in n = {n}. "
            "Words are stored as one number that must be smaller than n, and this is much larger. "
            f"Switch to Number (0 to {n - 1}), or use larger primes such as 251 and 257 for a short word.",
            "bad",
            None,
        )
    text = plain.strip()
    if text == "":
        return f"Enter a whole number from 0 to {n - 1}.", "info", None
    try:
        value = int(text, 10)
    except ValueError:
        return "Use digits only in Number mode, or switch to Text.", "bad", None
    if value < 0 or value >= n:
        return f"{value} does not fit. Use a number from 0 to {n - 1}.", "bad", None
    return f"{value} fits in n = {n}.", "ok", value


def _rsa_encrypt(state: dict, e: int, keys: KeyStatus, message: int | None, guide: str, guide_state: str) -> None:
    if keys.n is None or guide_state != "ok" or message is None:
        state["cipher"] = ""
        state["result"] = guide
        state["result_ok"] = False
        _remember(state, f"encrypt  fail: {guide}")
        return
    try:
        ciphertext = encrypt(message, e, keys.n)
    except CipherError as err:
        state["cipher"] = ""
        state["result"] = str(err)
        state["result_ok"] = False
        _remember(state, f"encrypt  fail: {err}")
        return
    state["cipher"] = str(ciphertext)
    sentence = f"Encrypted {_flat(state['message'])} → {ciphertext}."
    _finish_rsa(state, "encrypt", sentence, keys.ok, f"{_flat(state['message'])} -> {ciphertext}")


def _rsa_decrypt(state: dict, keys: KeyStatus) -> None:
    if keys.n is None or keys.d is None:
        state["result"] = "There is no private key d, so this cannot be opened."
        state["result_ok"] = False
        _remember(state, "decrypt  fail: no private exponent")
        return
    try:
        ciphertext = int(state["cipher"].strip(), 10)
        message = decrypt(ciphertext, keys.d, keys.n)
        recovered = decode_text(message) if state["mode"] == "text" else str(message)
    except (CipherError, ValueError) as err:
        text = str(err) if isinstance(err, CipherError) else "The ciphertext has to be a whole number."
        state["result"] = text
        state["result_ok"] = False
        _remember(state, f"decrypt  fail: {text}")
        return
    state["message"] = recovered
    sentence = f"Decrypted {ciphertext} → {_flat(recovered)}."
    _finish_rsa(state, "decrypt", sentence, keys.ok, f"{ciphertext} -> {_flat(recovered)}")


def _rsa_round_trip(
    state: dict,
    e: int,
    keys: KeyStatus,
    message: int | None,
    guide: str,
    guide_state: str,
) -> None:
    if keys.n is None or keys.d is None:
        state["result"] = "There is no private key d, so a round-trip cannot run."
        state["result_ok"] = False
        _remember(state, "round-trip  fail: no private exponent")
        return
    if guide_state != "ok" or message is None:
        state["cipher"] = ""
        state["result"] = guide
        state["result_ok"] = False
        _remember(state, f"round-trip  fail: {guide}")
        return
    try:
        ciphertext = encrypt(message, e, keys.n)
        recovered_int = decrypt(ciphertext, keys.d, keys.n)
        if state["mode"] == "text":
            recovered = decode_text(recovered_int)
            matched = recovered == state["message"]
        else:
            recovered = str(recovered_int)
            matched = recovered_int == message
    except CipherError as err:
        state["cipher"] = ""
        state["result"] = str(err)
        state["result_ok"] = False
        _remember(state, f"round-trip  fail: {err}")
        return
    state["cipher"] = str(ciphertext)
    if matched:
        sentence = f"Round-trip matched. {_flat(state['message'])} → {ciphertext} → {_flat(recovered)}."
    else:
        sentence = f"Round-trip did not match. It came back as {_flat(recovered)}."
    _finish_rsa(state, "round-trip", sentence, matched and keys.ok, f"{_flat(state['message'])} -> {ciphertext} -> {_flat(recovered)}")
    if matched and not keys.ok:
        state["result"] = f"{sentence} Keys are not valid: {'; '.join(keys.issues)}"
        state["result_ok"] = False


def _finish_rsa(state: dict, action: str, sentence: str, ok: bool, detail: str) -> None:
    if ok:
        state["result"] = sentence
        state["result_ok"] = True
        _remember(state, f"{action}  {detail}  ok")
        return
    issues = "; ".join(state.get("issues") or [])
    state["result"] = f"{sentence} Keys are not valid: {issues}" if issues else sentence
    state["result_ok"] = False
    _remember(state, f"{action}  {detail}  fail: {issues or sentence}")


def _hybrid_values(state: dict) -> dict:
    names = ("prime", "a", "b", "c", "d", "x1", "x2", "k")
    values = {
        "public_key": state.get("public_key", ""),
        "private_key": state.get("private_key", ""),
        "shared_key": state.get("shared_key", ""),
    }
    for name in names:
        value, error = _parse_int(state[name], name)
        if error or value is None:
            raise HybridError(error or f"{name} is required")
        values[name] = value
    return values


def _read_form(state: dict, form: dict) -> None:
    for key in (
        "public_key",
        "private_key",
        "shared_key",
        "prime",
        "a",
        "b",
        "c",
        "d",
        "x1",
        "x2",
        "k",
        "message",
        "cipher",
    ):
        state[key] = form.get(key, "")
    state["auto_ratchet"] = form.get("auto_ratchet") == "1"


def _ratchet(state: dict) -> dict:
    try:
        state["shared_key"] = ratchet_shared_key(state.get("shared_key", ""))
    except HybridError as err:
        state["result"] = str(err)
        state["result_ok"] = False
        _remember(state, f"ratchet  fail: {err}")
        return state
    state["result"] = "Shared key advanced. Bundles sealed with the previous key stay sealed."
    state["result_ok"] = True
    state["elapsed_ms"] = None
    _remember(state, "ratchet  shared key advanced")
    return state


def _report_view(report) -> dict:
    return {
        "start": f"{report.start[0]}, {report.start[1]}",
        "steps": [f"{left}, {right}" for left, right in report.steps],
        "steps_hidden": report.steps_hidden,
        "final_pair": f"{report.final_pair[0]}, {report.final_pair[1]}",
        "recovered_pair": f"{report.recovered_pair[0]}, {report.recovered_pair[1]}",
        "matched": report.matched,
        "note": report.note,
        "message": report.message,
        "recovered_text": report.recovered_text,
        "readable": report.readable,
        "opened": report.opened,
        "elapsed_ms": report.elapsed_ms,
        "seed_fp": report.seed_fp,
        "salt_fp": report.salt_fp,
        "psk_fp": report.psk_fp,
        "session_fp": report.session_fp,
        "nonce_hex": report.nonce_hex,
        "tag_hex": report.tag_hex,
        "braid_shown": list(report.braid_shown),
        "braid_hidden": report.braid_hidden,
        "block_before": " ".join(str(value) for value in report.block_before),
        "block_after": " ".join(str(value) for value in report.block_after),
        "iso_shown": list(report.iso_shown),
        "iso_hidden": report.iso_hidden,
        "iso_shift": report.iso_shift,
        "fold_before": " ".join(str(value) for value in report.fold_before),
        "fold_after": " ".join(str(value) for value in report.fold_after),
        "back_steps": [f"{left}, {right}" for left, right in report.back_steps],
        "back_hidden": report.back_hidden,
        "kem_preview": list(report.kem_preview),
        "mixed_preview": list(report.mixed_preview),
    }


_SYSTEM_LIMIT = 32
_SYSTEM: dict[str, dict] = {}
_SYSTEM_ORDER: list[str] = []


def blank_system() -> dict:
    return {
        "public_key": "",
        "private_key": "",
        "shared_key": "",
        "result": "Type a shared key, generate keys for it, save the keys, then encrypt or decrypt a file.",
        "result_ok": None,
    }


def recall_system(session) -> dict:
    sid = session.get("system_id")
    if isinstance(sid, str) and sid in _SYSTEM:
        return _SYSTEM[sid]
    return remember_system(session, blank_system())


def remember_system(session, state: dict) -> dict:
    sid = session.get("system_id")
    if not isinstance(sid, str):
        sid = secrets.token_hex(16)
        session["system_id"] = sid
    stored = {key: state.get(key, "") for key in ("public_key", "private_key", "shared_key", "result", "result_ok")}
    _SYSTEM[sid] = stored
    if sid in _SYSTEM_ORDER:
        _SYSTEM_ORDER.remove(sid)
    _SYSTEM_ORDER.append(sid)
    while len(_SYSTEM_ORDER) > _SYSTEM_LIMIT:
        _SYSTEM.pop(_SYSTEM_ORDER.pop(0), None)
    session.modified = True
    return stored


def handle_system(form: dict, files, state: dict) -> dict:
    state = dict(state or blank_system())
    state.pop("download", None)
    action = form.get("action", "")
    state["public_key"] = form.get("public_key", "")
    state["private_key"] = form.get("private_key", "")
    state["shared_key"] = form.get("shared_key", "")

    if action == "keygen_for":
        public, private = generate_keypair()
        state["public_key"] = public
        state["private_key"] = private
        typed = state.get("shared_key", "").strip()
        if typed:
            state["result"] = "Public and private keys are ready for the shared key you typed."
        else:
            state["result"] = "Public and private keys are ready. Type your shared key."
        state["result_ok"] = None
        return state

    if action == "save_keys":
        return _save_keys(state)

    if action == "encrypt":
        return _seal_upload(state, files)
    if action == "decrypt":
        return _open_upload(state, files)

    state["result"] = "Choose Encrypt file or Decrypt file."
    state["result_ok"] = None
    return state


def _save_keys(state: dict) -> dict:
    public = state.get("public_key", "").strip()
    private = state.get("private_key", "").strip()
    shared = state.get("shared_key", "").strip()
    if not public or not private or not shared:
        state["result"] = "Generate keys and type the shared key before saving."
        state["result_ok"] = False
        return state
    text = "\n".join(
        [
            "public_key",
            public,
            "",
            "private_key",
            private,
            "",
            "shared_key",
            shared,
            "",
        ]
    )
    state["download"] = (text.encode("utf-8"), "encrydecry-keys.txt", "text/plain")
    state["result"] = "Keys saved. Keep that file. The sealed file does not contain the private key or the shared key."
    state["result_ok"] = True
    return state


def _seal_upload(state: dict, files) -> dict:
    upload = files.get("plain_file") if files is not None else None
    if upload is None or not (upload.filename or "").strip():
        state["result"] = "Choose a file to encrypt."
        state["result_ok"] = False
        return state
    name = _download_name(upload.filename)
    try:
        sealed = seal_file(
            upload.read(),
            name,
            state["public_key"],
            state["shared_key"],
        )
    except HybridError as exc:
        state["result"] = str(exc)
        state["result_ok"] = False
        return state
    state["download"] = (sealed, name + ".ed")
    state["result"] = f"Sealed {name}."
    state["result_ok"] = True
    return state


def _open_upload(state: dict, files) -> dict:
    upload = files.get("sealed_file") if files is not None else None
    if upload is None or not (upload.filename or "").strip():
        state["result"] = "Choose a sealed file to decrypt."
        state["result_ok"] = False
        return state
    try:
        plain, name = open_file(upload.read(), state["private_key"], state["shared_key"])
    except HybridError as exc:
        state["result"] = str(exc)
        state["result_ok"] = False
        return state
    state["download"] = (plain, _download_name(name))
    state["result"] = f"Opened {state['download'][1]}."
    state["result_ok"] = True
    return state


def _download_name(name: str) -> str:
    base = Path(name or "").name.replace("\n", "").replace("\r", "").replace('"', "")
    if base in ("", ".", ".."):
        return "file"
    return base


def _remember(state: dict, line: str) -> None:
    history = list(state.get("history") or [])
    history.append(line)
    state["history"] = history[-HISTORY_LIMIT:]


def _show(value: int | None) -> str:
    return "—" if value is None else str(value)


def _flat(text: str) -> str:
    shown = " ".join(text.split())
    return shown if shown else '""'
