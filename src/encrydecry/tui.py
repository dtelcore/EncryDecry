"""Interactive screen for trying the method in docs/example.md."""

from __future__ import annotations

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, Footer, Header, Input, RadioButton, RadioSet, RichLog, Static

from encrydecry.cipher import (
    CipherError,
    KeyStatus,
    decode_text,
    decrypt,
    derive_keys,
    encode_text,
    encrypt,
)

_MISSING = "—"


class Hint:
    """What to tell the user about the current message."""

    def __init__(self, text: str, state: str) -> None:
        self.text = text
        self.state = state  # "info", "ok", or "bad"

    @property
    def bad(self) -> bool:
        return self.state == "bad"


class RSAApp(App):
    """Enter p, q, and e, then encrypt, decrypt, or round-trip a message."""

    TITLE = "RSA experiment"
    BINDINGS = [
        Binding("escape", "quit", "Quit", key_display="esc", priority=True),
        Binding("ctrl+c", "quit", "Quit", priority=True),
    ]
    CSS = """
    Screen { layout: vertical; }
    #body { height: 1fr; padding: 0 1; }
    .panel {
        border: round $primary-darken-2;
        height: auto;
        padding: 0 1;
        margin-bottom: 1;
    }
    #history-panel { height: 1fr; }
    .row { layout: horizontal; height: auto; }
    .field { width: 1fr; height: auto; margin-right: 1; }
    #preset-wrap { width: auto; height: auto; }
    .label { color: $text-muted; height: 1; }
    #mode {
        layout: horizontal;
        height: 1;
        width: auto;
        margin-bottom: 1;
    }
    #mode > RadioButton { width: auto; margin-right: 2; }
    #mode-help, #guide, #result { height: auto; }
    #guide { margin-top: 1; }
    #result { text-style: bold; margin-bottom: 1; }
    #result.-ok, #guide.-ok { color: $success; }
    #result.-bad, #guide.-bad, #param-error { color: $error; }
    .actions { layout: horizontal; height: auto; margin-top: 1; }
    .actions > Button { margin-right: 1; width: auto; min-width: 16; }
    #log { height: 1fr; }
    """

    def __init__(self) -> None:
        super().__init__()
        self.mode = "integer"
        self.keys: KeyStatus | None = None
        self.params_ok = False
        self.trials: list[str] = []
        self._quiet_plain = 0
        self._quiet_cipher = 0

    def compose(self) -> ComposeResult:
        yield Header()
        with Vertical(id="body"):
            with Vertical(id="keys-panel", classes="panel"):
                with Horizontal(classes="row"):
                    with Vertical(classes="field"):
                        yield Static("First prime  p", classes="label")
                        yield Input(placeholder="3", id="p", type="integer", compact=True)
                    with Vertical(classes="field"):
                        yield Static("Second prime  q", classes="label")
                        yield Input(placeholder="11", id="q", type="integer", compact=True)
                    with Vertical(classes="field"):
                        yield Static("Public exponent  e", classes="label")
                        yield Input(placeholder="3", id="e", type="integer", compact=True)
                    with Vertical(id="preset-wrap"):
                        yield Static(" ", classes="label")
                        yield Button("Tiny example", id="preset", compact=True)
                yield Static("", id="param-error", markup=False)
                yield Static("", id="derived", markup=False)

            with Vertical(id="message-panel", classes="panel"):
                yield RadioSet(
                    RadioButton("Number", id="mode-int", value=True),
                    RadioButton("Text", id="mode-text"),
                    id="mode",
                    compact=True,
                )
                yield Static("", id="mode-help", markup=False)
                yield Static("Your message", classes="label")
                yield Input(placeholder="a whole number, such as 5", id="plain", compact=True)
                yield Static("", id="guide", markup=False)
                with Horizontal(classes="actions"):
                    yield Button("Encrypt", id="encrypt", variant="primary", compact=True)
                    yield Button("Round-trip", id="roundtrip", compact=True)

            yield Static("", id="result", markup=False)

            with Vertical(id="cipher-panel", classes="panel"):
                yield Static("Ciphertext", classes="label")
                yield Input(
                    placeholder="appears here after Encrypt, or paste a number to open",
                    id="cipher",
                    type="integer",
                    compact=True,
                )
                with Horizontal(classes="actions"):
                    yield Button("Decrypt", id="decrypt", variant="primary", compact=True)

            with Vertical(id="history-panel", classes="panel"):
                yield RichLog(id="log", wrap=True, markup=False, min_width=20)
        yield Footer()

    def on_mount(self) -> None:
        self.sub_title = "c = m^e mod n     m = c^d mod n"
        self.query_one("#keys-panel").border_title = "Keys"
        self.query_one("#message-panel").border_title = "Message"
        self.query_one("#cipher-panel").border_title = "Open a ciphertext"
        self.query_one("#history-panel").border_title = "History"
        self._show_mode_help()
        self._show_derived(None)
        self._refresh_guide()
        self._set_result("Press Tiny example, or type two primes and a public exponent.", ok=None)
        self._sync_buttons()

    def on_input_changed(self, event: Input.Changed) -> None:
        field = event.input.id
        if field in {"p", "q", "e"}:
            self._read_keys()
            return
        if field == "plain":
            if self._quiet_plain:
                self._quiet_plain -= 1
                self._refresh_guide()
                self._sync_buttons()
                return
            self._on_plain_edited()
            return
        if field == "cipher":
            if self._quiet_cipher:
                self._quiet_cipher -= 1
                self._sync_buttons()
                return
            self._on_cipher_edited()

    def on_radio_set_changed(self, event: RadioSet.Changed) -> None:
        self.mode = "text" if event.pressed.id == "mode-text" else "integer"
        plain = self.query_one("#plain", Input)
        if self.mode == "text":
            plain.placeholder = "words, such as hi"
        else:
            plain.placeholder = "a whole number, such as 5"
        self._show_mode_help()
        self._on_plain_edited()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        button_id = event.button.id
        if button_id == "preset":
            self._load_example()
        elif button_id == "encrypt":
            self._encrypt()
        elif button_id == "decrypt":
            self._decrypt()
        elif button_id == "roundtrip":
            self._round_trip()

    def _load_example(self) -> None:
        self._assign("p", "3")
        self._assign("q", "11")
        self._assign("e", "3")
        self.query_one("#mode-int", RadioButton).value = True
        self.mode = "integer"
        plain = self.query_one("#plain", Input)
        plain.placeholder = "a whole number, such as 5"
        self._show_mode_help()
        self._assign("plain", "5", quiet=True)
        self._assign("cipher", "", quiet=True)
        self._read_keys()
        self._set_result("Tiny example loaded. Press Encrypt. 5 should become 26.", ok=None)

    def _read_keys(self) -> tuple[int, int, int, KeyStatus] | None:
        """Parse p, q, and e. Invalid fields keep the last derived values."""
        errors: list[str] = []
        values: dict[str, int] = {}
        for name in ("p", "q", "e"):
            widget = self.query_one(f"#{name}", Input)
            text = widget.value.strip()
            if text == "":
                errors.append(f"{name} is required")
                widget.add_class("-invalid")
                continue
            try:
                values[name] = int(text, 10)
            except ValueError:
                errors.append(f"{name} must be an integer")
                widget.add_class("-invalid")
                continue
            widget.remove_class("-invalid")

        self.params_ok = not errors
        self.query_one("#param-error", Static).update(" · ".join(errors))
        if errors:
            self._refresh_guide()
            self._sync_buttons()
            return None

        p, q, e = values["p"], values["q"], values["e"]
        keys = derive_keys(p, q, e)
        self.keys = keys
        self._show_derived(keys)
        self._refresh_guide()
        self._sync_buttons()
        return p, q, e, keys

    def _show_derived(self, keys: KeyStatus | None) -> None:
        if keys is None:
            text = (
                f"n = {_MISSING}    private d = {_MISSING}    φ(n) = {_MISSING}\n"
                "Enter two different primes and a public exponent."
            )
        elif keys.ok and keys.n is not None:
            text = (
                f"n = {keys.n}    private d = {keys.d}    φ(n) = {keys.phi}\n"
                f"Ready. A number from 0 to {keys.n - 1} can be encrypted."
            )
        else:
            text = (
                f"n = {_show(keys.n)}    private d = {_show(keys.d)}    φ(n) = {_show(keys.phi)}\n"
                f"{keys.status_line()}"
            )
        self.query_one("#derived", Static).update(text)

    def _show_mode_help(self) -> None:
        if self.mode == "text":
            help_text = "Text is stored as one number. The whole message has to be smaller than n."
        else:
            help_text = "Number mode encrypts one whole number. It has to be smaller than n."
        self.query_one("#mode-help", Static).update(help_text)

    def _on_plain_edited(self) -> None:
        hint = self._refresh_guide()
        if hint.bad:
            self._assign("cipher", "", quiet=True)
            self._set_result("Can't encrypt this message yet.", ok=False)
        elif hint.state == "ok":
            self._set_result("Press Encrypt.", ok=None)
        else:
            self._set_result(hint.text, ok=None)
        self._sync_buttons()

    def _on_cipher_edited(self) -> None:
        self._sync_buttons()
        text = self.query_one("#cipher", Input).value.strip()
        if text:
            self._set_result("Press Decrypt to open this ciphertext.", ok=None)

    def _encrypt(self) -> None:
        parsed = self._read_keys()
        if parsed is None:
            self._fail("encrypt", "Fill in p, q, and e first.")
            return
        p, q, e, keys = parsed
        plain = self.query_one("#plain", Input).value
        hint = message_hint(self.mode, plain, keys.n, True)
        if keys.n is None:
            self._fail("encrypt", "n is not available yet.", p, q, e)
            return
        if hint.state != "ok":
            self._fail("encrypt", hint.text, p, q, e, clear_cipher=True)
            return
        try:
            message = self._read_message(plain, keys.n)
            ciphertext = encrypt(message, e, keys.n)
        except CipherError as err:
            self._fail("encrypt", hint.text or str(err), p, q, e, clear_cipher=True)
            return
        self._assign("cipher", str(ciphertext), quiet=True)
        shown = f"{_flat(plain)} -> {ciphertext}"
        self._succeed("encrypt", p, q, e, keys, shown, f"Encrypted {_flat(plain)} → {ciphertext}.")

    def _decrypt(self) -> None:
        parsed = self._read_keys()
        if parsed is None:
            self._fail("decrypt", "Fill in p, q, and e first.")
            return
        p, q, e, keys = parsed
        if keys.n is None or keys.d is None:
            self._fail("decrypt", "There is no private key d, so this cannot be opened.", p, q, e)
            return
        cipher_text = self.query_one("#cipher", Input).value
        try:
            ciphertext = _parse_integer(cipher_text, "ciphertext")
            if ciphertext < 0 or ciphertext >= keys.n:
                raise CipherError(
                    f"{ciphertext} is not a ciphertext for n = {keys.n}. "
                    f"Use a number from 0 to {keys.n - 1}."
                )
            message = decrypt(ciphertext, keys.d, keys.n)
            recovered = decode_text(message) if self.mode == "text" else str(message)
        except CipherError as err:
            self._fail("decrypt", str(err), p, q, e)
            return
        self._assign("plain", recovered, quiet=True)
        shown = f"{_flat(cipher_text)} -> {_flat(recovered)}"
        self._succeed("decrypt", p, q, e, keys, shown, f"Decrypted {ciphertext} → {_flat(recovered)}.")

    def _round_trip(self) -> None:
        parsed = self._read_keys()
        if parsed is None:
            self._fail("round-trip", "Fill in p, q, and e first.")
            return
        p, q, e, keys = parsed
        plain = self.query_one("#plain", Input).value
        hint = message_hint(self.mode, plain, keys.n, True)
        if keys.n is None or keys.d is None:
            self._fail("round-trip", "There is no private key d, so a round-trip cannot run.", p, q, e)
            return
        if hint.state != "ok":
            self._fail("round-trip", hint.text, p, q, e, clear_cipher=True)
            return
        try:
            message = self._read_message(plain, keys.n)
            ciphertext = encrypt(message, e, keys.n)
            recovered_int = decrypt(ciphertext, keys.d, keys.n)
            if self.mode == "text":
                recovered = decode_text(recovered_int)
                match = recovered == plain
            else:
                recovered = str(recovered_int)
                match = recovered_int == message
        except CipherError as err:
            self._fail("round-trip", hint.text or str(err), p, q, e, clear_cipher=True)
            return

        self._assign("cipher", str(ciphertext), quiet=True)
        if match:
            sentence = f"Round-trip matched. {_flat(plain)} → {ciphertext} → {_flat(recovered)}."
        else:
            sentence = f"Round-trip did not match. It came back as {_flat(recovered)}."
        status = "ok" if match and keys.ok else "fail"
        note = ""
        if match and not keys.ok:
            note = " " + "; ".join(keys.issues)
        elif not match:
            note = " mismatch"
        self._set_result(sentence, ok=match and keys.ok)
        if not keys.ok and match:
            self._set_result(f"{sentence} Keys are not valid: {'; '.join(keys.issues)}", ok=False)
        self._record(self._line("round-trip", p, q, e, f"{_flat(plain)} -> {ciphertext} -> {_flat(recovered)}  {status}{note}"))

    def _refresh_guide(self) -> Hint:
        n = self.keys.n if self.params_ok and self.keys is not None else None
        plain = self.query_one("#plain", Input).value
        hint = message_hint(self.mode, plain, n, self.params_ok)
        guide = self.query_one("#guide", Static)
        guide.update(hint.text)
        guide.set_class(hint.state == "ok", "-ok")
        guide.set_class(hint.bad, "-bad")
        return hint

    def _sync_buttons(self) -> None:
        hint = message_hint(
            self.mode,
            self.query_one("#plain", Input).value,
            self.keys.n if self.params_ok and self.keys is not None else None,
            self.params_ok,
        )
        can_encrypt = hint.state == "ok" and self.params_ok and self.keys is not None and self.keys.n is not None
        has_private = can_encrypt and self.keys is not None and self.keys.d is not None
        self.query_one("#encrypt", Button).disabled = not can_encrypt
        self.query_one("#roundtrip", Button).disabled = not has_private
        self.query_one("#decrypt", Button).disabled = not self._cipher_ready()

    def _cipher_ready(self) -> bool:
        if not self.params_ok or self.keys is None or self.keys.n is None or self.keys.d is None:
            return False
        text = self.query_one("#cipher", Input).value.strip()
        if text == "":
            return False
        try:
            value = int(text, 10)
        except ValueError:
            return False
        return 0 <= value < self.keys.n

    def _read_message(self, plain: str, n: int) -> int:
        if self.mode == "text":
            return encode_text(plain, n)
        return _parse_integer(plain, "message")

    def _succeed(
        self,
        action: str,
        p: int,
        q: int,
        e: int,
        keys: KeyStatus,
        shown: str,
        sentence: str,
    ) -> None:
        if keys.ok:
            self._set_result(sentence, ok=True)
            self._record(self._line(action, p, q, e, f"{shown}  ok"))
        else:
            issues = "; ".join(keys.issues)
            self._set_result(f"{sentence} Keys are not valid: {issues}", ok=False)
            self._record(self._line(action, p, q, e, f"{shown}  fail: {issues}"))
        self._refresh_guide()
        self._sync_buttons()

    def _fail(
        self,
        action: str,
        message: str,
        p: int | None = None,
        q: int | None = None,
        e: int | None = None,
        *,
        clear_cipher: bool = False,
    ) -> None:
        if clear_cipher:
            self._assign("cipher", "", quiet=True)
        self._set_result(message, ok=False)
        if p is None:
            self._record(f"{action}  fail: {message}")
        else:
            self._record(self._line(action, p, q or 0, e or 0, f"fail: {message}"))
        self._sync_buttons()

    def _set_result(self, text: str, *, ok: bool | None) -> None:
        widget = self.query_one("#result", Static)
        widget.update(text)
        widget.set_class(ok is True, "-ok")
        widget.set_class(ok is False, "-bad")

    def _assign(self, input_id: str, value: str, *, quiet: bool = False) -> None:
        widget = self.query_one(f"#{input_id}", Input)
        if widget.value == value:
            return
        if quiet and input_id == "plain":
            self._quiet_plain += 1
        elif quiet and input_id == "cipher":
            self._quiet_cipher += 1
        widget.value = value

    def _line(self, action: str, p: int, q: int, e: int, detail: str) -> str:
        return f"{action}  p={p} q={q} e={e}  {self.mode}  {detail}"

    def _record(self, line: str) -> None:
        self.trials.append(line)
        self.query_one("#log", RichLog).write(line)


def message_hint(mode: str, plain: str, n: int | None, params_ok: bool) -> Hint:
    """Explain whether the current message can be encrypted."""
    if not params_ok or n is None:
        return Hint("Fill in p, q, and e above before encrypting.", "info")
    if mode == "text":
        return _text_hint(plain, n)
    return _number_hint(plain, n)


def _number_hint(plain: str, n: int) -> Hint:
    text = plain.strip()
    if text == "":
        return Hint(f"Enter a whole number from 0 to {n - 1}.", "info")
    try:
        value = int(text, 10)
    except ValueError:
        return Hint("Use digits only in Number mode, or switch to Text.", "bad")
    if value < 0 or value >= n:
        return Hint(f"{value} does not fit. Use a number from 0 to {n - 1}.", "bad")
    return Hint(f"{value} fits in n = {n}.", "ok")


def _text_hint(plain: str, n: int) -> Hint:
    if plain == "":
        return Hint(
            f"Type some text. With n = {n}, only a very small message will fit.",
            "info",
        )
    raw = plain.encode("utf-8")
    value = int.from_bytes(raw, "big") if raw else 0
    if value < n:
        return Hint("This text fits. Encrypt will write a ciphertext below.", "ok")
    if value.bit_length() <= 80:
        return Hint(
            f"This text is the number {value}, which is not smaller than n = {n}. "
            f"Switch to Number (0 to {n - 1}), or choose larger primes.",
            "bad",
        )
    return Hint(
        f"This text does not fit in n = {n}. "
        f"Words are stored as one number that must be smaller than n, and this is much larger. "
        f"Switch to Number (0 to {n - 1}), or use larger primes such as 251 and 257 for a short word.",
        "bad",
    )


def _show(value: int | None) -> str:
    return _MISSING if value is None else str(value)


def _parse_integer(text: str, label: str) -> int:
    stripped = text.strip()
    if stripped == "":
        raise CipherError(f"Enter a {label} first.")
    try:
        return int(stripped, 10)
    except ValueError:
        raise CipherError(f"The {label} has to be a whole number.") from None


def _flat(text: str) -> str:
    shown = " ".join(text.split())
    return shown if shown else '""'


def main() -> None:
    RSAApp().run()
