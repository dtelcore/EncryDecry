"""Interactive screen for trying the method in example.md."""

from __future__ import annotations

from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, Header, Input, RadioButton, RadioSet, RichLog, Static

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


class RSAApp(App):
    """Enter p, q, and e, then encrypt, decrypt, or round-trip a message."""

    TITLE = "RSA experiment"
    CSS = """
    Screen {
        layout: vertical;
    }
    #body {
        height: 1fr;
        padding: 0 1;
    }
    .row {
        layout: horizontal;
        height: auto;
        margin-bottom: 1;
    }
    .row > Input {
        width: 1fr;
    }
    .row > Button {
        width: auto;
        min-width: 16;
    }
    .heading {
        text-style: bold;
        margin-top: 1;
    }
    #param-error {
        color: $error;
        height: auto;
    }
    #derived, #result {
        height: auto;
        margin-bottom: 1;
    }
    #mode {
        layout: horizontal;
        height: 1;
        width: auto;
        margin-bottom: 1;
    }
    #mode > RadioButton {
        width: auto;
        margin-right: 2;
    }
    Button {
        margin-right: 1;
    }
    #log {
        height: 1fr;
        border: round $accent;
    }
    """

    def __init__(self) -> None:
        super().__init__()
        self.mode = "integer"
        self.keys: KeyStatus | None = None
        self.trials: list[str] = []

    def compose(self) -> ComposeResult:
        yield Header()
        with Vertical(id="body"):
            yield Static("Parameters", classes="heading")
            with Horizontal(classes="row"):
                yield Input(placeholder="p", id="p", type="integer", compact=True)
                yield Input(placeholder="q", id="q", type="integer", compact=True)
                yield Input(placeholder="e", id="e", type="integer", compact=True)
                yield Button("Tiny example", id="preset", compact=True)
            yield Static("", id="param-error", markup=False)
            yield Static("Derived", classes="heading")
            yield Static("", id="derived", markup=False)
            yield Static("Message", classes="heading")
            yield RadioSet(
                RadioButton("Integer", id="mode-int", value=True),
                RadioButton("Text", id="mode-text"),
                id="mode",
                compact=True,
            )
            yield Input(placeholder="integer m", id="plain", compact=True)
            yield Input(
                placeholder="ciphertext c",
                id="cipher",
                type="integer",
                compact=True,
            )
            with Horizontal(classes="row"):
                yield Button("Encrypt", id="encrypt", variant="primary", compact=True)
                yield Button("Decrypt", id="decrypt", compact=True)
                yield Button("Round-trip", id="roundtrip", compact=True)
            yield Static("", id="result", markup=False)
            yield Static("Trials", classes="heading")
            yield RichLog(id="log", wrap=True, markup=False, min_width=20)

    def on_mount(self) -> None:
        self.sub_title = "c = m^e mod n    m = c^d mod n"
        self._show_derived(None)

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id in {"p", "q", "e"}:
            self._read_keys()

    def on_radio_set_changed(self, event: RadioSet.Changed) -> None:
        self.mode = "text" if event.pressed.id == "mode-text" else "integer"
        placeholder = "text" if self.mode == "text" else "integer m"
        self.query_one("#plain", Input).placeholder = placeholder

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
        self.query_one("#p", Input).value = "3"
        self.query_one("#q", Input).value = "11"
        self.query_one("#e", Input).value = "3"
        self.query_one("#mode-int", RadioButton).value = True
        self.mode = "integer"
        plain = self.query_one("#plain", Input)
        plain.placeholder = "integer m"
        plain.value = "5"
        self.query_one("#cipher", Input).value = ""
        self.query_one("#result", Static).update("")
        self._read_keys()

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

        self.query_one("#param-error", Static).update(" · ".join(errors))
        if errors:
            return None

        p, q, e = values["p"], values["q"], values["e"]
        keys = derive_keys(p, q, e)
        self.keys = keys
        self._show_derived(keys)
        return p, q, e, keys

    def _show_derived(self, keys: KeyStatus | None) -> None:
        if keys is None:
            text = f"n = {_MISSING}\nφ(n) = {_MISSING}\nd = {_MISSING}\nenter p, q, and e"
        else:
            text = (
                f"n = {_show(keys.n)}\n"
                f"φ(n) = {_show(keys.phi)}\n"
                f"d = {_show(keys.d)}\n"
                f"{keys.status_line()}"
            )
        self.query_one("#derived", Static).update(text)

    def _encrypt(self) -> None:
        parsed = self._read_keys()
        if parsed is None:
            self._record("encrypt  fail: invalid parameters")
            return
        p, q, e, keys = parsed
        plain = self.query_one("#plain", Input).value
        if keys.n is None:
            self._record(self._line("encrypt", p, q, e, "fail: no modulus"))
            return
        try:
            message = self._read_message(plain, keys.n)
            ciphertext = encrypt(message, e, keys.n)
        except CipherError as err:
            self._record(self._line("encrypt", p, q, e, f"fail: {err}"))
            return
        self.query_one("#cipher", Input).value = str(ciphertext)
        self._finish("encrypt", p, q, e, keys, f"{_flat(plain)} -> {ciphertext}")

    def _decrypt(self) -> None:
        parsed = self._read_keys()
        if parsed is None:
            self._record("decrypt  fail: invalid parameters")
            return
        p, q, e, keys = parsed
        if keys.n is None or keys.d is None:
            self._record(self._line("decrypt", p, q, e, "fail: no private exponent"))
            return
        cipher_text = self.query_one("#cipher", Input).value
        try:
            ciphertext = _parse_integer(cipher_text, "ciphertext")
            message = decrypt(ciphertext, keys.d, keys.n)
            recovered = decode_text(message) if self.mode == "text" else str(message)
        except CipherError as err:
            self._record(self._line("decrypt", p, q, e, f"fail: {err}"))
            return
        self.query_one("#plain", Input).value = recovered
        self._finish("decrypt", p, q, e, keys, f"{_flat(cipher_text)} -> {_flat(recovered)}")

    def _round_trip(self) -> None:
        parsed = self._read_keys()
        if parsed is None:
            self._record("round-trip  fail: invalid parameters")
            return
        p, q, e, keys = parsed
        plain = self.query_one("#plain", Input).value
        if keys.n is None or keys.d is None:
            self._record(self._line("round-trip", p, q, e, "fail: no private exponent"))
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
            self.query_one("#result", Static).update(str(err))
            self._record(self._line("round-trip", p, q, e, f"fail: {err}"))
            return

        self.query_one("#cipher", Input).value = str(ciphertext)
        outcome = "match" if match else f"mismatch: recovered {recovered}"
        self.query_one("#result", Static).update(f"round-trip {outcome}")
        status = "ok" if match and keys.ok else "fail"
        note = ""
        if match and not keys.ok:
            note = " " + "; ".join(keys.issues)
        elif not match:
            note = " mismatch"
        shown = f"{_flat(plain)} -> {ciphertext} -> {_flat(recovered)}  {status}{note}"
        self._record(self._line("round-trip", p, q, e, shown))

    def _read_message(self, plain: str, n: int) -> int:
        if self.mode == "text":
            return encode_text(plain, n)
        return _parse_integer(plain, "message")

    def _finish(
        self,
        action: str,
        p: int,
        q: int,
        e: int,
        keys: KeyStatus,
        shown: str,
    ) -> None:
        if keys.ok:
            self.query_one("#result", Static).update(shown)
            self._record(self._line(action, p, q, e, f"{shown}  ok"))
            return
        issues = "; ".join(keys.issues)
        self.query_one("#result", Static).update(issues)
        self._record(self._line(action, p, q, e, f"{shown}  fail: {issues}"))

    def _line(self, action: str, p: int, q: int, e: int, detail: str) -> str:
        return f"{action}  p={p} q={q} e={e}  {self.mode}  {detail}"

    def _record(self, line: str) -> None:
        self.trials.append(line)
        self.query_one("#log", RichLog).write(line)


def _show(value: int | None) -> str:
    return _MISSING if value is None else str(value)


def _parse_integer(text: str, label: str) -> int:
    stripped = text.strip()
    if stripped == "":
        raise CipherError(f"{label} is required")
    try:
        return int(stripped, 10)
    except ValueError:
        raise CipherError(f"{label} must be an integer") from None


def _flat(text: str) -> str:
    shown = " ".join(text.split())
    return shown if shown else '""'


def main() -> None:
    RSAApp().run()
