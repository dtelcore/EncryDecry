"""Headless checks for the tiny example on the Textual screen."""

import asyncio

from textual.widgets import Input, Static

from encrydecry.tui import RSAApp


def test_tiny_example_encrypt_decrypt_and_round_trip():
    app = RSAApp()

    async def drive() -> None:
        async with app.run_test(size=(80, 32)) as pilot:
            await pilot.pause()
            await _click(pilot, "#preset")
            derived = str(app.query_one("#derived", Static).content)
            assert "n = 33" in derived
            assert "φ(n) = 20" in derived
            assert "d = 7" in derived

            await _click(pilot, "#encrypt")
            assert app.query_one("#cipher", Input).value == "26"
            assert any(line.endswith("ok") and "5 -> 26" in line for line in app.trials)

            app.query_one("#plain", Input).value = "1"
            await pilot.pause()
            await _click(pilot, "#decrypt")
            assert app.query_one("#plain", Input).value == "5"

            app.query_one("#plain", Input).value = "5"
            await pilot.pause()
            await _click(pilot, "#roundtrip")
            result = str(app.query_one("#result", Static).content)
            assert result == "round-trip match"
            assert any("5 -> 26 -> 5" in line and line.endswith("ok") for line in app.trials)

            app.query_one("#p", Input).value = ""
            await pilot.pause()
            assert "n = 33" in str(app.query_one("#derived", Static).content)
            assert "p is required" in str(app.query_one("#param-error", Static).content)

    asyncio.run(drive())


def test_text_mode_round_trip():
    app = RSAApp()

    async def drive() -> None:
        async with app.run_test(size=(80, 32)) as pilot:
            await pilot.pause()
            app.query_one("#p", Input).value = "251"
            app.query_one("#q", Input).value = "257"
            app.query_one("#e", Input).value = "3"
            await pilot.pause()
            await _click(pilot, "#mode-text")
            assert app.mode == "text"
            app.query_one("#plain", Input).value = "hi"
            await pilot.pause()
            await _click(pilot, "#roundtrip")
            assert str(app.query_one("#result", Static).content) == "round-trip match"
            assert app.query_one("#plain", Input).value == "hi"

    asyncio.run(drive())


async def _click(pilot, selector: str) -> None:
    widget = pilot.app.query_one(selector)
    offset = (max(widget.size.width // 2, 1), max(widget.size.height // 2, 0))
    assert await pilot.click(selector, offset=offset)
    await pilot.pause()
