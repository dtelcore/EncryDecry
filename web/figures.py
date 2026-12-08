"""Draw the hybrid result bars. Figures are built at page render."""

from __future__ import annotations


def decorate(report: dict) -> dict:
    shown = dict(report)
    shown["encrypt_bars"] = _bars(list(report.get("kem_preview") or []))
    shown["tiles"], shown["tile_more"] = _tiles(report.get("message") or "")
    shown["recovered_tiles"], shown["recovered_more"] = _tiles(report.get("recovered_text") or "")
    return shown


def _tiles(text: str, limit: int = 64) -> tuple[list[str], int]:
    chars = list(text)
    if len(chars) <= limit:
        return chars, 0
    return chars[:limit], len(chars) - limit


def _bars(values: list[int]) -> list[dict]:
    peak = max([abs(value) for value in values] or [1])
    bars = []
    for value in values:
        height = 8 if value == 0 else max(14, round(abs(value) / peak * 100))
        bars.append({"height": height, "down": value < 0})
    return bars
