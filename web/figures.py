"""Draw the hybrid stages. Figures are built at page render so they stay out of the session cookie."""

from __future__ import annotations

import math

from encrydecry.hybrid import ISO_NODES

_STRAND = ("#e2a15a", "#9dcc8a", "#7eb6d6", "#e07a6a")
_PANEL = "#221e18"


def decorate(report: dict) -> dict:
    shown = dict(report)
    word = [int(item) for item in report.get("braid_shown") or []]
    path = [int(item) for item in report.get("iso_shown") or []]
    hidden = bool(report.get("iso_hidden"))
    shown["braid_svg"] = braid_svg(word)
    shown["unbraid_svg"] = braid_svg([-item for item in reversed(word)])
    shown["iso_svg"] = isogeny_svg(path, dashed_last=hidden)
    shown["iso_back_svg"] = isogeny_svg(list(reversed(path)), dashed_first=hidden)
    shown["fold_svg"] = fold_svg()
    shown["encrypt_bars"] = _bars(list(report.get("kem_preview") or []))
    shown["decrypt_bars"] = _bars(list(report.get("mixed_preview") or []))
    shown["tiles"], shown["tile_more"] = _tiles(report.get("message") or "")
    shown["recovered_tiles"], shown["recovered_more"] = _tiles(report.get("recovered_text") or "")
    return shown


def braid_svg(word: list[int]) -> str:
    strands = 4
    gap = 28
    top = 16
    rows = max(len(word), 1)
    height = top * 2 + rows * gap
    width = 116
    xs = [16, 40, 64, 88]
    colors = list(_STRAND)
    parts = [_svg(width, height)]
    y = top
    if not word:
        for slot in range(strands):
            parts.append(_line(xs[slot], top, xs[slot], height - top, colors[slot], over=False))
    else:
        for generator in word:
            index = abs(generator) - 1
            y2 = y + gap
            for slot in range(strands):
                if slot == index or slot == index + 1:
                    continue
                parts.append(_line(xs[slot], y, xs[slot], y2, colors[slot], over=False))
            if generator > 0:
                under, over = index + 1, index
            else:
                under, over = index, index + 1
            parts.append(_line(xs[under], y, xs[index if under != index else index + 1], y2, colors[under], over=False))
            parts.append(_line(xs[over], y, xs[index + 1 if over == index else index], y2, colors[over], over=True))
            colors[index], colors[index + 1] = colors[index + 1], colors[index]
            y = y2
    parts.append("</svg>")
    return "".join(parts)


def isogeny_svg(path: list[int], dashed_last: bool = False, dashed_first: bool = False) -> str:
    width = height = 180
    center = 90
    radius = 62
    spots = []
    for index in range(ISO_NODES):
        angle = -math.pi / 2 + index * 2 * math.pi / ISO_NODES
        spots.append((center + radius * math.cos(angle), center + radius * math.sin(angle)))
    parts = [_svg(width, height)]
    for step, (left, right) in enumerate(zip(path, path[1:])):
        x1, y1 = spots[left]
        x2, y2 = spots[right]
        skip = (dashed_last and step == len(path) - 2) or (dashed_first and step == 0)
        dash = ' stroke-dasharray="4 3"' if skip else ""
        parts.append(
            f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" '
            f'stroke="#e2a15a" stroke-width="2.4"{dash}/>'
        )
    highlight = set(path)
    for index, (x, y) in enumerate(spots):
        fill = "#e2a15a" if index in highlight else "#12100d"
        ink = "#161410" if index in highlight else "#f3ead8"
        parts.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="11" fill="{fill}" stroke="#b3a790"/>')
        parts.append(
            f'<text x="{x:.1f}" y="{y + 4:.1f}" text-anchor="middle" '
            f'font-size="11" font-family="Palatino, serif" fill="{ink}">{index}</text>'
        )
    parts.append("</svg>")
    return "".join(parts)


def fold_svg() -> str:
    """Three pockets. The numbers themselves are rendered as text beside this drawing."""
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 220 78" role="img">'
        '<path d="M10 58 C30 58 30 18 54 18 C78 18 78 58 102 58" fill="none" stroke="#e2a15a" stroke-width="2"/>'
        '<path d="M64 58 C84 58 84 18 108 18 C132 18 132 58 156 58" fill="none" stroke="#9dcc8a" stroke-width="2"/>'
        '<path d="M118 58 C138 58 138 18 162 18 C186 18 186 58 210 58" fill="none" stroke="#7eb6d6" stroke-width="2"/>'
        '<circle cx="54" cy="18" r="3.5" fill="#e2a15a"/>'
        '<circle cx="108" cy="18" r="3.5" fill="#9dcc8a"/>'
        '<circle cx="162" cy="18" r="3.5" fill="#7eb6d6"/>'
        "</svg>"
    )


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


def _svg(width: int, height: int) -> str:
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
        f'width="{width}" height="{height}" role="img">'
    )


def _line(x1: int, y1: int, x2: int, y2: int, color: str, over: bool) -> str:
    stroke = (
        f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" '
        f'stroke-width="2.6" stroke-linecap="round"/>'
    )
    if not over:
        return stroke
    halo = (
        f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{_PANEL}" '
        f'stroke-width="7" stroke-linecap="round"/>'
    )
    return halo + stroke
