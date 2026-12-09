#!/usr/bin/env python3
"""Generate the three unit-patch style service badges as static SVG files.

Run from the repository root:

    python3 tools/make_badges.py

Output: site/assets/img/badge-<slug>.svg

Edit BADGES below to rename or recolor a badge, then re-run. The output is
plain SVG with no scripts, no external references and no inline CSS, so it
works under the site's strict Content-Security-Policy.
"""
from __future__ import annotations

import math
from pathlib import Path

OUT_DIR = Path(__file__).resolve().parent.parent / "site" / "assets" / "img"

# name, slug, band colour, inner disc colour, edge colour
BADGES = [
    ("RED TEAM", "red-team", "#A3231A", "#7A160F", "#4F0E09"),
    ("BLUE TEAM", "blue-team", "#1D3B6E", "#122849", "#0A1830"),
    ("PURPLE TEAM", "purple-team", "#5B2A86", "#3F1B60", "#29103F"),
]

GOLD = "#F2A900"
GOLD_DARK = "#B97F00"
INK = "#13293D"
WHITE = "#FFFFFF"
TOP_TEXT = "PEOPLE · PROCESS · TECHNOLOGY"
BOTTOM_TEXT = "FULCRUM ASSURANCE"
FONT = "Bahnschrift, 'DIN Alternate', 'Arial Narrow', 'Helvetica Neue', Arial, sans-serif"

C = 160.0  # centre of the 320 x 320 viewBox


def pt(radius: float, deg: float) -> tuple[float, float]:
    """Point on a circle around the centre. SVG angles: 0 = right, 90 = down."""
    a = math.radians(deg)
    return C + radius * math.cos(a), C + radius * math.sin(a)


def f(v: float) -> str:
    return f"{v:.2f}".rstrip("0").rstrip(".")


def star_points(cx: float, cy: float, r_out: float, r_in: float) -> str:
    pts = []
    for i in range(10):
        r = r_out if i % 2 == 0 else r_in
        a = math.radians(-90 + i * 36)
        pts.append(f"{f(cx + r * math.cos(a))},{f(cy + r * math.sin(a))}")
    return " ".join(pts)


def laurel(start_deg: float, end_deg: float, radius: float) -> str:
    """One laurel sprig along an arc from start_deg to end_deg (increasing)."""
    parts = []
    x0, y0 = pt(radius, start_deg)
    x1, y1 = pt(radius, end_deg)
    parts.append(
        f'<path d="M{f(x0)} {f(y0)} A{f(radius)} {f(radius)} 0 0 1 {f(x1)} {f(y1)}" '
        f'fill="none" stroke="{GOLD}" stroke-width="2" stroke-linecap="round"/>'
    )
    pairs = 8
    for i in range(pairs):
        t = (i + 0.6) / (pairs + 0.4)
        deg = start_deg + t * (end_deg - start_deg)
        px, py = pt(radius, deg)
        tangent = math.degrees(math.atan2(math.cos(math.radians(deg)), -math.sin(math.radians(deg))))
        size = 1.0 - 0.3 * t
        for side in (-1, 1):
            # side = -1 leans outward, +1 leans inward
            angle = tangent - side * 38
            parts.append(
                f'<use href="#leaf" transform="translate({f(px)} {f(py)}) rotate({f(angle)}) '
                f'scale({f(size)})"/>'
            )
    # tip leaf
    tangent = math.degrees(math.atan2(math.cos(math.radians(end_deg)), -math.sin(math.radians(end_deg))))
    parts.append(
        f'<use href="#leaf" transform="translate({f(x1)} {f(y1)}) rotate({f(tangent)}) scale(0.7)"/>'
    )
    return "\n    ".join(parts)


def badge(name: str, band: str, inner: str, edge: str) -> str:
    r_top = 122.0
    r_bot = 136.0
    tx0, ty0 = pt(r_top, 150)
    tx1, ty1 = pt(r_top, 30)
    bx0, by0 = pt(r_bot, 170)
    bx1, by1 = pt(r_bot, 10)
    lx, ly = pt(129, 180)
    rx, ry = pt(129, 0)
    stitch_ring = 153

    left_sprig = laurel(108, 226, 84)

    title = f"{name.title()} emblem, Fulcrum Assurance"
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 320 320" width="320" height="320" role="img" aria-labelledby="t">
  <title id="t">{title}</title>
  <defs>
    <path id="arc-top" d="M{f(tx0)} {f(ty0)} A{f(r_top)} {f(r_top)} 0 1 1 {f(tx1)} {f(ty1)}"/>
    <path id="arc-bottom" d="M{f(bx0)} {f(by0)} A{f(r_bot)} {f(r_bot)} 0 0 0 {f(bx1)} {f(by1)}"/>
    <path id="leaf" d="M0 0 C5 -7 13 -7.5 21 0 C13 7.5 5 7 0 0 Z" fill="{GOLD}"/>
  </defs>
  <!-- merrowed edge and band -->
  <circle cx="160" cy="160" r="158" fill="{edge}"/>
  <circle cx="160" cy="160" r="{stitch_ring}" fill="none" stroke="{GOLD}" stroke-width="1.6" stroke-dasharray="3 2.4"/>
  <circle cx="160" cy="160" r="149" fill="{band}"/>
  <circle cx="160" cy="160" r="108" fill="none" stroke="{GOLD}" stroke-width="3"/>
  <circle cx="160" cy="160" r="106" fill="{inner}"/>
  <circle cx="160" cy="160" r="99" fill="none" stroke="{GOLD}" stroke-width="1" stroke-dasharray="2 2.5" opacity="0.7"/>
  <!-- band lettering -->
  <g font-family="{FONT}" font-weight="700" fill="{WHITE}" text-anchor="middle">
    <text font-size="14.5" letter-spacing="1.4"><textPath href="#arc-top" startOffset="50%">{TOP_TEXT}</textPath></text>
    <text font-size="17" letter-spacing="3.2"><textPath href="#arc-bottom" startOffset="50%">{BOTTOM_TEXT}</textPath></text>
  </g>
  <polygon points="{star_points(lx, ly, 7, 3)}" fill="{GOLD}"/>
  <polygon points="{star_points(rx, ry, 7, 3)}" fill="{GOLD}"/>
  <!-- laurel sprigs -->
  <g>
    {left_sprig}
  </g>
  <g transform="translate(320 0) scale(-1 1)">
    {left_sprig}
  </g>
  <!-- central star -->
  <polygon points="{star_points(160, 140, 50, 20)}" fill="{WHITE}"/>
  <polygon points="{star_points(160, 140, 50, 20)}" fill="none" stroke="{GOLD}" stroke-width="2" stroke-linejoin="round"/>
  <!-- name ribbon -->
  <polygon points="58,181 80,181 80,207 58,207 67,194" fill="{GOLD_DARK}"/>
  <polygon points="262,181 240,181 240,207 262,207 253,194" fill="{GOLD_DARK}"/>
  <rect x="70" y="173" width="180" height="28" fill="{GOLD}"/>
  <text x="160" y="193" font-family="{FONT}" font-weight="700" font-size="16" letter-spacing="2.2" fill="{INK}" text-anchor="middle">{name}</text>
</svg>
"""


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for name, slug, band, inner, edge in BADGES:
        path = OUT_DIR / f"badge-{slug}.svg"
        path.write_text(badge(name, band, inner, edge), encoding="utf-8")
        print(f"wrote {path}")


if __name__ == "__main__":
    main()
