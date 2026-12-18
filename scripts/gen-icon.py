#!/usr/bin/env python3 -I
"""Regenerates tresigma's original identity: tresigma/icon.png (48x48, cargo-3ds -> .smdh) and tresigma/src/ui/logo18.rgb
(18x18 RGB888 pre-composited on the header PANEL colour). Needs Pillow. Geometry and colours are our own:
a Catppuccin Mocha "base" rounded tile with a mauve->blue sigma glyph (no speech bubble, no ring, no Signal blue).
Usage: python3 -I scripts/gen-icon.py   (from the repo root)"""
from PIL import Image, ImageDraw
import os

BASE, PANEL, MAUVE, BLUE, SURF = (0x1e, 0x1e, 0x2e), (0x31, 0x32, 0x44), (0xcb, 0xa6, 0xf7), (0x89, 0xb4, 0xfa), (0x45, 0x47, 0x5a)
SS = 16  # supersampling

def render(n: int) -> Image.Image:
    k = n * SS / 48.0  # all geometry is authored on a 48x48 grid
    S = n * SS
    P = lambda *pts: [(x * k, y * k) for x, y in pts]
    # tile: rounded square with a 1.5px surface border
    tile = Image.new("L", (S, S), 0); d = ImageDraw.Draw(tile)
    d.rounded_rectangle((1 * k, 1 * k, 47 * k - 1, 47 * k - 1), radius=11 * k, fill=255)
    inner = Image.new("L", (S, S), 0); d = ImageDraw.Draw(inner)
    d.rounded_rectangle((2.5 * k, 2.5 * k, 45.5 * k - 1, 45.5 * k - 1), radius=9.5 * k, fill=255)
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    img.paste(Image.new("RGBA", (S, S), SURF + (255,)), mask=tile)
    img.paste(Image.new("RGBA", (S, S), BASE + (255,)), mask=inner)
    # sigma: one stroked polyline (top bar, upper diagonal, lower diagonal, bottom bar), round joins, vertical mauve->blue gradient
    g = Image.new("L", (S, S), 0); d = ImageDraw.Draw(g)
    w = max(2, round(5.6 * k))
    pts = P((34.5, 13), (14, 13), (25, 24), (14, 35), (34.5, 35))
    d.line(pts, fill=255, width=w, joint="curve")
    for x, y in pts[:1] + pts[-1:] + pts[1:-1]:  # round the ends and corners
        d.ellipse((x - w / 2, y - w / 2, x + w / 2, y + w / 2), fill=255)
    grad = Image.new("RGBA", (S, S))
    for y in range(S):
        t = min(max((y / k - 10) / 28, 0), 1)
        grad.paste(tuple(round(MAUVE[i] + (BLUE[i] - MAUVE[i]) * t) for i in range(3)) + (255,), (0, y, S, y + 1))
    img.paste(grad, mask=g)
    return img.resize((n, n), Image.LANCZOS)

here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tresigma")
render(48).save(os.path.join(here, "icon.png"), optimize=True)
big = render(18)
bg = Image.new("RGBA", (18, 18), PANEL + (255,)); bg.alpha_composite(big)
open(os.path.join(here, "src", "ui", "logo18.rgb"), "wb").write(bg.convert("RGB").tobytes())
render(256).save(os.environ.get("ICON_PREVIEW", os.devnull), format="PNG") if os.environ.get("ICON_PREVIEW") else None
