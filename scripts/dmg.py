#!/usr/bin/env python3
"""The macOS disk image's window: retail.app on the left, Applications on the
right, an arrow between them on a drawn background. Needs dmgbuild and
Pillow (release.yml installs them).

  dmg.py OUT.dmg FOLDER   FOLDER holds retail.app; the result is plain
                          (bundle.py --dmg puts the installer in front)
"""

import os
import sys
import tempfile

from PIL import Image, ImageDraw, ImageFont

W, H = 640, 400
APP, APPS = (170, 190), (470, 190)  # icon centres, in points
ICON = 112


def font(size):
    for path in ("/System/Library/Fonts/SFNS.ttf", "/System/Library/Fonts/Helvetica.ttc"):
        try:
            return ImageFont.truetype(path, size)
        except OSError:
            pass
    return ImageFont.load_default(size)


def background(path, scale):
    w, h = W * scale, H * scale
    img = Image.new("RGB", (w, h))
    d = ImageDraw.Draw(img)
    top, bottom = (250, 251, 253), (232, 236, 243)
    for y in range(h):
        t = y / (h - 1)
        d.line([(0, y), (w, y)], fill=tuple(round(a + (b - a) * t) for a, b in zip(top, bottom)))
    # The arrow, between the two icons
    gray = (150, 158, 172)
    y = APP[1] * scale
    x0, x1 = (APP[0] + ICON // 2 + 28) * scale, (APPS[0] - ICON // 2 - 28) * scale
    d.line([(x0, y), (x1 - 10 * scale, y)], fill=gray, width=4 * scale)
    d.polygon([(x1, y), (x1 - 16 * scale, y - 10 * scale), (x1 - 16 * scale, y + 10 * scale)], fill=gray)
    text = "Drag retail onto Applications"
    f = font(15 * scale)
    tw = d.textlength(text, font=f)
    d.text(((w - tw) / 2, (H - 72) * scale), text, font=f, fill=(110, 118, 132))
    img.save(path, dpi=(72 * scale, 72 * scale))


def main(argv):
    if len(argv) != 2:
        sys.exit(__doc__)
    out, folder = argv
    import dmgbuild

    with tempfile.TemporaryDirectory() as tmp:
        bg = os.path.join(tmp, "background.png")
        background(bg, 1)
        background(os.path.join(tmp, "background@2x.png"), 2)
        settings = {
            "format": "UDZO",
            "files": [os.path.join(folder, "retail.app")],
            "symlinks": {"Applications": "/Applications"},
            "icon": os.path.join(folder, "retail.app/Contents/Resources/retail.icns"),
            "background": bg,
            "window_rect": ((200, 160), (W, H)),
            "default_view": "icon-view",
            "show_status_bar": False,
            "show_tab_view": False,
            "show_toolbar": False,
            "show_pathbar": False,
            "show_sidebar": False,
            "icon_size": ICON,
            "text_size": 13,
            "icon_locations": {"retail.app": APP, "Applications": APPS},
            "hide_extensions": ["retail.app"],
        }
        dmgbuild.build_dmg(out, "retail", settings=settings)


if __name__ == "__main__":
    main(sys.argv[1:])
