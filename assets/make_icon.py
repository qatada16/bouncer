"""Renders assets/logo.svg's shapes with Pillow into bouncer.ico and logo PNGs (no SVG renderer needed)."""
from pathlib import Path
from PIL import Image, ImageDraw

HERE = Path(__file__).parent
BG, BRASS, ROPE = "#1D1916", "#D9A441", "#B3264A"


def draw(size: int) -> Image.Image:
    s = 16  # supersample for smooth edges
    k = size * s / 64
    img = Image.new("RGBA", (size * s, size * s), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    box = lambda x0, y0, x1, y1: [x0 * k, y0 * k, x1 * k, y1 * k]
    d.rounded_rectangle(box(0, 0, 64, 64), radius=15 * k, fill=BG)
    # rope: quadratic curve from (19.5,27) via (32,45) to (44.5,27)
    pts = []
    for i in range(41):
        t = i / 40
        x = (1 - t) ** 2 * 19.5 + 2 * (1 - t) * t * 32 + t ** 2 * 44.5
        y = (1 - t) ** 2 * 27 + 2 * (1 - t) * t * 45 + t ** 2 * 27
        pts.append((x * k, y * k))
    w = 5.5 * k
    d.line(pts, fill=ROPE, width=round(w), joint="curve")
    for x, y in (pts[0], pts[-1]):
        d.ellipse([x - w / 2, y - w / 2, x + w / 2, y + w / 2], fill=ROPE)
    for cx in (17, 47):
        d.ellipse(box(cx - 5, 14.5, cx + 5, 24.5), fill=BRASS)
        d.rounded_rectangle(box(cx - 3, 22, cx + 3, 47), radius=3 * k, fill=BRASS)
        d.rounded_rectangle(box(cx - 7.5, 46, cx + 7.5, 51.5), radius=2.75 * k, fill=BRASS)
    return img.resize((size, size), Image.LANCZOS)


if __name__ == "__main__":
    big = draw(256)
    big.save(HERE / "logo-256.png")
    draw(512).save(HERE / "logo-512.png")
    big.save(HERE / "bouncer.ico", sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
    assert (HERE / "bouncer.ico").stat().st_size > 1000
    print("icons written")
