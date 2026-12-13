"""Minimal SVG drawing helpers for clean, textbook-style UML diagrams."""
import html
import os
import subprocess

CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
INK = "#1F2933"
LINE = "#2B3440"
MUTED = "#5B6573"
TITLE = "#1E3A5F"
WHITE = "#FFFFFF"
SOFT = "#F3F5F8"
SOFT2 = "#E3E8EF"
FONT = "Arial, Helvetica, sans-serif"


class Box:
    def __init__(self, x, y, w, h):
        self.x, self.y, self.w, self.h = x, y, w, h

    @property
    def cx(self): return self.x + self.w / 2

    @property
    def cy(self): return self.y + self.h / 2

    def l(self, f=0.5): return (self.x, self.y + self.h * f)
    def r(self, f=0.5): return (self.x + self.w, self.y + self.h * f)
    def t(self, f=0.5): return (self.x + self.w * f, self.y)
    def b(self, f=0.5): return (self.x + self.w * f, self.y + self.h)


MARKERS = f"""
<marker id="open" viewBox="0 0 14 12" refX="13" refY="6" markerWidth="14" markerHeight="12" markerUnits="userSpaceOnUse" orient="auto"><path d="M1,1 L13,6 L1,11" fill="none" stroke="{LINE}" stroke-width="1.5"/></marker>
<marker id="filled" viewBox="0 0 14 12" refX="14" refY="6" markerWidth="14" markerHeight="12" markerUnits="userSpaceOnUse" orient="auto"><path d="M0,0 L14,6 L0,12 z" fill="{LINE}"/></marker>
<marker id="hollow" viewBox="0 0 18 18" refX="17" refY="9" markerWidth="18" markerHeight="18" markerUnits="userSpaceOnUse" orient="auto"><path d="M1,1 L17,9 L1,17 z" fill="{WHITE}" stroke="{LINE}" stroke-width="1.4"/></marker>
<marker id="diamond" viewBox="0 0 20 14" refX="19" refY="7" markerWidth="20" markerHeight="14" markerUnits="userSpaceOnUse" orient="auto"><path d="M1,7 L10,1 L19,7 L10,13 z" fill="{LINE}" stroke="{LINE}" stroke-width="1.2"/></marker>
<marker id="odiamond" viewBox="0 0 20 14" refX="19" refY="7" markerWidth="20" markerHeight="14" markerUnits="userSpaceOnUse" orient="auto"><path d="M1,7 L10,1 L19,7 L10,13 z" fill="{WHITE}" stroke="{LINE}" stroke-width="1.4"/></marker>
"""


class Diagram:
    def __init__(self, w, h, title):
        self.w, self.h, self.o = w, h, []
        self.text(w / 2, 44, title, 26, bold=True, color=TITLE)

    # ---- primitives
    def rect(self, x, y, w, h, fill=WHITE, stroke=LINE, sw=1.4, rx=0, dash=None):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        self.o.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{d}/>')
        return Box(x, y, w, h)

    def poly(self, pts, fill=WHITE, stroke=LINE, sw=1.4):
        p = " ".join(f"{x},{y}" for x, y in pts)
        self.o.append(f'<polygon points="{p}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}" stroke-linejoin="round"/>')

    def circle(self, cx, cy, r, fill=WHITE, stroke=LINE, sw=1.4):
        self.o.append(f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"/>')

    def ellipse(self, cx, cy, rx, ry, fill=WHITE, stroke=LINE, sw=1.4):
        self.o.append(f'<ellipse cx="{cx}" cy="{cy}" rx="{rx}" ry="{ry}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"/>')

    def path(self, d, fill="none", stroke=LINE, sw=1.4, dash=None, end=None):
        extra = (f' stroke-dasharray="{dash}"' if dash else "") + (f' marker-end="url(#{end})"' if end else "")
        self.o.append(f'<path d="{d}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{extra}/>')

    def line(self, pts, dash=False, end=None, sw=1.4, color=LINE):
        d = "M" + " L".join(f"{x},{y}" for x, y in pts)
        self.path(d, stroke=color, sw=sw, dash="7 5" if dash else None, end=end)

    def text(self, x, y, t, size=14, anchor="middle", bold=False, italic=False, color=INK, rotate=None, halo=False):
        lines = str(t).split("\n")
        y0 = y - (len(lines) - 1) * size * 0.62
        tr = f' transform="rotate({rotate} {x} {y})"' if rotate is not None else ""
        if halo:
            tr += ' stroke="#fff" stroke-width="5" paint-order="stroke" stroke-linejoin="round"'
        for i, ln in enumerate(lines):
            self.o.append(
                f'<text x="{x}" y="{y0 + i * size * 1.24:.1f}" font-size="{size}" text-anchor="{anchor}" fill="{color}"'
                f' font-weight="{"bold" if bold else "normal"}" font-style="{"italic" if italic else "normal"}"'
                f' dominant-baseline="middle"{tr}>{html.escape(ln)}</text>')

    # ---- output
    def svg(self):
        return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.w}" height="{self.h}" viewBox="0 0 {self.w} {self.h}" font-family="{FONT}">'
                f'<defs>{MARKERS}</defs><rect width="{self.w}" height="{self.h}" fill="#fff"/>' + "\n".join(self.o) + "</svg>")

    def save(self, src_dir, png_path, scale=2.4):
        name = os.path.splitext(os.path.basename(png_path))[0]
        page = os.path.join(src_dir, name + ".html")
        with open(page, "w") as f:
            f.write(f'<!doctype html><html><head><meta charset="utf-8"><title>{name}</title>'
                    f'<style>html,body{{margin:0;background:#fff}}svg{{display:block}}</style></head><body>{self.svg()}</body></html>')
        subprocess.run([CHROME, "--headless=new", "--disable-gpu", "--hide-scrollbars", f"--force-device-scale-factor={scale}",
                        f"--window-size={self.w},{self.h}", f"--screenshot={png_path}", "file://" + page],
                       capture_output=True, check=True)
        print("wrote", png_path)


# ---- UML shapes
def klass(d, x, y, w, name, attrs=None, ops=None, stereo=None, abstract=False):
    lh = 20
    hh = 52 if stereo else 36
    ah = 0 if attrs is None else (len(attrs) * lh + 12 if attrs else 12)
    oh = 0 if ops is None else (len(ops) * lh + 12 if ops else 12)
    h = hh + ah + oh
    d.rect(x, y, w, h)
    d.rect(x, y, w, hh, fill=SOFT)
    if stereo:
        d.text(x + w / 2, y + 17, f"«{stereo}»", 12, color=MUTED)
        d.text(x + w / 2, y + 36, name, 15, bold=True, italic=abstract)
    else:
        d.text(x + w / 2, y + hh / 2, name, 15, bold=True, italic=abstract)
    cy = y + hh
    for comp in (attrs, ops):
        if comp is None:
            continue
        d.line([(x, cy), (x + w, cy)])
        for i, a in enumerate(comp):
            d.text(x + 10, cy + 16 + i * lh, a, 13, anchor="start")
        cy += (len(comp) * lh + 12) if comp else 12
    return Box(x, y, w, h)


def actor(d, cx, top, name):
    d.circle(cx, top + 11, 11)
    d.line([(cx, top + 22), (cx, top + 52)])
    d.line([(cx - 20, top + 33), (cx + 20, top + 33)])
    d.line([(cx, top + 52), (cx - 17, top + 78)])
    d.line([(cx, top + 52), (cx + 17, top + 78)])
    d.text(cx, top + 98, name, 14, bold=True)
    return Box(cx - 20, top, 40, 78)


def usecase(d, cx, cy, rx, ry, label):
    d.ellipse(cx, cy, rx, ry)
    d.text(cx, cy, label, 14)
    return Box(cx - rx, cy - ry, 2 * rx, 2 * ry)


def action(d, cx, cy, w, h, label, size=14):
    d.rect(cx - w / 2, cy - h / 2, w, h, rx=16)
    d.text(cx, cy, label, size)
    return Box(cx - w / 2, cy - h / 2, w, h)


def decision(d, cx, cy, s=22):
    d.poly([(cx, cy - s), (cx + s, cy), (cx, cy + s), (cx - s, cy)])
    return Box(cx - s, cy - s, 2 * s, 2 * s)


def initial(d, cx, cy):
    d.circle(cx, cy, 11, fill=LINE)


def final(d, cx, cy):
    d.circle(cx, cy, 13)
    d.circle(cx, cy, 8, fill=LINE, stroke=LINE)


def flow_final(d, cx, cy):
    d.circle(cx, cy, 12)
    k = 8
    d.line([(cx - k, cy - k), (cx + k, cy + k)])
    d.line([(cx - k, cy + k), (cx + k, cy - k)])


def component_icon(d, x, y):
    d.rect(x, y, 18, 22, sw=1.2)
    d.rect(x - 5, y + 4, 10, 5, sw=1.2)
    d.rect(x - 5, y + 13, 10, 5, sw=1.2)


def db_icon(d, x, y):
    d.path(f"M{x},{y + 4} v14 a9,4 0 0 0 18,0 v-14", fill=WHITE, sw=1.2)
    d.ellipse(x + 9, y + 4, 9, 4, sw=1.2)


def component(d, x, y, w, h, name, stereo="component", fill=WHITE, icon="component", name_y=None):
    d.rect(x, y, w, h, fill=fill)
    (db_icon if icon == "db" else component_icon)(d, x + w - 30, y + 10)
    ny = name_y if name_y is not None else y + h / 2 + 9
    d.text(x + w / 2, ny - 20, f"«{stereo}»", 12, color=MUTED)
    d.text(x + w / 2, ny, name, 15, bold=True)
    return Box(x, y, w, h)


def assembly(d, xa, xb, y, provider, label):
    """Ball-and-socket connector between a component edge at xa (left) and xb (right)."""
    mid = (xa + xb) / 2
    if provider == "left":
        d.line([(xa, y), (mid - 8, y)])
        d.circle(mid, y, 8)
        d.path(f"M{mid + 4},{y - 13} A13,13 0 0 1 {mid + 4},{y + 13}")
        d.line([(mid + 17, y), (xb, y)])
    else:
        d.line([(xb, y), (mid + 8, y)])
        d.circle(mid, y, 8)
        d.path(f"M{mid - 4},{y - 13} A13,13 0 0 0 {mid - 4},{y + 13}")
        d.line([(mid - 17, y), (xa, y)])
    d.text(mid, y - 26, label, 12, color=MUTED)


def node(d, x, y, w, h, name, stereo=None, depth=16, fill=SOFT, side=SOFT2, title_dy=0):
    k = depth
    d.poly([(x, y + k), (x + k, y), (x + w, y), (x + w - k, y + k)], fill=side)
    d.poly([(x + w - k, y + k), (x + w, y), (x + w, y + h - k), (x + w - k, y + h)], fill=side)
    d.rect(x, y + k, w - k, h - k, fill=fill)
    cx = x + (w - k) / 2
    if stereo:
        d.text(cx, y + k + 18 + title_dy, f"«{stereo}»", 12, color=MUTED)
        d.text(cx, y + k + 37 + title_dy, name, 15, bold=True)
    else:
        d.text(cx, y + k + 22 + title_dy, name, 15, bold=True)
    return Box(x, y + k, w - k, h - k)


def artifact(d, x, y, w, h, name):
    d.rect(x, y, w, h)
    ix, iy = x + w - 22, y + 8
    d.path(f"M{ix},{iy} h9 l5,5 v13 h-14 z", fill=WHITE, sw=1.1)
    d.path(f"M{ix + 9},{iy} v5 h5", sw=1.1)
    d.text(x + (w - 18) / 2, y + h / 2 - 9, "«artifact»", 11, color=MUTED)
    d.text(x + (w - 18) / 2, y + h / 2 + 9, name, 13, bold=True)
    return Box(x, y, w, h)
