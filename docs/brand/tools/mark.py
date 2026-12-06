"""Generate the Veilport mark and lockups (mark.svg, lockup.svg, lockup-dark.svg).

Run from docs/brand; the tray icons come from tools/tray.py.

Run inside: nix-shell -p 'python3.withPackages(p:[p.fonttools p.uharfbuzz])' inter

Concept: a round aperture closed by three veil blades that swirl clockwise.
The two upper gaps between the blades form a V; a point of light sits low in
the disc, in a hairline-cleared eye at the V's base. The lower-left blade laps
over the lower-right one and casts a tapered shadow on it, so the third
boundary reads as an overlap rather than a third gap. All blades share one
light, brightest round the eye ("light at the port") and deepening to the rim."""
import os
import glob
import math

import uharfbuzz as hb
from fontTools.pens.boundsPen import BoundsPen
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.ttLib import TTCollection

INTER = os.environ.get("INTER_FONT") or glob.glob("/nix/store/*-inter-4.1/share/fonts/truetype/Inter.ttc")[0]
FACE = 30  # Inter Display SemiBold

# Palette "dusk / sky": azure veils, coral-amber light, ink tile.
INK = "#0F1626"       # tile bottom
INK_TOP = "#1E2A46"   # tile top
VEIL_GLOW = "#D8EFFF" # veil, lit by the light at the eye
VEIL_LT = "#8AD0FF"   # veil, mid
VEIL_DK = "#2F7FD9"   # veil, at the rim
LIGHT = "#FF9F43"     # point of light (coral-amber)
LIGHT_HI = "#FFE2B8"  # its hot centre
LIGHT_MID = "#FFBC70"  # its warm mid-tone


def f(v):
    s = "%.2f" % v
    s = s.rstrip("0").rstrip(".")
    return "0" if s in ("-0", "") else s


def pt(p):
    return f"{f(p[0])} {f(p[1])}"


def polar(c, r, a):
    return (c[0] + r * math.cos(a), c[1] + r * math.sin(a))


def ray_circle(p, a, c, r):
    """Far intersection of the ray from p at angle a with circle (c, r)."""
    d = (math.cos(a), math.sin(a))
    ox, oy = p[0] - c[0], p[1] - c[1]
    b = ox * d[0] + oy * d[1]
    s = -b + math.sqrt(b * b - (ox * ox + oy * oy - r * r))
    return (p[0] + s * d[0], p[1] + s * d[1])


# ---------------------------------------------------------------- full mark
C = (128, 128)   # disc centre
R = 80           # disc radius
E = (128, 150)   # eye / light centre (V vertex), well below the disc centre
EYE = 18         # inner end of the blades (just under the light: no dark collar)
DOT = 19         # light radius
BOW = 0.22       # curve of every blade edge, as a share of its length (cw)
SHADE = (6, 30)  # lap shadow width on the under-leaf: at the eye, at the rim

# Blade boundaries, clockwise (screen angles about the eye, degrees):
# (angle, half-width at eye px, half-width at rim px)
GAPS = {
    "vl": (-124, 5, 14),   # left arm of the V
    "vr": (-62, 5, 14),    # right arm of the V
    "seam": (48, 0, 0),    # lap seam between the two lower blades
}


class Edge:
    def __init__(self, name, side):
        a, he, hr = GAPS[name]
        a = math.radians(a)
        self.eye = polar(E, EYE, a + side * he / EYE)
        m = ray_circle(E, a, C, R)
        self.phi = math.atan2(m[1] - C[1], m[0] - C[0]) + side * hr / R
        self.rim = polar(C, R, self.phi)
        self.eye_a = math.atan2(self.eye[1] - E[1], self.eye[0] - E[0])
        self.ctrl = bow(self.eye, self.rim)


def bow(a, b):
    """Control point bowing the edge a->b clockwise (chord turned +90 deg)."""
    dx, dy = b[0] - a[0], b[1] - a[1]
    return ((a[0] + b[0]) / 2 - dy * BOW, (a[1] + b[1]) / 2 + dx * BOW)


def blade(a, b):
    """Blade from boundary a (its clockwise side) round to boundary b."""
    s, e = Edge(a, 1), Edge(b, -1)
    rim_sweep = (e.phi - s.phi) % (2 * math.pi)
    eye_sweep = (e.eye_a - s.eye_a) % (2 * math.pi)
    return (f"M{pt(s.eye)} Q{pt(s.ctrl)} {pt(s.rim)} "
            f"A{R} {R} 0 {int(rim_sweep > math.pi)} 1 {pt(e.rim)} "
            f"Q{pt(e.ctrl)} {pt(e.eye)} "
            f"A{EYE} {EYE} 0 {int(eye_sweep > math.pi)} 0 {pt(s.eye)} Z")


def qmid(a, c, b):
    return (0.25 * a[0] + 0.5 * c[0] + 0.25 * b[0],
            0.25 * a[1] + 0.5 * c[1] + 0.25 * b[1])


def lap_shadow():
    """Tapered shadow the over-leaf casts on the under-leaf: the band between
    the seam and the seam turned back (anticlockwise) by SHADE. Returns the
    path, the seam and the band's far edge (for the fade), and the seam."""
    sm = Edge("seam", 0)
    w0, w1 = SHADE
    e0 = polar(E, EYE, sm.eye_a - w0 / EYE)
    r1 = polar(C, R, sm.phi - w1 / R)
    c1 = bow(e0, r1)
    seam = f"M{pt(sm.eye)} Q{pt(sm.ctrl)} {pt(sm.rim)}"
    d = (f"{seam} A{R} {R} 0 0 0 {pt(r1)} Q{pt(c1)} {pt(e0)} "
         f"A{EYE} {EYE} 0 0 1 {pt(sm.eye)} Z")
    return d, qmid(sm.eye, sm.ctrl, sm.rim), qmid(e0, c1, r1), seam


def mark_body(p):
    ex, ey = E
    shade, s0, s1, seam = lap_shadow()
    return f"""<defs>
  <linearGradient id="{p}t" x1="0" y1="8" x2="0" y2="248" gradientUnits="userSpaceOnUse">
    <stop offset="0" stop-color="{INK_TOP}"/><stop offset="1" stop-color="{INK}"/>
  </linearGradient>
  <radialGradient id="{p}v" cx="{ex}" cy="{ey}" r="128" gradientUnits="userSpaceOnUse">
    <stop offset="0.14" stop-color="{VEIL_GLOW}"/><stop offset="0.4" stop-color="{VEIL_LT}"/><stop offset="0.95" stop-color="{VEIL_DK}"/>
  </radialGradient>
  <linearGradient id="{p}s" x1="{f(s0[0])}" y1="{f(s0[1])}" x2="{f(s1[0])}" y2="{f(s1[1])}" gradientUnits="userSpaceOnUse">
    <stop offset="0" stop-color="{UNDER}" stop-opacity="{SHADE_ALPHA}"/><stop offset="1" stop-color="{UNDER}" stop-opacity="0"/>
  </linearGradient>
  <radialGradient id="{p}g" cx="{ex}" cy="{ey}" r="{DOT}" gradientUnits="userSpaceOnUse">
    <stop offset="0" stop-color="{LIGHT_HI}"/><stop offset="0.5" stop-color="{LIGHT_MID}"/><stop offset="1" stop-color="{LIGHT}"/>
  </radialGradient>
</defs>
<rect x="8" y="8" width="240" height="240" rx="56" fill="url(#{p}t)"/>
<rect x="9" y="9" width="238" height="238" rx="55" fill="none" stroke="#FFFFFF" stroke-opacity="0.16" stroke-width="2"/>
<g fill="url(#{p}v)">
<path d="{blade("vl", "vr")}"/>
<path d="{blade("vr", "seam")}"/>
<path d="{blade("seam", "vl")}"/>
</g>
<path fill="{UNDER}" fill-opacity="{UNDER_ALPHA}" d="{blade("vr", "seam")}"/>
<path fill="url(#{p}s)" d="{shade}"/>
<circle cx="{ex}" cy="{ey}" r="{DOT}" fill="url(#{p}g)"/>
"""


SHADE_ALPHA = 0.45
UNDER = "#123E8C"    # layer shade: a deep blue, so the step stays saturated
UNDER_ALPHA = 0.3  # the under-leaf sits one layer back: a flat value step


def svg(w, h, body):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}">\n'
            f"<title>Veilport</title>\n{body}</svg>\n")


def mark():
    return svg(256, 256, mark_body("m"))


# ---------------------------------------------------------------- small sizes
# Drawn pixel by pixel ('#' = ink) and emitted as whole-pixel rectangles, so
# no pixel of the glyph is partially covered. Runs in a row are merged, and
# identical runs on consecutive rows become one taller rectangle.

def wordmark(size, track):
    col = TTCollection(INTER)
    font = col[FACE]
    upm = font["head"].unitsPerEm
    gs = font.getGlyphSet()
    blob = hb.Blob.from_file_path(INTER)
    face = hb.Face(blob, FACE)
    hfont = hb.Font(face)
    buf = hb.Buffer()
    buf.add_str("Veilport")
    buf.guess_segment_properties()
    hb.shape(hfont, buf, {"kern": True, "liga": True})
    s = size / upm
    x = 0.0
    paths, xmin, xmax = [], None, None
    n = len(buf.glyph_infos)
    for i, (info, pos) in enumerate(zip(buf.glyph_infos, buf.glyph_positions)):
        name = font.getGlyphName(info.codepoint)
        pen = SVGPathPen(gs, ntos=lambda v: "%g" % round(v, 1))
        gx = x + pos.x_offset * s
        gs[name].draw(TransformPen(pen, (s, 0, 0, -s, gx, -pos.y_offset * s)))
        paths.append(pen.getCommands())
        bp = BoundsPen(gs)
        gs[name].draw(bp)
        if bp.bounds:
            lo, hi = gx + bp.bounds[0] * s, gx + bp.bounds[2] * s
            xmin = lo if xmin is None else min(xmin, lo)
            xmax = hi if xmax is None else max(xmax, hi)
        x += pos.x_advance * s + (track if i < n - 1 else 0)
    cap = font["OS/2"].sCapHeight * s
    return " ".join(paths), cap, xmin, xmax


def lockup(color):
    size, track = 100, -1.5
    d, cap, xmin, xmax = wordmark(size, track)
    tile = 128
    gap = 36
    width = tile + gap + (xmax - xmin)
    x0 = (720 - width) / 2
    ty = (200 - tile) / 2
    base = 100 + cap / 2
    tx = x0 + tile + gap - xmin
    # the mark's tile spans 8..248 of its 256 box
    sc = tile / 240
    ox, oy = x0 - 8 * sc, ty - 8 * sc
    body = (f'<g transform="translate({f(ox)} {f(oy)}) scale({sc:.4f})">\n'
            + mark_body("k") + "</g>\n"
            + f'<path transform="translate({f(tx)} {f(base)})" fill="{color}" d="{d}"/>\n')
    return svg(720, 200, body)


if __name__ == "__main__":
    open("mark.svg", "w").write(mark())
    open("lockup.svg", "w").write(lockup("#0F1220"))
    open("lockup-dark.svg", "w").write(lockup("#FFFFFF"))
