"""Veilport tray icons, derived from the Aperture mark's own geometry.

The mark (docs/brand/mark.svg, 256 units) is a disc of r80 at (128,128). Two swept
gaps between its veil blades run from the rim to a warm light at (128,150). The tray
keeps that construction: a solid disc, the two gaps, and the light as an opening
where the gaps meet. State is carried by shape alone:
  connected     the light is open (a round opening at the gaps' meeting point)
  connecting    the light is closed and the rim is broken between 4 and 6 o'clock
  disconnected  the light is closed and a slash with knockouts crosses the disc
Run from docs/brand: nix-shell -p "python3.withPackages(p:[p.shapely])" --run "python3 tools/tray.py"
Optional arguments: gap light outdir rim slash knockout (mark units).
"""
import os
import sys

from shapely import ops
from shapely.affinity import scale, translate
from shapely.geometry import LineString, Point, Polygon

GAP = float(sys.argv[1]) if len(sys.argv) > 1 else 22
LIGHT = float(sys.argv[2]) if len(sys.argv) > 2 else 30
OUT = sys.argv[3] if len(sys.argv) > 3 else "."
RIM = float(sys.argv[4]) if len(sys.argv) > 4 else 24
SLASH = float(sys.argv[5]) if len(sys.argv) > 5 else 12
KO = float(sys.argv[6]) if len(sys.argv) > 6 else 13
C, R, L = (128, 128), 80, (128, 150)


def qbez(p0, p1, p2, n=32):
    pts = []
    for i in range(n + 1):
        t = i / n
        pts.append(tuple((1 - t) ** 2 * a + 2 * (1 - t) * t * b + t * t * c for a, b, c in zip(p0, p1, p2)))
    return pts


disc = Point(C).buffer(R, 256)
# Gap centrelines, midway between the facing blade edges of the mark.
gap_lines = [qbez((70, 66), (113, 92), (124, 146)), qbez((176, 62), (172, 112), (132, 146))]
gaps = ops.unary_union([LineString(g).buffer(GAP / 2, cap_style="flat") for g in gap_lines]).intersection(disc.buffer(4))
light = Point(L).buffer(LIGHT, 128)
open_body = disc.difference(gaps).difference(light)
# With the light closed the gaps stop short of it, so a closed light reads as solid.
closed_body = disc.difference(gaps.difference(Point(L).buffer(LIGHT * 0.55, 128)))


def state(name):
    if name == "connected":
        return open_body
    if name == "connecting":
        rim = disc.difference(Point(C).buffer(R - RIM, 256))
        wedge = Polygon([C, (C[0] + 200 * 0.940, C[1] + 200 * 0.342), (C[0] + 200 * 0.342, C[1] + 200 * 0.940)])
        return closed_body.difference(rim.intersection(wedge))
    if name == "disconnected":
        slash = LineString([(28, 28), (228, 228)])
        return closed_body.difference(slash.buffer(SLASH + KO, cap_style="flat")).union(
            slash.buffer(SLASH, cap_style="flat").intersection(disc))
    raise ValueError(name)


def fit(g, size):
    k = (size - 1) / (2 * R)
    return translate(scale(g, k, k, origin=(0, 0)), 0.5 - (C[0] - R) * k, 0.5 - (C[1] - R) * k)


def path(g):
    polys = [g] if g.geom_type == "Polygon" else list(g.geoms)
    out = []
    for p in polys:
        for ring in [p.exterior, *p.interiors]:
            pts = list(ring.simplify(0.02).coords)[:-1]
            out.append("M" + "L".join(f"{x:.2f} {y:.2f}" for x, y in pts) + "Z")
    return "".join(out)


os.makedirs(OUT, exist_ok=True)
for name, suffix in [("connected", ""), ("connecting", "-connecting"), ("disconnected", "-disconnected")]:
    g = state(name)
    for size, sfx in [(16, ""), (22, "-22")]:
        with open(os.path.join(OUT, f"symbolic{suffix}{sfx}.svg"), "w") as f:
            f.write(
                f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size} {size}" width="{size}" height="{size}">\n'
                f"<title>Veilport</title>\n"
                f'<path fill="currentColor" fill-rule="evenodd" d="{path(fit(g, size))}"/>\n</svg>\n'
            )
