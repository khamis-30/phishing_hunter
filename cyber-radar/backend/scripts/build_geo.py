"""Build the country reference data from Natural Earth (npm package world-atlas).

Usage: python scripts/build_geo.py path/to/countries-50m.json

Writes app/data/countries.json (code, name, reference point) and
../frontend/public/geo/countries.geojson (borders used as the base map).
The reference point is a point inside the largest landmass of the country. It is
only a place to draw country-level data and never a claim about where an event was.
"""

import json
import sys
from itertools import pairwise
from pathlib import Path

import pycountry
from shapely.affinity import translate
from shapely.geometry import MultiPolygon, Polygon, box, mapping
from shapely.ops import unary_union
from shapely.validation import make_valid

HERE = Path(__file__).resolve().parent.parent
# Natural Earth gives Kosovo no ISO number. XK is the user-assigned code providers use.
NAME_TO_CODE = {"Kosovo": "XK"}


def decode(topology: dict) -> list[dict]:
    scale, shift = topology["transform"]["scale"], topology["transform"]["translate"]
    arcs = []
    for arc in topology["arcs"]:
        x = y = 0
        points = []
        for dx, dy in arc:
            x, y = x + dx, y + dy
            points.append((round(x * scale[0] + shift[0], 3), round(y * scale[1] + shift[1], 3)))
        arcs.append(points)

    def ring(indexes: list[int]) -> list[tuple[float, float]]:
        out: list[tuple[float, float]] = []
        for i in indexes:
            part = arcs[i] if i >= 0 else arcs[~i][::-1]
            out.extend(part[1:] if out else part)
        return out

    features = []
    for g in topology["objects"]["countries"]["geometries"]:
        if g.get("type") == "Polygon":
            coords = [ring(r) for r in g["arcs"]]
        elif g.get("type") == "MultiPolygon":
            coords = [[ring(r) for r in p] for p in g["arcs"]]
        else:
            continue
        features.append(
            {"id": g.get("id"), "name": g["properties"]["name"], "type": g["type"], "coords": coords}
        )
    return features


def split_at_date_line(polygon: list[list[tuple[float, float]]]) -> list[Polygon]:
    """Cut a shape that crosses 180 degrees, so a flat map does not draw it right across the world."""
    rings = []
    for ring in polygon:
        out, shift = [ring[0]], 0.0
        for (x0, _), (x1, y1) in pairwise(ring):
            shift += 360 if x1 - x0 < -180 else -360 if x1 - x0 > 180 else 0
            out.append((x1 + shift, y1))
        if abs(out[0][0] - out[-1][0]) > 1:  # the ring circles a pole and is already cut there
            return [Polygon(polygon[0], polygon[1:])]
        rings.append(out)
    whole = make_valid(Polygon(rings[0], rings[1:]))
    parts = []
    for turn in (-360, 0, 360):
        cut = whole.intersection(box(-180 + turn, -90, 180 + turn, 90))
        cut = translate(cut, -turn)
        parts.extend(g for g in getattr(cut, "geoms", [cut]) if g.geom_type == "Polygon" and g.area > 0)
    return parts


def rounded(geometry: dict) -> dict:
    return json.loads(json.dumps(geometry), parse_float=lambda v: round(float(v), 3))


def main(path: str) -> None:
    countries: dict[str, dict] = {}
    features = []
    for f in decode(json.loads(Path(path).read_text())):
        iso = pycountry.countries.get(numeric=f["id"]) if f["id"] else None
        code = iso.alpha_2 if iso else NAME_TO_CODE.get(f["name"])
        polygons = f["coords"] if f["type"] == "MultiPolygon" else [f["coords"]]
        cut = [make_valid(part) for p in polygons for part in split_at_date_line(p)]
        flat = [g for c in cut for g in getattr(c, "geoms", [c]) if g.geom_type.endswith("Polygon")]
        geom = unary_union(flat)
        name = getattr(iso, "common_name", iso.name) if iso else f["name"]
        features.append(
            {
                "type": "Feature",
                "properties": {"code": code, "name": name},
                "geometry": rounded(mapping(geom)),
            }
        )
        if code and code not in countries:
            parts = list(geom.geoms) if isinstance(geom, MultiPolygon) else [geom]
            point = max(parts, key=lambda p: p.area).representative_point()
            countries[code] = {"name": name, "lat": round(point.y, 3), "lon": round(point.x, 3)}
    # Codes with no polygon at this scale keep a name but no point, so they are listed and never drawn.
    for c in pycountry.countries:
        countries.setdefault(c.alpha_2, {"name": getattr(c, "common_name", c.name), "lat": None, "lon": None})
    (HERE / "app/data/countries.json").write_text(
        json.dumps(dict(sorted(countries.items())), ensure_ascii=False, indent=0), encoding="utf-8"
    )
    out = HERE.parent / "frontend/public/geo/countries.geojson"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        json.dumps(
            {"type": "FeatureCollection", "features": features}, ensure_ascii=False, separators=(",", ":")
        ),
        encoding="utf-8",
    )
    print(len(countries), "countries,", len(features), "shapes,", out.stat().st_size // 1024, "KB")


if __name__ == "__main__":
    main(sys.argv[1])
