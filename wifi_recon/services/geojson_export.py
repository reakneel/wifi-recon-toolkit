"""GeoJSON export for locally recorded, user-authorized survey observations."""
from __future__ import annotations

import json


def build_geojson(observations: list[dict]) -> dict:
    features = []
    for item in observations:
        try:
            latitude = float(item["latitude"])
            longitude = float(item["longitude"])
        except (KeyError, TypeError, ValueError):
            continue
        if not -90 <= latitude <= 90 or not -180 <= longitude <= 180:
            continue
        properties = {
            key: value for key, value in item.items()
            if key not in {"latitude", "longitude"}
        }
        features.append({
            "type": "Feature",
            "geometry": {"type": "Point", "coordinates": [longitude, latitude]},
            "properties": properties,
        })
    return {"type": "FeatureCollection", "features": features}


def dump_geojson(observations: list[dict], indent: int = 2) -> str:
    return json.dumps(build_geojson(observations), ensure_ascii=False, indent=indent)
