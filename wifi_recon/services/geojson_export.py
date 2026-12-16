"""GeoJSON export for explicitly GPS-associated Wi-Fi and BLE observations."""
from __future__ import annotations

import json
import math
from datetime import datetime, timezone
from pathlib import Path


def build_geojson(observations: list[dict]) -> dict:
    features = []
    for item in observations or []:
        latitude = float(item["latitude"])
        longitude = float(item["longitude"])
        if not math.isfinite(latitude) or not math.isfinite(longitude) or not -90 <= latitude <= 90 or not -180 <= longitude <= 180:
            raise ValueError("GeoJSON 坐标超出有效范围。")
        properties = item.get("properties")
        if properties is None and item.get("properties_json"):
            properties = json.loads(item["properties_json"])
        if not isinstance(properties, dict):
            raise ValueError("GeoJSON 观测记录缺少 properties 对象。")
        features.append({
            "type": "Feature",
            "geometry": {
                "type": "Point",
                "coordinates": [longitude, latitude],
            },
            "properties": {
                **properties,
                "observed_at": str(item.get("observed_at") or ""),
                "session_id": str(item.get("session_id") or ""),
            },
        })
    return {
        "type": "FeatureCollection",
        "name": "WiFi Recon Toolkit Survey",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "features": features,
    }


def export_geojson(observations: list[dict], path: str | Path) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    collection = build_geojson(observations)
    target.write_text(
        json.dumps(collection, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return target
