import json
import tempfile
import unittest
from pathlib import Path

from wifi_recon.services.geojson_export import build_geojson, export_geojson


class GeoJsonExportTests(unittest.TestCase):
    def test_builds_feature_collection_with_lon_lat_order(self):
        collection = build_geojson([{
            "session_id": "session-1",
            "observed_at": "2026-12-14T00:00:00Z",
            "latitude": 35.6,
            "longitude": 139.7,
            "properties": {"feature_type": "wifi_ap", "bssid": "aa:bb:cc:dd:ee:ff"},
        }])
        self.assertEqual(collection["type"], "FeatureCollection")
        feature = collection["features"][0]
        self.assertEqual(feature["geometry"]["type"], "Point")
        self.assertEqual(feature["geometry"]["coordinates"], [139.7, 35.6])
        self.assertEqual(feature["properties"]["feature_type"], "wifi_ap")
        self.assertEqual(feature["properties"]["session_id"], "session-1")

    def test_export_writes_utf8_geojson(self):
        with tempfile.TemporaryDirectory() as directory:
            path = export_geojson([{
                "session_id": "session-1", "observed_at": "2026-12-14T00:00:00Z",
                "latitude": 35.6, "longitude": 139.7,
                "properties": {"feature_type": "bluetooth_le_device", "name": "近くのセンサー"},
            }], Path(directory) / "survey.geojson")
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(data["features"][0]["properties"]["name"], "近くのセンサー")

    def test_non_finite_coordinates_are_rejected(self):
        for latitude, longitude in ((float("nan"), 139.7), (35.6, float("inf"))):
            with self.subTest(latitude=latitude, longitude=longitude):
                with self.assertRaisesRegex(ValueError, "坐标"):
                    build_geojson([{
                        "latitude": latitude, "longitude": longitude, "properties": {},
                    }])

    def test_invalid_coordinates_and_missing_properties_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "坐标"):
            build_geojson([{
                "latitude": 100, "longitude": 0, "properties": {},
            }])
        with self.assertRaisesRegex(ValueError, "properties"):
            build_geojson([{
                "latitude": 35, "longitude": 139,
            }])


if __name__ == "__main__":
    unittest.main()
