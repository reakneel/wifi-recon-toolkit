import json
import unittest

from wifi_recon.services.geojson_export import dump_geojson


class GeoJsonTests(unittest.TestCase):
    def test_geojson_uses_longitude_latitude_order(self):
        result = json.loads(dump_geojson([{
            "latitude": 35.6, "longitude": 139.7, "ssid": "Survey AP"
        }]))
        feature = result["features"][0]
        self.assertEqual(feature["geometry"]["coordinates"], [139.7, 35.6])
        self.assertEqual(feature["properties"]["ssid"], "Survey AP")

    def test_invalid_coordinates_are_skipped(self):
        result = json.loads(dump_geojson([
            {"latitude": 120, "longitude": 20, "ssid": "bad"},
            {"latitude": "x", "longitude": 10},
        ]))
        self.assertEqual(result["features"], [])


if __name__ == "__main__":
    unittest.main()
