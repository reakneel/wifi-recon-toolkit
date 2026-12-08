import tempfile
import unittest
from pathlib import Path

from wifi_recon.services.history_store import HistoryStore


class HistoryStoreTests(unittest.TestCase):
    def test_scan_history_and_ap_upsert(self):
        with tempfile.TemporaryDirectory() as directory:
            store = HistoryStore(Path(directory) / "history.sqlite3")
            row = {
                "ssid": "Lab", "bssid": "AA-BB-CC-DD-EE-FF",
                "band": "2.4 GHz", "channel_num": 6, "signal_pct": 75,
                "authentication": "WPA2-Personal", "encryption": "CCMP",
            }
            first_session = store.record_scan([row])
            row["signal_pct"] = 80
            second_session = store.record_scan([row])
            aps = store.list_access_points()
            self.assertEqual(len(aps), 1)
            self.assertEqual(aps[0]["bssid"], "aa:bb:cc:dd:ee:ff")
            self.assertEqual(aps[0]["scan_count"], 2)
            self.assertEqual(len(store.list_sessions()), 2)
            self.assertNotEqual(first_session, second_session)

    def test_findings_are_stored_without_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            store = HistoryStore(Path(directory) / "history.sqlite3")
            session = store.record_scan([{
                "ssid": "OpenLab", "bssid": "00:11:22:33:44:55",
                "authentication": "Open", "encryption": "None",
            }])
            findings = store.list_findings(session)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["severity"], "HIGH")
            self.assertNotIn("password", findings[0])

    def test_anonymous_observation_is_stored_without_fake_ap_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            store = HistoryStore(Path(directory) / "history.sqlite3")
            store.record_scan([{"ssid": "Hidden", "bssid": None}])
            self.assertEqual(store.list_access_points(), [])

    def test_geolocated_scan_can_be_exported(self):
        with tempfile.TemporaryDirectory() as directory:
            store = HistoryStore(Path(directory) / "history.sqlite3")
            ap_rows = [{"ssid": "Survey", "bssid": "aa:bb:cc:dd:ee:ff", "channel_num": 1}]
            session = store.record_scan(ap_rows)
            bluetooth = [{"name": "Survey Mouse", "status": "OK", "device_id_suffix": "A1B2C3D4"}]
            store.record_geolocated_scan(
                ap_rows,
                {"latitude": 35.6, "longitude": 139.7,
                 "observed_at": "2026-12-09T00:00:00+00:00"}, bluetooth, session)
            store.record_geolocated_scan(
                ap_rows,
                {"latitude": 35.7, "longitude": 139.8,
                 "observed_at": "2026-12-09T00:01:00+00:00"}, bluetooth, session)
            rows = store.list_geo_observations()
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0]["ssid"], "Survey")
            self.assertEqual(rows[0]["longitude"], 139.8)
            self.assertEqual(rows[1]["feature_type"], "bluetooth_device")
            self.assertEqual(rows[1]["device_name"], "Survey Mouse")
            self.assertEqual(store.list_access_points()[0]["scan_count"], 1)

    def test_limits_are_validated(self):
        with tempfile.TemporaryDirectory() as directory:
            store = HistoryStore(Path(directory) / "history.sqlite3")
            with self.assertRaises(ValueError):
                store.list_access_points(0)


if __name__ == "__main__":
    unittest.main()
