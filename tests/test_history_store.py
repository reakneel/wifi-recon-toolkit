import sqlite3
import tempfile
import unittest
from pathlib import Path

from wifi_recon.services.history_store import HistoryStore


class HistoryStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "history.sqlite3"
        self.store = HistoryStore(self.path)

    def tearDown(self):
        self.temp.cleanup()

    def test_persists_ap_by_bssid_and_increments_scan_count_once_per_scan(self):
        first_rows = [
            {
                "ssid": "Lab", "bssid": "AA-BB-CC-DD-EE-01",
                "signal_dbm": -62, "channel_num": 6, "band": "2.4 GHz",
                "authentication": "WPA2-Personal", "encryption": "CCMP",
                "scan_backend": "windows-wlan-native",
            },
            {
                "ssid": "Lab", "bssid": "aa:bb:cc:dd:ee:01",
                "signal_dbm": -48, "channel_num": 6, "band": "2.4 GHz",
                "authentication": "WPA2-Personal", "encryption": "CCMP",
                "scan_backend": "windows-wlan-native",
            },
        ]
        first_session = self.store.record_scan(first_rows, source="windows-wlan-native")
        row = self.store.list_access_points()[0]
        self.assertEqual(row["bssid"], "aa:bb:cc:dd:ee:01")
        self.assertEqual(row["scan_count"], 1)
        self.assertEqual(row["last_signal_dbm"], -48)
        first_seen = row["first_seen"]

        second_session = self.store.record_scan([{
            "ssid": "Lab-Updated", "bssid": "aa:bb:cc:dd:ee:01",
            "signal_dbm": -51, "channel_num": 11, "band": "2.4 GHz",
            "authentication": "WPA2-Personal", "encryption": "CCMP",
        }], source="npcap-monitor")
        row = self.store.list_access_points()[0]
        self.assertEqual(row["scan_count"], 2)
        self.assertEqual(row["first_seen"], first_seen)
        self.assertGreaterEqual(row["last_seen"], first_seen)
        self.assertEqual(row["ssid"], "Lab-Updated")
        self.assertEqual(len(self.store.list_observations(first_session)), 1)
        self.assertEqual(len(self.store.list_observations(second_session)), 1)

    def test_persists_real_observation_time_and_freshness_per_bssid(self):
        session = self.store.record_scan([
            {
                "ssid": "Timed AP", "bssid": "00:11:22:33:44:55",
                "signal_dbm": -40, "channel_num": 6,
                "observed_at": "2026-12-14T00:00:02+00:00",
                "scan_freshness": "current-scan",
            },
            {
                "ssid": "Timed AP", "bssid": "00:11:22:33:44:55",
                "signal_dbm": -55, "channel_num": 6,
                "observed_at": "2026-12-14T00:00:05+00:00",
                "scan_freshness": "current-scan",
            },
        ])
        ap = self.store.list_access_points()[0]
        observation = self.store.list_observations(session)[0]
        self.assertEqual(ap["scan_count"], 1)
        self.assertEqual(ap["last_signal_dbm"], -55)
        self.assertEqual(ap["first_seen"], "2026-12-14T00:00:02.000+00:00")
        self.assertEqual(ap["last_seen"], "2026-12-14T00:00:05.000+00:00")
        self.assertEqual(observation["observed_at"], "2026-12-14T00:00:05.000+00:00")
        self.assertEqual(observation["scan_freshness"], "current-scan")

    def test_out_of_order_scan_does_not_overwrite_newer_ap_state(self):
        self.store.record_scan([{
            "ssid": "Current AP", "bssid": "00:11:22:33:44:66",
            "signal_dbm": -42, "channel_num": 11, "band": "2.4 GHz",
            "authentication": "WPA3-Personal", "encryption": "CCMP",
            "observed_at": "2026-12-15T12:00:00+00:00",
        }], source="newer-scan")
        self.store.record_scan([{
            "ssid": "<隐藏 SSID>", "bssid": "00:11:22:33:44:66",
            "signal_dbm": -78, "channel_num": 1, "band": "2.4 GHz",
            "authentication": "Unknown", "encryption": "Unknown",
            "observed_at": "2026-12-15T11:00:00+00:00",
        }], source="delayed-old-scan")

        row = self.store.list_access_points()[0]
        self.assertEqual(row["ssid"], "Current AP")
        self.assertEqual(row["scan_count"], 2)
        self.assertEqual(row["last_seen"], "2026-12-15T12:00:00.000+00:00")
        self.assertEqual(row["last_signal_dbm"], -42)
        self.assertEqual(row["last_channel_num"], 11)
        self.assertEqual(row["authentication"], "WPA3-Personal")
        self.assertEqual(row["encryption"], "CCMP")

    def test_percentage_signal_is_not_persisted_as_dbm(self):
        self.store.record_scan([{
            "ssid": "Percent Signal", "bssid": "00:11:22:33:44:09",
            "signal": "80%", "signal_pct": 80,
            "authentication": "WPA2-Personal", "encryption": "CCMP",
        }])
        row = self.store.list_access_points()[0]
        self.assertIsNone(row["last_signal_dbm"])
        self.assertEqual(row["last_link_quality_pct"], 80)

    def test_open_wep_and_legacy_privacy_findings_are_recorded_conservatively(self):
        self.store.record_scan([
            {"ssid": "Open", "bssid": "00:11:22:33:44:01", "authentication": "Open", "encryption": "None"},
            {"ssid": "WEP", "bssid": "00:11:22:33:44:02", "authentication": "WEP", "encryption": "WEP40"},
            {"ssid": "Legacy", "bssid": "00:11:22:33:44:03", "authentication": "Legacy Privacy", "encryption": "Unknown"},
            {"ssid": "Unknown", "bssid": "00:11:22:33:44:04", "authentication": "Unknown", "encryption": "Unknown"},
        ])
        findings = self.store.list_findings()
        levels = {item["ssid"]: item["severity"] for item in findings}
        self.assertEqual(levels["Open"], "HIGH")
        self.assertEqual(levels["WEP"], "CRITICAL")
        self.assertEqual(levels["Legacy"], "MEDIUM")
        self.assertNotIn("Unknown", levels)

    def test_malformed_bssid_values_are_not_normalized_into_fake_assets(self):
        session = self.store.record_scan([
            {"ssid": "Malformed", "bssid": "not-a-bssid-aa:bb:cc:dd:ee:ff"},
            {"ssid": "Extra bytes", "bssid": "aa:bb:cc:dd:ee:ff:11"},
            {"ssid": "Valid compact", "bssid": "001122334455"},
        ])
        rows = self.store.list_access_points()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["bssid"], "00:11:22:33:44:55")
        self.assertEqual(self.store.list_sessions()[0]["id"], session)
        self.assertEqual(self.store.list_sessions()[0]["ap_count"], 1)

    def test_empty_scan_is_recorded_but_bssidless_rows_do_not_create_fake_assets(self):
        session = self.store.record_scan([
            {"ssid": "no-bssid", "bssid": "", "authentication": "Open"},
        ], source="empty-scan")
        self.assertEqual(self.store.list_access_points(), [])
        self.assertEqual(self.store.list_sessions()[0]["id"], session)
        self.assertEqual(self.store.list_sessions()[0]["ap_count"], 0)

    def test_geotag_reassociation_reuses_session_and_replaces_coordinates(self):
        rows = [{
            "ssid": "Survey", "bssid": "aa:bb:cc:dd:ee:ff",
            "signal_dbm": -47, "channel_num": 1, "band": "2.4 GHz",
        }]
        session = self.store.record_scan(rows)
        devices = [{
            "name": "Nearby BLE sensor", "address": "AA:BB:CC:DD:EE:10",
            "rssi": -72, "service_uuids": ["180F"],
            "manufacturer_data": {"76": "0102"}, "tx_power": -4, "scan_mode": "passive",
            "observed_at": "2026-12-14T00:00:10+00:00",
        }]
        self.store.record_geolocated_scan(
            rows, {"latitude": 35.6, "longitude": 139.7, "observed_at": "2026-12-14T00:00:00Z"},
            devices, session,
        )
        self.store.record_geolocated_scan(
            rows, {"latitude": 35.7, "longitude": 139.8, "observed_at": "2026-12-14T00:01:00Z"},
            devices, session,
        )
        geo = self.store.list_geo_observations(session)
        self.assertEqual(len(geo), 2)
        # Observations are ordered by their own observation timestamps, which
        # may differ between Wi-Fi and BLE. Assert by feature type, not row index.
        by_type = {item["properties"]["feature_type"]: item for item in geo}
        wifi = by_type["wifi_ap"]
        bluetooth = by_type["bluetooth_le_device"]
        self.assertEqual(wifi["longitude"], 139.8)
        self.assertEqual(wifi["latitude"], 35.7)
        self.assertEqual(bluetooth["longitude"], 139.8)
        self.assertEqual(bluetooth["latitude"], 35.7)
        self.assertEqual(bluetooth["observed_at"], "2026-12-14T00:00:10+00:00")
        self.assertEqual(bluetooth["properties"]["gps_fix_observed_at"], "2026-12-14T00:01:00Z")
        self.assertEqual(bluetooth["properties"]["manufacturer_data"], {"76": "0102"})
        self.assertEqual(bluetooth["properties"]["tx_power"], -4)
        self.assertEqual(bluetooth["properties"]["scan_mode"], "passive")
        self.assertEqual(self.store.list_access_points()[0]["scan_count"], 1)

    def test_invalid_gps_coordinates_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "坐标"):
            self.store.record_geolocated_scan(
                [], {"latitude": 95, "longitude": 0}
            )

    def test_migrates_existing_history_database_without_losing_old_rows(self):
        legacy_path = Path(self.temp.name) / "legacy.sqlite3"
        db = sqlite3.connect(legacy_path)
        try:
            db.executescript("""
                CREATE TABLE scan_sessions (
                    id TEXT PRIMARY KEY, started_at TEXT NOT NULL,
                    source TEXT NOT NULL, ap_count INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE access_points (
                    bssid TEXT PRIMARY KEY, ssid TEXT NOT NULL DEFAULT '',
                    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
                    scan_count INTEGER NOT NULL DEFAULT 0, last_signal_dbm INTEGER,
                    last_channel_num INTEGER, band TEXT NOT NULL DEFAULT '未知',
                    authentication TEXT NOT NULL DEFAULT 'Unknown',
                    encryption TEXT NOT NULL DEFAULT 'Unknown', last_session_id TEXT
                );
                CREATE TABLE scan_observations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL,
                    bssid TEXT NOT NULL, observed_at TEXT NOT NULL,
                    signal_dbm INTEGER, channel_num INTEGER,
                    band TEXT NOT NULL DEFAULT '未知',
                    authentication TEXT NOT NULL DEFAULT 'Unknown',
                    encryption TEXT NOT NULL DEFAULT 'Unknown'
                );
                CREATE TABLE audit_findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL,
                    bssid TEXT NOT NULL, severity TEXT NOT NULL, label TEXT NOT NULL,
                    advice TEXT NOT NULL, created_at TEXT NOT NULL
                );
                INSERT INTO scan_sessions (id, started_at, source, ap_count)
                VALUES ('old-session', '2026-12-01T00:00:00+00:00', 'legacy', 1);
            """)
        finally:
            db.close()
        migrated = HistoryStore(legacy_path)
        self.assertEqual(migrated.list_sessions()[0]["id"], "old-session")
        new_session = migrated.record_scan([{
            "ssid": "After migration", "bssid": "aa:bb:cc:dd:ee:44",
            "signal_pct": 75, "authentication": "WPA2-Personal", "encryption": "CCMP",
        }], adapter_name="AX200", interface_guid="guid-ax200")
        session = next(item for item in migrated.list_sessions() if item["id"] == new_session)
        self.assertEqual(session["adapter_name"], "AX200")
        self.assertEqual(session["interface_guid"], "guid-ax200")
        self.assertEqual(migrated.list_access_points()[0]["last_link_quality_pct"], 75)

    def test_non_finite_gps_coordinates_are_rejected(self):
        for latitude, longitude in ((float("nan"), 139.7), (35.6, float("inf"))):
            with self.subTest(latitude=latitude, longitude=longitude):
                with self.assertRaisesRegex(ValueError, "坐标"):
                    self.store.record_geolocated_scan(
                        [], {"latitude": latitude, "longitude": longitude}
                    )

    def test_database_file_can_be_removed_after_operations(self):
        self.store.record_scan([])
        self.assertTrue(self.path.exists())
        # _connect closes every connection; Windows can remove the DB immediately.
        self.path.unlink()
        self.assertFalse(self.path.exists())


if __name__ == "__main__":
    unittest.main()
