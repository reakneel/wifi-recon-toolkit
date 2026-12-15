import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication
from wifi_recon.services.history_store import HistoryStore
from wifi_recon.ui.main_window import MainWindow


class EnvironmentSurveyUiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_ble_and_gps_import_results_are_visible_and_selectable(self):
        with tempfile.TemporaryDirectory() as directory:
            store = HistoryStore(Path(directory) / "survey.sqlite3")
            with (
                patch.object(MainWindow, "_refresh_adapters", lambda _self: None),
                patch("wifi_recon.ui.main_window.HistoryStore", return_value=store),
            ):
                window = MainWindow()
            window._show_ble_scan([{
                "name": "BLE Sensor", "address": "AA:BB:CC:DD:EE:FF",
                "rssi": -64, "service_uuids": ["180F"],
                "observed_at": "2026-12-14T00:00:00+00:00",
                "scan_mode": "passive",
            }])
            self.assertEqual(window.ble_table.rowCount(), 1)
            self.assertEqual(window.bluetooth_rows[0]["scan_mode"], "passive")
            fix = {
                "latitude": 35.6, "longitude": 139.7,
                "observed_at": "2026-12-14T00:00:00+00:00",
                "source": "user-imported NMEA RMC",
            }
            window._show_nmea_report({
                "source_file": "track.nmea",
                "fixes": [fix],
                "rejected_count": 0,
                "lines_read": 1,
                "rejected": [],
            })
            self.assertEqual(window.gps_fix_combo.count(), 1)
            self.assertEqual(window.gps_fix_combo.currentData()["latitude"], 35.6)
            self.assertIn("有效 RMC fix 1", window.gps_status.text())
            window.close()


if __name__ == "__main__":
    unittest.main()
