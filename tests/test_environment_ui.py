import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication, QMessageBox
from wifi_recon.services.history_store import HistoryStore
from wifi_recon.ui.main_window import MainWindow


class EnvironmentSurveyUiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_scan_history_uses_adapter_selected_when_scan_started(self):
        with tempfile.TemporaryDirectory() as directory:
            store = HistoryStore(Path(directory) / "survey.sqlite3")
            with (
                patch.object(MainWindow, "_refresh_adapters", lambda _self: None),
                patch("wifi_recon.ui.main_window.HistoryStore", return_value=store),
            ):
                window = MainWindow()
            first = {
                "name": "Wi-Fi 2", "display_name": "Atheros AR9271",
                "description": "Qualcomm Atheros AR9271", "interface_guid": "guid-a",
                "is_wireless": True, "is_physical": True, "is_virtual": False,
            }
            second = {
                "name": "Wi-Fi 3", "display_name": "Intel AX200",
                "description": "Intel Wi-Fi 6 AX200", "interface_guid": "guid-b",
                "is_wireless": True, "is_physical": True, "is_virtual": False,
            }
            window.adapter_combo.addItem("AR9271", first)
            window.adapter_combo.addItem("AX200", second)
            window.backend_combo.setCurrentIndex(window.backend_combo.findData("managed"))
            callbacks = {}
            with (
                patch("wifi_recon.ui.main_window.QMessageBox.question", return_value=QMessageBox.StandardButton.Yes),
                patch.object(
                    window, "_async",
                    side_effect=lambda fn, success, **kwargs: callbacks.update(success=success),
                ),
                patch.object(store, "record_scan", wraps=store.record_scan) as record_scan,
            ):
                window._start_wifi_scan()
                self.assertIn("success", callbacks)
                window.adapter_combo.setCurrentIndex(1)
                callbacks["success"](([], "AR9271 scan completed"))
            self.assertEqual(record_scan.call_args.kwargs["adapter_name"], "Atheros AR9271")
            self.assertEqual(record_scan.call_args.kwargs["interface_guid"], "guid-a")
            self.assertEqual(record_scan.call_args.kwargs["source"], "managed")
            window.close()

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
                "scan_mode": "passive", "manufacturer_data": {"76": "0102"}, "tx_power": -4,
            }])
            self.assertEqual(window.ble_table.rowCount(), 1)
            self.assertEqual(window.bluetooth_rows[0]["scan_mode"], "passive")
            self.assertEqual(window.ble_table.columnCount(), 8)
            self.assertEqual(window.ble_table.item(0, 4).text(), "76=0102")
            self.assertEqual(window.ble_table.item(0, 5).text(), "-4")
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
