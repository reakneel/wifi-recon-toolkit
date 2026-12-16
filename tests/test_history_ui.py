import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication
from wifi_recon.services.history_store import HistoryStore
from wifi_recon.ui.main_window import MainWindow


class HistoryUiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_real_scan_results_are_persisted_and_shown_in_history_tab(self):
        with tempfile.TemporaryDirectory() as directory:
            store = HistoryStore(Path(directory) / "ui-history.sqlite3")
            with (
                patch.object(MainWindow, "_refresh_adapters", lambda _self: None),
                patch("wifi_recon.ui.main_window.HistoryStore", return_value=store),
            ):
                window = MainWindow()
            self.assertEqual(window.tabs.count(), 6)
            window._show_scan(([
                {
                    "ssid": "Open-Lab", "bssid": "aa:bb:cc:dd:ee:ff",
                    "signal": "-48 dBm", "signal_dbm": -48,
                    "channel": "6", "channel_num": 6, "band": "2.4 GHz",
                    "authentication": "Open", "encryption": "None",
                    "scan_backend": "windows-wlan-native",
                }
            ], "Native WLAN API scan complete"), {}, "windows-wlan-native")
            self.assertEqual(len(store.list_access_points()), 1)
            self.assertEqual(len(store.list_findings()), 1)
            self.assertEqual(window.history_table.rowCount(), 1)
            self.assertIn("Open-Lab", window.audit.toPlainText())
            self.assertIn("HIGH", window.audit.toPlainText())
            self.assertIsNotNone(window.last_history_session)
            window.close()


if __name__ == "__main__":
    unittest.main()
