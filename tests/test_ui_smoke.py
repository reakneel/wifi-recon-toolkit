import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication
from wifi_recon.services.history_store import HistoryStore
from wifi_recon.ui.main_window import MainWindow


class MainWindowSmokeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_window_builds_and_persists_only_current_scan_observations(self):
        with tempfile.TemporaryDirectory() as directory:
            store = HistoryStore(Path(directory) / "ui-history.sqlite3")
            with patch("wifi_recon.ui.main_window.HistoryStore", return_value=store):
                window = MainWindow()
            self.assertEqual(window.tabs.count(), 7)
            window._show_scan(([
                {"ssid": "Lab", "bssid": "aa:bb:cc:dd:ee:ff",
                 "signal_pct": 70, "channel_num": 6, "band": "2.4 GHz",
                 "authentication": "WPA2-Personal", "encryption": "CCMP"}
            ], ""))
            window._show_scan(([], ""))
            history = store.list_access_points()
            self.assertEqual(len(history), 1)
            self.assertEqual(history[0]["scan_count"], 1)
            self.assertEqual(len(window.latest_scan_rows), 0)
            window.close()


if __name__ == "__main__":
    unittest.main()
