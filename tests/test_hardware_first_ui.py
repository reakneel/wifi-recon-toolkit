import os
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication, QMessageBox
from wifi_recon.ui.main_window import MainWindow, Worker


class HardwareFirstUiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_diagnostic_report_export_is_available_after_diagnostics(self):
        with patch.object(MainWindow, "_refresh_adapters", lambda _self: None):
            window = MainWindow()
        self.assertFalse(window.export_diagnostics_button.isEnabled())
        window._show_diagnostics({
            "os": "Windows-10", "is_admin": False, "adapters": [],
            "wireless_adapters": [], "managed_interfaces": [],
            "wlan_interfaces_raw": "", "wireless_capabilities": "",
            "capture_interfaces": [], "capture_interfaces_raw": "",
            "tshark": None, "tshark_version": "", "npcap_service": "",
            "npcap_dot11_support": None, "npcap_files": [], "notes": [],
        })
        self.assertTrue(window.export_diagnostics_button.isEnabled())
        self.assertEqual(window.last_diagnostic_report["os"], "Windows-10")
        window.close()

    def test_worker_forwards_progress_without_blocking_ui_thread(self):
        progress_messages = []
        results = []
        worker = Worker(
            lambda progress: (progress("信道 3/14：正在监听……"), {"ok": True})[1],
            with_progress=True,
        )
        worker.progress.connect(progress_messages.append)
        worker.finished.connect(results.append)
        worker.run()
        self.assertEqual(progress_messages, ["信道 3/14：正在监听……"])
        self.assertEqual(results, [{"ok": True}])

    def test_empty_scan_clears_current_results_but_keeps_session_inventory(self):
        class FakeHistory:
            def record_scan(self, *_args, **_kwargs):
                return "session"
            def list_access_points(self):
                return []
            def list_findings(self):
                return []

        with patch.object(MainWindow, "_refresh_adapters", lambda _self: None), patch(
            "wifi_recon.ui.main_window.HistoryStore", return_value=FakeHistory()
        ):
            window = MainWindow()
        window._show_scan(([{
            "ssid": "Known AP", "bssid": "aa:bb:cc:dd:ee:ff",
            "signal_dbm": -50, "channel_num": 6, "band": "2.4 GHz",
            "authentication": "WPA2-Personal", "encryption": "CCMP",
            "scan_backend": "windows-wlan-native",
        }], "one AP"), {}, "windows-wlan-native")
        self.assertEqual(window.table.rowCount(), 1)
        self.assertEqual(len(window.scan_rows), 1)
        self.assertEqual(len(window.ap_inventory.snapshot()), 1)

        window._show_scan(([], "zero AP"), {}, "windows-wlan-native")
        self.assertEqual(window.table.rowCount(), 0)
        self.assertEqual(window.scan_rows, [])
        self.assertEqual(len(window.ap_inventory.snapshot()), 1)
        self.assertIn("0 个本轮 AP", window.statusBar().currentMessage())
        window.close()

    def test_scan_start_clears_previous_results_before_worker_can_fail(self):
        with patch.object(MainWindow, "_refresh_adapters", lambda _self: None):
            window = MainWindow()
        adapter = {
            "name": "WLAN 2", "display_name": "WLAN 2",
            "is_wireless": True, "is_physical": True, "is_virtual": False,
            "interface_guid": "22222222-2222-2222-2222-222222222222",
        }
        window.adapter_combo.addItem("WLAN 2", adapter)
        window.scan_rows = [{"ssid": "Old AP", "bssid": "aa:bb:cc:dd:ee:ff"}]
        window.latest_scan_rows = list(window.scan_rows)
        window.table.setRowCount(1)
        window.audit.setPlainText("Old scan audit")
        with patch("wifi_recon.ui.main_window.QMessageBox.question", return_value=QMessageBox.StandardButton.Yes), patch.object(
            window, "_async"
        ) as start_worker:
            window._start_wifi_scan()
        self.assertEqual(window.scan_rows, [])
        self.assertEqual(window.latest_scan_rows, [])
        self.assertEqual(window.table.rowCount(), 0)
        self.assertEqual(window.audit.toPlainText(), "")
        start_worker.assert_called_once()
        window.close()

    def test_radio_ui_only_draws_rssi_meter_when_real_samples_exist(self):
        with patch.object(MainWindow, "_refresh_adapters", lambda _self: None):
            window = MainWindow()
        base = {
            "frame_count": 1, "ap_count": 1, "channel_distribution": [],
            "networks": [], "protocol_summary": "ieee80211",
            "interpretation": "RSSI only from Radiotap samples.",
        }
        window._show_capture_analysis({
            **base, "signal_summary": {
                "sample_count": 0, "average_dbm": None,
                "minimum_dbm": None, "maximum_dbm": None,
            },
        })
        self.assertIn("无可用 Radiotap RSSI 样本", window.pcap.toPlainText())
        window._show_capture_analysis({
            **base, "signal_summary": {
                "sample_count": 2, "average_dbm": -55.0,
                "minimum_dbm": -60, "maximum_dbm": -50,
            },
        })
        self.assertIn("RSSI 相对刻度", window.pcap.toPlainText())
        window.close()

    def test_ui_lists_live_adapter_data_without_static_model_claims(self):
        with patch.object(MainWindow, "_refresh_adapters", lambda _self: None):
            window = MainWindow()
        window._show_adapters([
            {
                "name": "WLAN 2",
                "description": "Qualcomm Atheros AR9271 Wireless Network Adapter",
                "display_name": "WLAN 2",
                "status": "Disconnected",
                "mac": "AA:BB:CC:DD:EE:FF",
                "interface_guid": "22222222-2222-2222-2222-222222222222",
                "is_wireless": True,
                "is_physical": True,
                "driver_provider": "Qualcomm Atheros Communications Inc.",
                "driver_version": "10.0.0.355",
                "if_index": 7,
                "pnp_device_id": "USB\\\\VID_0CF3&PID_9271",
                "sources": ["Win32_NetworkAdapter", "Get-NetAdapter", "Get-PnpDevice", "Win32_PnPSignedDriver"],
            },
            {
                "name": "Wi-Fi Direct",
                "description": "Microsoft Wi-Fi Direct Virtual Adapter",
                "display_name": "Wi-Fi Direct",
                "status": "Up",
                "is_wireless": True,
                "is_physical": False,
                "is_virtual": True,
                "sources": ["Get-NetAdapter"],
            },
            {
                "name": "Unknown WLAN",
                "description": "Generic Wireless Adapter",
                "display_name": "Unknown WLAN",
                "status": "Up",
                "is_wireless": True,
                "is_physical": None,
                "is_virtual": None,
                "sources": ["Get-PnpDevice"],
            },
        ])
        self.assertEqual(window.adapter_table.rowCount(), 3)
        self.assertEqual(window.adapter_combo.count(), 1)
        self.assertIn("物理属性未知", window.adapter_table.item(2, 8).text())
        selected = window.adapter_combo.currentData()
        self.assertEqual(selected["name"], "WLAN 2")
        self.assertIn("AR9271", window.adapter_table.item(0, 1).text())
        self.assertEqual(window.adapter_table.columnCount(), 9)
        self.assertIn("10.0.0.355", window.adapter_table.item(0, 7).text())
        self.assertNotIn("硬件基线：", window.hardware_summary.text())
        window.close()


if __name__ == "__main__":
    unittest.main()
