import unittest
from unittest.mock import patch

from wifi_recon.core.commands import CommandResult
from wifi_recon.services.pcap_review import scan_monitor_adapter, _read_channel_number


GUID = "22222222-2222-2222-2222-222222222222"
ADAPTER = {
    "name": "WLAN 2",
    "description": "Qualcomm Atheros AR9271 Wireless Network Adapter",
    "display_name": "WLAN 2",
    "interface_guid": GUID,
    "is_wireless": True,
    "is_physical": True,
}


class MonitorScanTests(unittest.TestCase):
    def test_channel_readback_parser_ignores_frequency_numbers(self):
        self.assertEqual(_read_channel_number("Current channel: 6 (2437 MHz)"), 6)
        self.assertEqual(_read_channel_number("14"), 14)
        self.assertIsNone(_read_channel_number("2.437 GHz"))

    @patch("wifi_recon.services.pcap_review._npcap_dot11_support", return_value=True)
    @patch("wifi_recon.services.pcap_review._tshark_path", return_value="tshark.exe")
    @patch("wifi_recon.services.pcap_review.run_command")
    def test_npcap_raw_runtime_requires_running_service_and_npcap_library(self, run, _tshark, _dot11):
        from wifi_recon.services.pcap_review import _require_npcap_raw_80211
        run.side_effect = [
            CommandResult(["sc.exe"], 0, "STATE : 4 RUNNING", ""),
            CommandResult(["tshark.exe", "-v"], 0, "TShark 4.4.0\nNpcap version 1.80", ""),
        ]
        notes = _require_npcap_raw_80211()
        self.assertTrue(any("Npcap version 1.80" in note for note in notes))

    @patch("wifi_recon.services.pcap_review._npcap_dot11_support", return_value=False)
    @patch("wifi_recon.services.pcap_review.run_command")
    def test_npcap_raw_support_disabled_is_a_hard_failure(self, run, _dot11):
        from wifi_recon.services.pcap_review import _require_npcap_raw_80211
        with self.assertRaisesRegex(RuntimeError, "Dot11Support 安装选项为关闭"):
            _require_npcap_raw_80211()
        run.assert_not_called()

    @patch("wifi_recon.services.pcap_review._npcap_dot11_support", return_value=True)
    @patch("wifi_recon.services.pcap_review._tshark_path", return_value="tshark.exe")
    @patch("wifi_recon.services.pcap_review.run_command")
    def test_winp_cap_library_is_not_accepted_as_npcap(self, run, _tshark, _dot11):
        from wifi_recon.services.pcap_review import _require_npcap_raw_80211
        run.side_effect = [
            CommandResult(["sc.exe"], 0, "STATE : 4 RUNNING", ""),
            CommandResult(["tshark.exe", "-v"], 0, "WinPcap version 4.1.3", ""),
        ]
        with self.assertRaisesRegex(RuntimeError, "没有报告正在使用 Npcap"):
            _require_npcap_raw_80211()


    @patch("wifi_recon.services.pcap_review._tshark_path", return_value="tshark.exe")
    @patch("wifi_recon.services.pcap_review._wlanhelper_path", return_value="WlanHelper.exe")
    @patch("wifi_recon.services.pcap_review.match_capture_interface")
    @patch("wifi_recon.services.pcap_review._is_admin", return_value=True)
    @patch("wifi_recon.services.pcap_review.run_command")
    def test_sweeps_selected_channel_and_parses_real_management_fields(
        self, run, _admin, match, _helper, _tshark
    ):
        match.return_value = {
            "id": 4,
            "name": r"\Device\NPF_{22222222-2222-2222-2222-222222222222} (AR9271)",
            "interface_path": r"\Device\NPF_{22222222-2222-2222-2222-222222222222}",
            "interface_guid": GUID,
        }

        def command(args, timeout=25):
            if args[0] == "WlanHelper.exe":
                if args[2:] == ["modes"]:
                    return CommandResult(args, 0, "managed, monitor", "")
                if args[2:] == ["mode", "monitor"]:
                    return CommandResult(args, 0, "Success", "")
                if args[2:] == ["mode"]:
                    return CommandResult(args, 0, "monitor", "")
                if args[2:] == ["channel", "6"]:
                    return CommandResult(args, 0, "Success", "")
                if args[2:] == ["channel"]:
                    return CommandResult(args, 0, "6", "")
            if args[0] == "tshark.exe":
                fields = "\t".join(["0x0008", "Cafe", "aa:bb:cc:dd:ee:01", "6", "-48", "2437"])
                return CommandResult(args, 0, fields, "")
            self.fail(f"Unexpected command: {args}")

        run.side_effect = command
        with patch("wifi_recon.services.pcap_review._require_npcap_raw_80211", return_value=[]):
            rows, log = scan_monitor_adapter(ADAPTER, channels=[6], dwell_seconds=1.0)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["ssid"], "Cafe")
        self.assertEqual(rows[0]["bssid"], "aa:bb:cc:dd:ee:01")
        self.assertEqual(rows[0]["channel_num"], 6)
        self.assertEqual(rows[0]["signal_dbm"], -48)
        self.assertEqual(rows[0]["beacon_count"], 1)
        self.assertIn("AR9271", log)
        tshark_calls = [call.args[0] for call in run.call_args_list if call.args[0][0] == "tshark.exe"]
        self.assertEqual(len(tshark_calls), 1)
        self.assertIn("-I", tshark_calls[0])
        self.assertIn(r"\Device\NPF_{22222222-2222-2222-2222-222222222222}", tshark_calls[0])

    @patch("wifi_recon.services.pcap_review._tshark_path", return_value="tshark.exe")
    @patch("wifi_recon.services.pcap_review._wlanhelper_path", return_value="WlanHelper.exe")
    @patch("wifi_recon.services.pcap_review.match_capture_interface")
    @patch("wifi_recon.services.pcap_review._is_admin", return_value=True)
    @patch("wifi_recon.services.pcap_review.run_command")
    def test_sweep_deduplicates_same_bssid_across_channels(self, run, _admin, match, _helper, _tshark):
        match.return_value = {
            "interface_path": r"\Device\NPF_{22222222-2222-2222-2222-222222222222}",
            "interface_guid": GUID,
        }
        current_channel = {"value": None}

        def command(args, timeout=25):
            if args[0] == "WlanHelper.exe":
                if args[2:] == ["modes"]:
                    return CommandResult(args, 0, "managed, monitor", "")
                if args[2:] == ["mode", "monitor"]:
                    return CommandResult(args, 0, "Success", "")
                if args[2:] == ["mode"]:
                    return CommandResult(args, 0, "monitor", "")
                if args[2:] in (["channel", "1"], ["channel", "6"]):
                    current_channel["value"] = int(args[3])
                    return CommandResult(args, 0, "Success", "")
                if args[2:] == ["channel"]:
                    return CommandResult(args, 0, str(current_channel["value"]), "")
            if args[0] == "tshark.exe":
                if current_channel["value"] == 1:
                    fields = "\t".join(["0x0008", "", "aa:bb:cc:dd:ee:01", "1", "-50", "2412"])
                else:
                    fields = "\t".join(["0x0005", "Cafe", "aa:bb:cc:dd:ee:01", "6", "-52", "2437"])
                return CommandResult(args, 0, fields, "")
            self.fail(f"Unexpected command: {args}")

        run.side_effect = command
        progress = []
        with patch("wifi_recon.services.pcap_review._require_npcap_raw_80211", return_value=[]):
            rows, _log = scan_monitor_adapter(
                ADAPTER, channels=[1, 6], dwell_seconds=1.0,
                progress_callback=progress.append,
            )
        self.assertTrue(any("信道 1/2" in item for item in progress))
        self.assertTrue(any("信道 2/2" in item for item in progress))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["ssid"], "Cafe")
        self.assertEqual(rows[0]["beacon_count"], 1)
        self.assertEqual(rows[0]["probe_response_count"], 1)
        self.assertEqual(rows[0]["channel_num"], 6)
        self.assertEqual(rows[0]["band"], "2.4 GHz")

    @patch("wifi_recon.services.pcap_review._tshark_path", return_value="tshark.exe")
    @patch("wifi_recon.services.pcap_review._wlanhelper_path", return_value="WlanHelper.exe")
    @patch("wifi_recon.services.pcap_review.match_capture_interface")
    @patch("wifi_recon.services.pcap_review._is_admin", return_value=True)
    @patch("wifi_recon.services.pcap_review.run_command")
    def test_does_not_capture_if_driver_did_not_switch_to_requested_channel(
        self, run, _admin, match, _helper, _tshark
    ):
        match.return_value = {
            "interface_path": r"\Device\NPF_{22222222-2222-2222-2222-222222222222}",
            "interface_guid": GUID,
        }

        def command(args, timeout=25):
            if args[0] == "WlanHelper.exe":
                if args[2:] == ["modes"]:
                    return CommandResult(args, 0, "managed, monitor", "")
                if args[2:] == ["mode", "monitor"]:
                    return CommandResult(args, 0, "Success", "")
                if args[2:] == ["mode"]:
                    return CommandResult(args, 0, "monitor", "")
                if args[2:] == ["channel", "6"]:
                    return CommandResult(args, 0, "Success", "")
                if args[2:] == ["channel"]:
                    return CommandResult(args, 0, "11", "")
            self.fail(f"Unexpected command: {args}")

        run.side_effect = command
        with patch("wifi_recon.services.pcap_review._require_npcap_raw_80211", return_value=[]):
            with self.assertRaisesRegex(RuntimeError, "所有请求的 2.4 GHz 信道都无法设置"):
                scan_monitor_adapter(ADAPTER, channels=[6], dwell_seconds=1.0)
        self.assertFalse(any(call.args[0][0] == "tshark.exe" for call in run.call_args_list))

    @patch("wifi_recon.services.pcap_review._is_admin", return_value=False)
    def test_requires_elevation_before_monitor_mode(self, _admin):
        with self.assertRaisesRegex(RuntimeError, "管理员权限"):
            scan_monitor_adapter(ADAPTER, channels=[6], dwell_seconds=1.0)

    @patch("wifi_recon.services.pcap_review._tshark_path", return_value="tshark.exe")
    @patch("wifi_recon.services.pcap_review._wlanhelper_path", return_value="WlanHelper.exe")
    @patch("wifi_recon.services.pcap_review.match_capture_interface")
    @patch("wifi_recon.services.pcap_review._is_admin", return_value=True)
    @patch("wifi_recon.services.pcap_review.run_command")
    def test_refuses_adapter_without_monitor_driver_capability(
        self, run, _admin, match, _helper, _tshark
    ):
        match.return_value = {"interface_path": r"\Device\NPF_{22222222-2222-2222-2222-222222222222}"}
        run.return_value = CommandResult(["WlanHelper.exe"], 0, "managed", "")
        with patch("wifi_recon.services.pcap_review._require_npcap_raw_80211", return_value=[]):
            with self.assertRaisesRegex(RuntimeError, "没有向 Npcap 暴露 Monitor Mode"):
                scan_monitor_adapter(ADAPTER, channels=[6], dwell_seconds=1.0)


if __name__ == "__main__":
    unittest.main()
