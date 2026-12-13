import unittest
from unittest.mock import patch

from wifi_recon.services.pcap_review import (
    match_capture_interface, parse_80211_rows, parse_capture_interfaces,
)
from wifi_recon.services.windows_wifi import (
    find_managed_interface, parse_managed_interfaces, parse_networks, scan_wifi,
)


NETSH_NETWORKS = """SSID 1 : Cafe
    Network type : Infrastructure
    Authentication : WPA2-Personal
    Encryption : CCMP
    BSSID 1 : AA-BB-CC-DD-EE-01
         Signal : 78%
         Radio type : 802.11n
         Channel : 6
    BSSID 2 : aa:bb:cc:dd:ee:02
         Signal : 65%
         Radio type : 802.11ac
         Channel : 36
"""


class WindowsWifiParserTests(unittest.TestCase):
    def test_preserves_multiple_bssids_and_normalizes_fields(self):
        rows = parse_networks(NETSH_NETWORKS)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["bssid"], "aa:bb:cc:dd:ee:01")
        self.assertEqual(rows[0]["signal_pct"], 78)
        self.assertEqual(rows[0]["channel_num"], 6)
        self.assertEqual(rows[0]["band"], "2.4 GHz")
        self.assertEqual(rows[1]["band"], "5 GHz/6 GHz")

    def test_parses_japanese_managed_interface_output(self):
        text = """システム上に 1 個のインターフェイスがあります:
    名前 : Wi-Fi
    説明 : Qualcomm Atheros AR9271 Wireless Network Adapter
    GUID : {22222222-2222-2222-2222-222222222222}
    物理アドレス : aa:bb:cc:dd:ee:02
    状態 : 切断
"""
        rows = parse_managed_interfaces(text)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["name"], "Wi-Fi")
        self.assertEqual(rows[0]["guid"], "22222222-2222-2222-2222-222222222222")

    def test_parses_japanese_netsh_network_fields(self):
        text = """SSID 1 : Tokyo-Test
    認証 : WPA2-パーソナル
    暗号化 : CCMP
    BSSID 1 : 00-11-22-33-44-55
         信号 : 82%
         チャネル : 11
"""
        rows = parse_networks(text)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["bssid"], "00:11:22:33:44:55")
        self.assertEqual(rows[0]["signal_pct"], 82)
        self.assertEqual(rows[0]["channel_num"], 11)

    def test_parses_chinese_managed_interface_output(self):
        text = """系统上有 1 个接口:
    名称 : WLAN
    描述 : Qualcomm Atheros AR9271 Wireless Network Adapter
    GUID : {22222222-2222-2222-2222-222222222222}
    物理地址 : aa:bb:cc:dd:ee:02
    状态 : 已断开连接
"""
        rows = parse_managed_interfaces(text)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["name"], "WLAN")
        self.assertEqual(rows[0]["guid"], "22222222-2222-2222-2222-222222222222")

    def test_matches_managed_interface_by_guid_not_adapter_alias(self):
        adapter = {"name": "WLAN 2", "interface_guid": "22222222-2222-2222-2222-222222222222"}
        interfaces = [
            {"name": "WLAN", "guid": "11111111-1111-1111-1111-111111111111"},
            {"name": "WLAN 2", "guid": "22222222-2222-2222-2222-222222222222"},
        ]
        self.assertEqual(find_managed_interface(adapter, interfaces), interfaces[1])

    def test_does_not_fallback_to_same_name_when_guid_conflicts(self):
        adapter = {"name": "WLAN", "interface_guid": "22222222-2222-2222-2222-222222222222"}
        interfaces = [{"name": "WLAN", "guid": "11111111-1111-1111-1111-111111111111"}]
        self.assertIsNone(find_managed_interface(adapter, interfaces))

    @patch("wifi_recon.services.windows_wifi._monitor_mode_supported", return_value=True)
    @patch("wifi_recon.services.windows_wifi._monitor_mode_active", return_value=False)
    @patch("wifi_recon.services.windows_wifi.find_managed_interface")
    @patch("wifi_recon.services.windows_wifi._scan_managed", side_effect=RuntimeError("WlanScan failed"))
    @patch("wifi_recon.services.windows_wifi.scan_monitor_adapter")
    def test_auto_backend_falls_back_to_monitor_after_managed_scan_failure(
        self, monitor_scan, _managed_scan, find, _active, _supported
    ):
        adapter = {"name": "WLAN 2", "is_wireless": True, "is_physical": True}
        find.return_value = {"name": "WLAN 2", "guid": "guid"}
        monitor_scan.return_value = ([{"ssid": "Cafe", "bssid": "aa:bb:cc:dd:ee:01"}], "monitor result")
        rows, raw = scan_wifi(adapter, backend="auto")
        self.assertEqual(rows[0]["ssid"], "Cafe")
        self.assertIn("WlanScan failed", raw)
        monitor_scan.assert_called_once()

    @patch("wifi_recon.services.windows_wifi._wlanhelper_path", side_effect=RuntimeError("WlanHelper missing"))
    def test_missing_wlanhelper_does_not_block_managed_wlan_detection(self, _helper):
        from wifi_recon.services.windows_wifi import _monitor_mode_active
        self.assertFalse(_monitor_mode_active({
            "interface_guid": "11111111-1111-1111-1111-111111111111",
        }))

    @patch("wifi_recon.services.windows_wifi._monitor_mode_active", return_value=False)
    @patch("wifi_recon.services.windows_wifi.find_managed_interface")
    @patch("wifi_recon.services.windows_wifi._scan_managed")
    def test_auto_backend_uses_managed_wlan_when_interface_exists(self, scan, find, _monitor):
        adapter = {"name": "Wi-Fi", "is_wireless": True, "is_physical": True}
        interface = {"name": "Wi-Fi", "guid": "guid"}
        find.return_value = interface
        scan.return_value = ([{"ssid": "Cafe", "bssid": "aa:bb:cc:dd:ee:01"}], "raw")
        rows, raw = scan_wifi(adapter, backend="auto")
        self.assertEqual(rows[0]["ssid"], "Cafe")
        self.assertEqual(raw, "raw")
        scan.assert_called_once_with(adapter, interface)

    @patch("wifi_recon.services.windows_wifi._monitor_mode_active", return_value=False)
    @patch("wifi_recon.services.windows_wifi.find_managed_interface", return_value=None)
    @patch("wifi_recon.services.windows_wifi.scan_monitor_adapter")
    def test_auto_backend_uses_monitor_backend_when_no_managed_interface(self, scan, _find, _monitor):
        adapter = {"name": "", "description": "Qualcomm Atheros AR9271", "is_wireless": True, "is_physical": True}
        scan.return_value = ([{"ssid": "Cafe", "bssid": "aa:bb:cc:dd:ee:01"}], "monitor")
        rows, raw = scan_wifi(adapter, backend="auto")
        self.assertEqual(len(rows), 1)
        self.assertEqual(raw, "monitor")
        scan.assert_called_once()

    @patch("wifi_recon.services.windows_wifi._monitor_mode_active", return_value=True)
    @patch("wifi_recon.services.windows_wifi.find_managed_interface")
    @patch("wifi_recon.services.windows_wifi.scan_monitor_adapter")
    def test_auto_backend_prefers_monitor_when_driver_reports_monitor_mode(
        self, scan, find, _monitor
    ):
        adapter = {
            "name": "WLAN 2", "interface_guid": "guid",
            "is_wireless": True, "is_physical": True,
        }
        find.return_value = {"name": "WLAN 2", "guid": "guid"}
        scan.return_value = ([{"ssid": "Cafe", "bssid": "aa:bb:cc:dd:ee:01"}], "monitor")
        rows, raw = scan_wifi(adapter, backend="auto")
        self.assertEqual(rows[0]["ssid"], "Cafe")
        self.assertEqual(raw, "monitor")
        scan.assert_called_once()

    @patch("wifi_recon.services.windows_wifi._monitor_mode_active", return_value=True)
    @patch("wifi_recon.services.windows_wifi.find_managed_interface")
    def test_explicit_managed_backend_refuses_adapter_in_monitor_mode(self, find, _monitor):
        find.return_value = {"name": "WLAN 2", "guid": "guid"}
        with self.assertRaisesRegex(RuntimeError, "当前已处于 Npcap Monitor Mode"):
            scan_wifi({
                "name": "WLAN 2", "interface_guid": "guid",
                "is_wireless": True, "is_physical": True,
            }, backend="managed")

    @patch("wifi_recon.services.windows_wifi.find_managed_interface", return_value=None)
    def test_explicit_managed_backend_refuses_wrong_adapter(self, _find):
        with self.assertRaisesRegex(RuntimeError, "没有对应的 Windows WLAN 托管接口"):
            scan_wifi({"name": "Wi-Fi", "is_wireless": True, "is_physical": True}, backend="managed")

    @patch("wifi_recon.services.windows_wifi._check_wlan_service")
    @patch("wifi_recon.services.windows_wifi.scan_managed_interface")
    def test_managed_scan_uses_native_api_for_selected_guid(self, scan, _service):
        from wifi_recon.services.windows_wifi import _scan_managed
        scan.return_value = [{
            "ssid": "Cafe", "bssid": "aa:bb:cc:dd:ee:01",
            "signal": "-48 dBm", "channel_num": 6,
        }]
        adapter = {"name": "Wi-Fi", "interface_guid": "11111111-1111-1111-1111-111111111111"}
        interface = {"name": "Wi-Fi", "guid": "11111111-1111-1111-1111-111111111111"}
        rows, raw = _scan_managed(adapter, interface)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["scan_backend"], "windows-wlan-native")
        self.assertEqual(rows[0]["interface_name"], "Wi-Fi")
        scan.assert_called_once_with("11111111-1111-1111-1111-111111111111", timeout_seconds=8.0)
        self.assertIn("扫描完成通知已收到", raw)

    @patch("wifi_recon.services.windows_wifi._check_wlan_service")
    @patch("wifi_recon.services.windows_wifi.scan_managed_interface", return_value=[])
    def test_managed_scan_reports_native_empty_bss_list_without_fake_rows(self, _scan, _service):
        from wifi_recon.services.windows_wifi import _scan_managed
        rows, raw = _scan_managed(
            {"name": "Wi-Fi", "interface_guid": "11111111-1111-1111-1111-111111111111"},
            {"name": "Wi-Fi", "guid": "11111111-1111-1111-1111-111111111111"},
        )
        self.assertEqual(rows, [])
        self.assertIn("本轮 BSS 列表为空", raw)

    def test_unknown_physical_adapter_is_rejected_before_scan(self):
        with self.assertRaisesRegex(RuntimeError, "物理硬件身份未通过"):
            scan_wifi({
                "name": "Wi-Fi", "display_name": "Unknown Wireless Adapter",
                "is_wireless": True, "is_physical": None, "is_virtual": None,
                "status": "Up",
            })

    @patch("wifi_recon.services.windows_wifi.find_managed_interface")
    def test_virtual_wireless_adapter_is_rejected_before_scan(self, find):
        with self.assertRaisesRegex(RuntimeError, "物理硬件身份未通过"):
            scan_wifi({
                "name": "Wi-Fi Direct Virtual Adapter",
                "display_name": "Microsoft Wi-Fi Direct Virtual Adapter",
                "is_wireless": True, "is_physical": False, "is_virtual": True,
            })
        find.assert_not_called()

    @patch("wifi_recon.services.windows_wifi.find_managed_interface")
    def test_disabled_adapter_is_rejected_before_scan(self, find):
        with self.assertRaisesRegex(RuntimeError, "当前状态为 Hardware disabled"):
            scan_wifi({
                "name": "Wi-Fi", "display_name": "Intel AX200",
                "is_wireless": True, "is_physical": True, "is_virtual": False, "status": "Hardware disabled",
            })
        find.assert_not_called()


class NpcapParserTests(unittest.TestCase):
    def test_80211_parser_does_not_count_management_frames_without_valid_bssid(self):
        text = (
            "0x0008\tCafe\taa:bb:cc:dd:ee:01\t6\t-48\t2437\n"
            "0x0008\tMalformed\t\t6\t-40\t2437"
        )
        parsed = parse_80211_rows(text)
        self.assertEqual(parsed["frame_count"], 1)
        self.assertEqual(len(parsed["networks"]), 1)
        self.assertEqual(parsed["networks"][0]["bssid"], "aa:bb:cc:dd:ee:01")

    def test_tshark_interfaces_include_stable_npf_guid(self):
        output = r"""1. \Device\NPF_{22222222-2222-2222-2222-222222222222} (Qualcomm Atheros AR9271)
2. \\Device\\NPF_Loopback (Adapter for loopback capture)
"""
        rows = parse_capture_interfaces(output)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["interface_guid"], "22222222-2222-2222-2222-222222222222")
        self.assertEqual(rows[0]["interface_path"], r"\Device\NPF_{22222222-2222-2222-2222-222222222222}")
        self.assertEqual(rows[1]["interface_guid"], "")

    def test_adapter_maps_to_npcap_by_guid(self):
        adapter = {"interface_guid": "{22222222-2222-2222-2222-222222222222}"}
        interfaces = [{
            "id": 3, "name": "3. \\Device\\NPF_{22222222-2222-2222-2222-222222222222} (AR9271)",
            "interface_path": r"\Device\NPF_{22222222-2222-2222-2222-222222222222}",
            "interface_guid": "22222222-2222-2222-2222-222222222222",
        }]
        self.assertEqual(match_capture_interface(adapter, interfaces), interfaces[0])

    def test_no_guid_match_is_an_error_not_numeric_guess(self):
        with self.assertRaisesRegex(RuntimeError, "无法安全映射"):
            match_capture_interface({"name": "AR9271"}, [])

    def test_monitor_parser_preserves_real_frame_timestamp(self):
        fields = [
            "0x0008", "Cafe", "aa:bb:cc:dd:ee:01", "6", "-48", "2437",
            "1", "2", "4", "4", "", "", "", "1", "1797206400.250000000",
        ]
        parsed = parse_80211_rows("\\t".join(fields))
        self.assertEqual(parsed["networks"][0]["observed_at"], "2026-12-14T00:00:00.250+00:00")
        self.assertEqual(parsed["networks"][0]["scan_freshness"], "current-scan")

    def test_hidden_beacon_and_named_probe_response_are_one_bssid(self):
        text = (
            "0x0008\t\taa:bb:cc:dd:ee:01\t6\t-48\t2437\n"
            "0x0005\tCafe\taa:bb:cc:dd:ee:01\t6\t-52\t2437"
        )
        parsed = parse_80211_rows(text)
        self.assertEqual(parsed["frame_count"], 2)
        self.assertEqual(len(parsed["networks"]), 1)
        self.assertEqual(parsed["networks"][0]["ssid"], "Cafe")
        self.assertEqual(parsed["networks"][0]["beacon_count"], 1)
        self.assertEqual(parsed["networks"][0]["probe_response_count"], 1)

    def test_later_probe_response_upgrades_incomplete_security_metadata_for_same_bssid(self):
        beacon = ["0x0008", "", "aa:bb:cc:dd:ee:01", "6", "-48", "2437", "1"] + [""] * 6
        probe = ["0x0005", "Cafe", "aa:bb:cc:dd:ee:01", "6", "-52", "2437", "1", "2", "4", "4"] + [""] * 3
        parsed = parse_80211_rows("\t".join(beacon) + "\n" + "\t".join(probe))
        self.assertEqual(len(parsed["networks"]), 1)
        self.assertEqual(parsed["networks"][0]["authentication"], "WPA2-Personal")
        self.assertEqual(parsed["networks"][0]["encryption"], "CCMP")

    def test_parses_real_beacon_and_probe_response_rows(self):
        text = (
            "0x0008\tCafe\taa:bb:cc:dd:ee:01\t6\t-48\t2437\n"
            "0x0005\tCafe\taa:bb:cc:dd:ee:01\t6\t-52\t2437"
        )
        result = parse_80211_rows(text)
        self.assertEqual(result["frame_count"], 2)
        self.assertEqual(result["networks"][0]["beacon_count"], 1)
        self.assertEqual(result["networks"][0]["probe_response_count"], 1)
        self.assertEqual(result["networks"][0]["signal_dbm"], -52)


if __name__ == "__main__":
    unittest.main()
