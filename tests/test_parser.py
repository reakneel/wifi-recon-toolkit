import unittest
from unittest.mock import patch
from wifi_recon.services.windows_wifi import parse_networks, scan_wifi

SAMPLE = '''
SSID 1 : TestNet
    Authentication          : WPA2-Personal
    Encryption              : CCMP
    BSSID 1                 : aa:bb:cc:dd:ee:ff
         Signal             : 82%
         Radio type         : 802.11n
         Channel            : 6
'''

class ParserTests(unittest.TestCase):
    def test_parse(self):
        rows = parse_networks(SAMPLE)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["ssid"], "TestNet")
        self.assertEqual(rows[0]["bssid"], "aa:bb:cc:dd:ee:ff")
        self.assertEqual(rows[0]["signal_pct"], 82)
        self.assertEqual(rows[0]["channel_num"], 6)


    def test_multiple_bssids_for_same_ssid_are_preserved(self):
        raw = """SSID 1 : Mesh
    Authentication : WPA2-Personal
    BSSID 1 : AA-BB-CC-DD-EE-01
        Signal : 45%
        Channel : 6
    BSSID 2 : aa:bb:cc:dd:ee:02
        Signal : 80%
        Channel : 36
"""
        rows = parse_networks(raw)
        self.assertEqual(len(rows), 2)
        self.assertEqual({row["bssid"] for row in rows},
                         {"aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"})
        self.assertEqual({row["band"] for row in rows}, {"2.4 GHz", "5 GHz/6 GHz"})

    def test_duplicate_bssid_keeps_stronger_signal(self):
        raw = """SSID 1 : Mesh
    BSSID 1 : AA-BB-CC-DD-EE-01
        Signal : 35%
        Channel : 6
    BSSID 2 : aa:bb:cc:dd:ee:01
        Signal : 82%
        Channel : 6
"""
        rows = parse_networks(raw)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["signal_pct"], 82)

    @patch("wifi_recon.services.windows_wifi.run_command")
    def test_scan_fails_clearly_without_managed_interface(self, run):
        from wifi_recon.core.commands import CommandResult
        run.side_effect = [
            CommandResult(["sc"], 0, "STATE : 4 RUNNING", ""),
            CommandResult(["netsh"], 0, "There is no wireless interface on the system.", "")
        ]
        with self.assertRaisesRegex(RuntimeError, "没有可用的托管无线接口"):
            scan_wifi()

    def test_managed_interface_detection_supports_localized_netsh(self):
        from wifi_recon.services.windows_wifi import _has_managed_interface
        self.assertTrue(_has_managed_interface("Name : Wi-Fi"))
        self.assertTrue(_has_managed_interface("名称 : Wi-Fi"))
        self.assertFalse(_has_managed_interface("There is no wireless interface on the system."))

if __name__ == "__main__":
    unittest.main()
