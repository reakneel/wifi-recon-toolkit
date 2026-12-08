import unittest
from unittest.mock import patch

from wifi_recon.services.pcap_review import parse_capture_interfaces, parse_80211_rows, capture_passive_80211


class CaptureInterfaceTests(unittest.TestCase):
    def test_parse_tshark_interfaces(self):
        parsed = parse_capture_interfaces('1. \\Device\\NPF_{ABC}\n2. Wi-Fi: Qualcomm Atheros AR9271\n')
        self.assertEqual(len(parsed), 2)
        self.assertEqual(parsed[1]["id"], 2)
        self.assertIn("AR9271", parsed[1]["name"])

    def test_parse_beacon_and_probe_response_rows(self):
        raw = (
            "0x0008\tOfficeWiFi\tAA:BB:CC:DD:EE:FF\t6\t-48\t2437\n"
            "0x0008\tOfficeWiFi\tAA:BB:CC:DD:EE:FF\t6\t-51\t2437\n"
            "0x0005\tGuest\t11:22:33:44:55:66\t11\t-70\t2462\n"
        )
        parsed = parse_80211_rows(raw)
        self.assertEqual(parsed["frame_count"], 3)
        self.assertEqual(len(parsed["networks"]), 2)
        self.assertEqual(parsed["networks"][0]["beacon_count"], 2)
        self.assertEqual(parsed["networks"][1]["probe_response_count"], 1)

    def test_capture_duration_is_bounded(self):
        with self.assertRaises(ValueError):
            capture_passive_80211(1, "capture.pcapng", 2)

    def test_capture_interface_must_be_positive_integer(self):
        with self.assertRaises(ValueError):
            capture_passive_80211(0, "capture.pcapng", 10)


if __name__ == "__main__":
    unittest.main()
