import unittest
from unittest.mock import patch

from wifi_recon.core.commands import CommandResult
from wifi_recon.services.radio_analysis import (
    analyze_80211_capture, parse_management_subtype_counts,
    summarize_radio_observations,
)


class RadioAnalysisTests(unittest.TestCase):
    def test_channel_distribution_and_rssi_are_derived_from_observations(self):
        summary = summarize_radio_observations({
            "frame_count": 3,
            "networks": [
                {
                    "bssid": "aa:bb:cc:dd:ee:01", "channel_num": 6,
                    "beacon_count": 2, "probe_response_count": 1,
                    "signal_samples_dbm": [-50, -54],
                },
                {
                    "bssid": "aa:bb:cc:dd:ee:02", "channel_num": 6,
                    "beacon_count": 1, "probe_response_count": 0,
                    "signal_samples_dbm": [-60],
                },
                {
                    "bssid": "aa:bb:cc:dd:ee:03", "channel_num": None,
                    "beacon_count": 1, "probe_response_count": 0,
                    "signal_samples_dbm": [],
                },
            ],
        })
        self.assertEqual(summary["frame_count"], 3)
        self.assertEqual(summary["ap_count"], 3)
        self.assertEqual(summary["channel_distribution"], [{
            "band": "未知", "channel": 6, "ap_count": 2, "beacon_count": 3, "probe_response_count": 1,
        }])
        self.assertEqual(summary["signal_summary"], {
            "sample_count": 3, "average_dbm": -54.7,
            "minimum_dbm": -60, "maximum_dbm": -50,
        })
        self.assertIn("不是空口占用率", summary["interpretation"])

    def test_management_subtype_parser_counts_all_management_subtypes(self):
        counts = parse_management_subtype_counts(
            "0x0000\n0x0008\n0x0008\n0x000c\ninvalid\n"
        )
        self.assertEqual(counts, [
            {"value": "0x0000", "name": "Association Request", "count": 1},
            {"value": "0x0008", "name": "Beacon", "count": 2},
            {"value": "0x000c", "name": "Deauthentication", "count": 1},
        ])

    def test_missing_radiotap_samples_remain_unknown(self):
        summary = summarize_radio_observations({
            "frame_count": 1,
            "networks": [{
                "bssid": "aa:bb:cc:dd:ee:01", "channel_num": 1,
                "beacon_count": 1, "probe_response_count": 0,
                "signal_samples_dbm": [],
            }],
        })
        self.assertEqual(summary["signal_summary"]["sample_count"], 0)
        self.assertIsNone(summary["signal_summary"]["average_dbm"])

    @patch("wifi_recon.services.radio_analysis._tshark_path", return_value="tshark.exe")
    @patch("wifi_recon.services.radio_analysis.run_command")
    def test_analyzes_capture_fields_and_protocol_hierarchy(self, run, _tshark):
        fields = (
            "0x0008\tCafe\taa:bb:cc:dd:ee:01\t6\t-48\t2437\n"
            "0x0005\tCafe\taa:bb:cc:dd:ee:01\t6\t-52\t2437"
        )
        run.side_effect = [
            CommandResult(["tshark.exe"], 0, fields, ""),
            CommandResult(["tshark.exe"], 0, "0x0008\n0x0008\n0x000c", ""),
            CommandResult(["tshark.exe"], 0, "Protocol Hierarchy: ieee80211", ""),
        ]
        result = analyze_80211_capture("capture.pcapng")
        self.assertEqual(result["frame_count"], 2)
        self.assertEqual(result["management_frame_count"], 3)
        self.assertEqual(result["management_subtype_counts"], [
            {"value": "0x0008", "name": "Beacon", "count": 2},
            {"value": "0x000c", "name": "Deauthentication", "count": 1},
        ])
        self.assertEqual(result["ap_count"], 1)
        self.assertEqual(result["channel_distribution"][0]["channel"], 6)
        self.assertEqual(result["signal_summary"]["average_dbm"], -50.0)
        self.assertIn("Protocol Hierarchy", result["protocol_summary"])


if __name__ == "__main__":
    unittest.main()
