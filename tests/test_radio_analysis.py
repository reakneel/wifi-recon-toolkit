import unittest

from wifi_recon.services.radio_analysis import build_radio_summary


class RadioAnalysisTests(unittest.TestCase):
    def test_channel_distribution_and_signal_statistics(self):
        result = build_radio_summary([
            {"channel": "6", "beacon_count": 4, "probe_response_count": 1, "signal_dbm": "-50"},
            {"channel": "6", "beacon_count": 2, "probe_response_count": 0, "signal_dbm": "-70"},
            {"channel": "36", "beacon_count": 3, "probe_response_count": 1, "signal_dbm": "n/a"},
        ])
        self.assertEqual([row["channel"] for row in result["channel_distribution"]], ["6", "36"])
        self.assertEqual(result["channel_distribution"][0]["ap_count"], 2)
        self.assertEqual(result["signal_summary"]["average_dbm"], -60.0)
        self.assertEqual(result["signal_summary"]["sample_count"], 2)

    def test_empty_summary_is_safe(self):
        result = build_radio_summary([])
        self.assertEqual(result["channel_distribution"], [])
        self.assertIsNone(result["signal_summary"]["average_dbm"])


if __name__ == "__main__":
    unittest.main()
