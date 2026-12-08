import unittest

from wifi_recon.services.windows_wifi import AccessPointInventory, parse_networks


class InventoryTests(unittest.TestCase):
    def test_same_ssid_multi_bssid(self):
        rows = parse_networks("""SSID 1 : Mesh
    Authentication : WPA2-Personal
    BSSID 1 : aa-bb-cc-dd-ee-01
        Signal : 45%
        Channel : 6
    BSSID 2 : aa-bb-cc-dd-ee-02
        Signal : 80%
        Channel : 36
""")
        self.assertEqual(len(rows), 2)
        self.assertEqual({x["band"] for x in rows}, {"2.4 GHz", "5 GHz/6 GHz"})

    def test_merge_tracks_first_last_seen_and_count(self):
        inventory = AccessPointInventory()
        inventory.merge_scan([{"ssid": "Mesh", "bssid": "aa:bb:cc:dd:ee:ff"}],
                             "2026-12-09T01:00:00+00:00")
        rows = inventory.merge_scan(
            [{"ssid": "Mesh", "bssid": "AA-BB-CC-DD-EE-FF", "signal_pct": 80}],
            "2026-12-09T01:05:00+00:00")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["scan_count"], 2)
        self.assertEqual(rows[0]["first_seen"], "2026-12-09T01:00:00+00:00")
        self.assertEqual(rows[0]["last_seen"], "2026-12-09T01:05:00+00:00")

    def test_anonymous_rows_are_replaced_on_next_scan(self):
        inventory = AccessPointInventory()
        first = inventory.merge_scan(
            [{"ssid": "Hidden-ish", "bssid": None}], "2026-12-09T01:00:00+00:00")
        self.assertEqual(len(first), 1)
        self.assertEqual(first[0]["identity_confidence"], "unknown")
        second = inventory.merge_scan(
            [{"ssid": "Another", "bssid": None}], "2026-12-09T01:05:00+00:00")
        self.assertEqual(len(second), 1)
        self.assertEqual(second[0]["ssid"], "Another")

    def test_inventory_keeps_distinct_bssids(self):
        inventory = AccessPointInventory()
        rows = inventory.merge_scan([
            {"ssid": "Mesh", "bssid": "aa:bb:cc:dd:ee:01"},
            {"ssid": "Mesh", "bssid": "aa:bb:cc:dd:ee:02"},
        ], "2026-12-09T01:00:00+00:00")
        self.assertEqual(len(rows), 2)


if __name__ == "__main__":
    unittest.main()
