import unittest
from wifi_recon.services.windows_wifi import parse_networks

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

if __name__ == "__main__":
    unittest.main()
