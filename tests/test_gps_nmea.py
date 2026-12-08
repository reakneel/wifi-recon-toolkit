import unittest

from wifi_recon.services.gps_nmea import parse_nmea_text


class GpsNmeaTests(unittest.TestCase):
    def test_parse_rmc_fix(self):
        sentence = "$GPRMC,123519,A,4807.038,N,01131.000,E,022.4,084.4,230394,003.1,W"
        fixes = parse_nmea_text(sentence)
        self.assertEqual(len(fixes), 1)
        self.assertAlmostEqual(fixes[0]["latitude"], 48.1173, places=4)
        self.assertAlmostEqual(fixes[0]["longitude"], 11.5166667, places=4)
        self.assertEqual(fixes[0]["observed_at"], "1994-03-23T12:35:19+00:00")

    def test_reject_invalid_fix_and_bad_checksum(self):
        inactive = "$GPRMC,123519,V,4807.038,N,01131.000,E,022.4,084.4,230394,003.1,W"
        bad = "$GPRMC,123519,A,4807.038,N,01131.000,E,022.4,084.4,230394,003.1,W*00"
        self.assertEqual(parse_nmea_text(inactive + "\n" + bad), [])

    def test_southern_and_western_coordinates(self):
        sentence = "$GNRMC,123519,A,3350.000,S,15112.000,W,0,0,010126,,,A"
        fix = parse_nmea_text(sentence)[0]
        self.assertLess(fix["latitude"], 0)
        self.assertLess(fix["longitude"], 0)


if __name__ == "__main__":
    unittest.main()
