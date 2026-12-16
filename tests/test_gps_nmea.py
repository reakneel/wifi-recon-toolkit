import tempfile
import unittest
from pathlib import Path

from wifi_recon.services.gps_nmea import parse_nmea_file, parse_nmea_line, parse_nmea_text


def sentence(body: str) -> str:
    checksum = 0
    for char in body:
        checksum ^= ord(char)
    return f"${body}*{checksum:02X}"


class NmeaGpsTests(unittest.TestCase):
    def test_parses_valid_rmc_coordinates_and_utc_timestamp(self):
        fix = parse_nmea_line("$GPRMC,123519,A,4807.038,N,01131.000,E,022.4,084.4,230394,003.1,W*6A")
        self.assertAlmostEqual(fix["latitude"], 48.1173, places=5)
        self.assertAlmostEqual(fix["longitude"], 11.5166667, places=5)
        self.assertEqual(fix["observed_at"], "1994-03-23T12:35:19.000+00:00")
        self.assertEqual(fix["speed_knots"], 22.4)
        self.assertEqual(fix["course_deg"], 84.4)

    def test_south_and_west_coordinates_are_negative(self):
        fix = parse_nmea_line(sentence("GNRMC,000001.50,A,3350.000,S,15112.000,W,0.0,0.0,141226,,,A"))
        self.assertLess(fix["latitude"], 0)
        self.assertLess(fix["longitude"], 0)
        self.assertEqual(fix["observed_at"], "2026-12-14T00:00:01.500+00:00")

    def test_invalid_checksum_and_void_fix_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "校验和"):
            parse_nmea_line("$GPRMC,123519,A,4807.038,N,01131.000,E,022.4,084.4,230394,003.1,W*00")
        with self.assertRaisesRegex(ValueError, "不是有效定位"):
            parse_nmea_line(sentence("GPRMC,123519,V,4807.038,N,01131.000,E,0.0,0.0,230394,,,A"))

    def test_rejects_wrong_hemisphere_and_out_of_range_pole_coordinates(self):
        with self.assertRaisesRegex(ValueError, "半球标记"):
            parse_nmea_line(sentence("GPRMC,123519,A,4807.038,W,01131.000,E,0,0,230394,,,A"))
        with self.assertRaisesRegex(ValueError, "地理范围"):
            parse_nmea_line(sentence("GPRMC,123519,A,9000.001,N,01131.000,E,0,0,230394,,,A"))
        with self.assertRaisesRegex(ValueError, "地理范围"):
            parse_nmea_line(sentence("GPRMC,123519,A,4807.038,N,18000.001,E,0,0,230394,,,A"))

    def test_rejects_non_finite_coordinate_speed_and_course_values(self):
        with self.assertRaisesRegex(ValueError, "分钟字段"):
            parse_nmea_line(sentence("GPRMC,123519,A,48nan,N,01131.000,E,0,0,230394,,,A"))
        with self.assertRaisesRegex(ValueError, "速度字段"):
            parse_nmea_line(sentence("GPRMC,123519,A,4807.038,N,01131.000,E,nan,0,230394,,,A"))
        with self.assertRaisesRegex(ValueError, "航向字段"):
            parse_nmea_line(sentence("GPRMC,123519,A,4807.038,N,01131.000,E,0,361,230394,,,A"))

    def test_text_import_keeps_valid_fixes_and_reports_rejected_lines(self):
        valid = sentence("GPRMC,123519,A,4807.038,N,01131.000,E,022.4,084.4,230394,,,A")
        invalid = "$GPRMC,123519,A,4807.038,N,01131.000,E,022.4,084.4,230394,,,A*00"
        gga = sentence("GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,")
        report = parse_nmea_text("\n".join([valid, invalid, gga]))
        self.assertEqual(len(report["fixes"]), 1)
        self.assertEqual(report["lines_read"], 3)
        self.assertEqual(report["rejected_count"], 1)
        self.assertEqual(report["latest"], report["fixes"][0])

    def test_file_import_uses_utf8_and_records_source_path(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "track.nmea"
            path.write_text(sentence("GPRMC,123519,A,4807.038,N,01131.000,E,0,0,230394,,,A"), encoding="utf-8")
            report = parse_nmea_file(path)
            self.assertEqual(len(report["fixes"]), 1)
            self.assertEqual(report["source_file"], str(path))


if __name__ == "__main__":
    unittest.main()
