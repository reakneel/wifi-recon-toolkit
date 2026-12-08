import unittest
from wifi_recon.core.audit import classify_security

class AuditTests(unittest.TestCase):
    def test_wep(self):
        self.assertEqual(classify_security("WEP")["level"], "CRITICAL")
    def test_wpa2(self):
        self.assertEqual(classify_security("WPA2-Personal", "CCMP")["level"], "MEDIUM")
    def test_wpa3(self):
        self.assertEqual(classify_security("WPA3-Personal")["level"], "LOW")
    def test_open(self):
        self.assertEqual(classify_security("Open", "None")["level"], "HIGH")

if __name__ == "__main__":
    unittest.main()
