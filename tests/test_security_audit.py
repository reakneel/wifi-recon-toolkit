import unittest

from wifi_recon.core.security_audit import (
    audit_security, parse_security_information_elements, parse_tshark_security_fields,
)


def suite(oui: bytes, value: int) -> bytes:
    return oui + bytes([value])


def rsn_ie(akm_types=(2,), cipher_type=4) -> bytes:
    oui = b"\x00\x0f\xac"
    body = (
        b"\x01\x00"
        + suite(oui, cipher_type)
        + b"\x01\x00" + suite(oui, cipher_type)
        + len(akm_types).to_bytes(2, "little")
        + b"".join(suite(oui, value) for value in akm_types)
        + b"\x00\x00"
    )
    return bytes([48, len(body)]) + body


def wpa_ie() -> bytes:
    oui = b"\x00\x50\xf2"
    body = (
        oui + b"\x01"
        + b"\x01\x00"
        + suite(oui, 2)
        + b"\x01\x00" + suite(oui, 2)
        + b"\x01\x00" + suite(oui, 2)
    )
    return bytes([221, len(body)]) + body


class SecurityAuditTests(unittest.TestCase):
    def test_rsn_psk_and_ccmp_are_identified_as_wpa2_personal(self):
        result = parse_security_information_elements(rsn_ie(), privacy_enabled=True)
        self.assertEqual(result["authentication"], "WPA2-Personal")
        self.assertEqual(result["encryption"], "CCMP")
        self.assertEqual(result["security_protocols"], ["RSN"])
        self.assertEqual(audit_security(result["authentication"], result["encryption"])["level"], "MEDIUM")

    def test_tshark_human_readable_akm_and_cipher_names_are_parsed(self):
        result = parse_tshark_security_fields(
            privacy_value="1",
            rsn_akm_value="PSK",
            rsn_pairwise_value="CCMP",
            rsn_group_value="CCMP",
        )
        self.assertEqual(result["authentication"], "WPA2-Personal")
        self.assertEqual(result["encryption"], "CCMP")
        transition = parse_tshark_security_fields(
            privacy_value="1",
            rsn_akm_value="PSK, SAE",
            rsn_pairwise_value="CCMP",
            rsn_group_value="CCMP",
        )
        self.assertEqual(transition["authentication"], "WPA2/WPA3 Transition")

    def test_tshark_long_suite_names_do_not_match_shorter_prefixes(self):
        result = parse_tshark_security_fields(
            privacy_value="1",
            rsn_akm_value="FT-SAE",
            rsn_pairwise_value="CCMP-256",
            rsn_group_value="CCMP-256",
        )
        self.assertEqual(result["authentication"], "WPA3-Personal")
        self.assertEqual(result["encryption"], "CCMP-256")

    def test_tshark_rsn_cipher_without_akm_is_not_mislabelled_legacy_privacy(self):
        result = parse_tshark_security_fields(
            privacy_value="1",
            rsn_pairwise_value="CCMP",
            rsn_group_value="CCMP",
        )
        self.assertEqual(result["authentication"], "RSN (AKM unknown)")
        self.assertEqual(result["encryption"], "CCMP")
        self.assertEqual(result["security_protocols"], ["RSN"])

    def test_rsn_version_alone_preserves_unknown_security_protocol(self):
        result = parse_tshark_security_fields(
            privacy_value="1", rsn_version_value="1",
        )
        self.assertEqual(result["authentication"], "RSN (AKM unknown)")
        self.assertEqual(result["security_protocols"], ["RSN"])

    def test_suite_b_enterprise_akms_are_classified_as_wpa3_enterprise(self):
        suite_b = parse_security_information_elements(rsn_ie((11,), 4), privacy_enabled=True)
        suite_b_192 = parse_security_information_elements(rsn_ie((12,), 10), privacy_enabled=True)
        self.assertEqual(suite_b["authentication"], "WPA3-Enterprise")
        self.assertEqual(suite_b_192["authentication"], "WPA3-Enterprise-192")
        self.assertEqual(audit_security(suite_b["authentication"], suite_b["encryption"])["level"], "LOW")
        self.assertEqual(audit_security(suite_b_192["authentication"], suite_b_192["encryption"])["level"], "LOW")

    def test_tshark_suite_b_enterprise_akms_are_classified_as_wpa3(self):
        suite_b = parse_tshark_security_fields("1", "11", "CCMP", "CCMP")
        suite_b_192 = parse_tshark_security_fields("1", "12", "GCMP-256", "GCMP-256")
        self.assertEqual(suite_b["authentication"], "WPA3-Enterprise")
        self.assertEqual(suite_b_192["authentication"], "WPA3-Enterprise-192")

    def test_sae_is_identified_as_wpa3(self):
        result = parse_security_information_elements(rsn_ie((8,), 4), privacy_enabled=True)
        self.assertEqual(result["authentication"], "WPA3-Personal")
        self.assertEqual(audit_security(result["authentication"], result["encryption"])["level"], "LOW")

    def test_psk_and_sae_transition_mode_is_preserved(self):
        result = parse_security_information_elements(rsn_ie((2, 8), 4), privacy_enabled=True)
        self.assertEqual(result["authentication"], "WPA2/WPA3 Transition")

    def test_wpa_vendor_ie_is_not_mislabelled_as_wpa2(self):
        result = parse_security_information_elements(wpa_ie(), privacy_enabled=True)
        self.assertEqual(result["authentication"], "WPA-Personal")
        self.assertEqual(result["encryption"], "TKIP")
        self.assertEqual(audit_security(result["authentication"], result["encryption"])["level"], "HIGH")

    def test_open_and_legacy_privacy_are_distinguished(self):
        opened = parse_security_information_elements(b"", privacy_enabled=False)
        legacy = parse_security_information_elements(b"", privacy_enabled=True)
        self.assertEqual(opened["authentication"], "Open")
        self.assertEqual(legacy["authentication"], "Legacy Privacy")
        self.assertEqual(audit_security(opened["authentication"], opened["encryption"])["level"], "HIGH")
        self.assertEqual(audit_security(legacy["authentication"], legacy["encryption"])["level"], "MEDIUM")

    def test_tshark_security_fields_decode_wpa3_transition_and_privacy(self):
        result = parse_tshark_security_fields("1", "2,8", "4", "4", "", "", "")
        self.assertEqual(result["authentication"], "WPA2/WPA3 Transition")
        self.assertEqual(result["encryption"], "CCMP")
        self.assertEqual(audit_security(result["authentication"], result["encryption"])["level"], "MEDIUM")
        opened = parse_tshark_security_fields("0", "", "", "", "", "", "")
        self.assertEqual(opened["authentication"], "Open")
        self.assertEqual(opened["encryption"], "None")

    def test_rsn_presence_with_missing_akm_remains_unknown_not_legacy_or_open(self):
        result = parse_tshark_security_fields("1", "", "", "", "", "", "", "1")
        self.assertEqual(result["authentication"], "RSN (AKM unknown)")
        self.assertEqual(result["security_protocols"], ["RSN"])
        self.assertEqual(audit_security(result["authentication"], result["encryption"])["level"], "UNKNOWN")

    def test_malformed_ie_is_not_treated_as_open(self):
        result = parse_security_information_elements(bytes([48, 20, 1, 0]), privacy_enabled=True)
        self.assertEqual(result["authentication"], "Legacy Privacy")
        self.assertNotEqual(audit_security(result["authentication"], result["encryption"])["level"], "HIGH")


if __name__ == "__main__":
    unittest.main()
