import unittest
from unittest.mock import patch

from wifi_recon.core.commands import CommandResult
from wifi_recon.services.capture_validation import (
    evaluate_capture_metadata, inspect_capture_stack,
)


class CaptureValidationTests(unittest.TestCase):
    @patch("wifi_recon.services.capture_validation.list_capture_interfaces")
    @patch("wifi_recon.services.capture_validation._tshark_path", return_value="tshark.exe")
    @patch("wifi_recon.services.capture_validation._npcap_dot11_support", return_value=True)
    @patch("wifi_recon.services.capture_validation._is_admin", return_value=True)
    @patch("wifi_recon.services.capture_validation.run_command")
    def test_preflight_requires_dot11_service_npcap_library_and_interfaces(
        self, run, _admin, _dot11, _tshark, interfaces
    ):
        run.side_effect = [
            CommandResult(["sc.exe"], 0, "STATE : 4 RUNNING", ""),
            CommandResult(["tshark.exe", "-v"], 0, "TShark 4.4.0\nNpcap version 1.80", ""),
        ]
        interfaces.return_value = [{
            "id": 4, "name": r"\Device\NPF_{11111111-1111-1111-1111-111111111111}",
            "interface_path": r"\Device\NPF_{11111111-1111-1111-1111-111111111111}",
            "interface_guid": "11111111-1111-1111-1111-111111111111",
        }]
        report = inspect_capture_stack()
        self.assertEqual(report["status"], "ready")
        self.assertTrue(report["monitor_ready"])
        self.assertTrue(report["npcap_loaded"])
        self.assertTrue(report["npcap_service_running"])
        self.assertEqual(len(report["interfaces"]), 1)
        self.assertEqual(report["notes"], [])

    @patch("wifi_recon.services.capture_validation.list_capture_interfaces", return_value=[])
    @patch("wifi_recon.services.capture_validation._tshark_path", return_value="tshark.exe")
    @patch("wifi_recon.services.capture_validation._npcap_dot11_support", return_value=False)
    @patch("wifi_recon.services.capture_validation._is_admin", return_value=False)
    @patch("wifi_recon.services.capture_validation.run_command")
    def test_preflight_reports_missing_raw_option_and_admin(
        self, run, _admin, _dot11, _tshark, _interfaces
    ):
        run.side_effect = [
            CommandResult(["sc.exe"], 0, "STATE : 4 RUNNING", ""),
            CommandResult(["tshark.exe", "-v"], 0, "WinPcap version 4.1.3", ""),
        ]
        report = inspect_capture_stack()
        self.assertEqual(report["status"], "not-ready")
        self.assertFalse(report["monitor_ready"])
        self.assertTrue(any("Dot11Support" in note for note in report["notes"]))
        self.assertTrue(any("Npcap runtime" in note for note in report["notes"]))
        self.assertTrue(any("管理员" in note for note in report["notes"]))

    def test_capture_evidence_verdict_distinguishes_validated_partial_and_zero(self):
        self.assertEqual(
            evaluate_capture_metadata({"frame_count": 5, "networks": [{"bssid": "aa"}]})["status"],
            "validated",
        )
        self.assertEqual(
            evaluate_capture_metadata({"frame_count": 2, "networks": []})["status"],
            "partial",
        )
        self.assertEqual(
            evaluate_capture_metadata({"frame_count": 0, "networks": []})["status"],
            "inconclusive",
        )


if __name__ == "__main__":
    unittest.main()
