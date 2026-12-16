import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wifi_recon.core.commands import CommandResult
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

    @patch("wifi_recon.services.radio_analysis.analyze_80211_capture", return_value={"frame_count": 1, "networks": []})
    @patch("wifi_recon.services.pcap_review._tshark_path", return_value="tshark.exe")
    @patch("wifi_recon.services.pcap_review._wlanhelper_path", return_value="WlanHelper.exe")
    @patch("wifi_recon.services.pcap_review._require_npcap_raw_80211", return_value=[])
    @patch("wifi_recon.services.pcap_review._is_admin", return_value=True)
    @patch("wifi_recon.services.pcap_review.run_command")
    def test_capture_sets_and_verifies_monitor_mode_and_channel(
        self, run, _admin, _preflight, _helper, _tshark, analyze
    ):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "capture.pcapng"

            def command(args, timeout=None):
                if args[0] == "WlanHelper.exe":
                    if args[2] == "modes":
                        return CommandResult(args, 0, "managed, monitor", "")
                    if args[2:4] == ["mode", "monitor"]:
                        return CommandResult(args, 0, "monitor", "")
                    if args[2] == "mode":
                        return CommandResult(args, 0, "monitor", "")
                    if args[2:4] == ["channel", "6"]:
                        return CommandResult(args, 0, "Success", "")
                    if args[2] == "channel":
                        return CommandResult(args, 0, "6", "")
                if args[0] == "tshark.exe":
                    Path(args[-1]).write_bytes(b"x" * 64)
                    return CommandResult(args, 0, "", "")
                raise AssertionError(args)

            run.side_effect = command
            interface = r"\Device\NPF_{11111111-1111-1111-1111-111111111111}"
            result = capture_passive_80211(interface, str(output), 5, 6)
            self.assertEqual(result["frame_count"], 1)
            self.assertTrue(output.exists())
            self.assertEqual(run.call_count, 6)
            analyze.assert_called_once()
            analyzed_path = Path(analyze.call_args.args[0])
            self.assertEqual(analyzed_path.parent.resolve(), output.parent.resolve())
            self.assertNotEqual(analyzed_path, output.resolve())

    @patch("wifi_recon.services.radio_analysis.analyze_80211_capture", side_effect=RuntimeError("invalid capture"))
    @patch("wifi_recon.services.pcap_review._tshark_path", return_value="tshark.exe")
    @patch("wifi_recon.services.pcap_review._wlanhelper_path", return_value="WlanHelper.exe")
    @patch("wifi_recon.services.pcap_review._require_npcap_raw_80211", return_value=[])
    @patch("wifi_recon.services.pcap_review._is_admin", return_value=True)
    @patch("wifi_recon.services.pcap_review.run_command")
    def test_unparseable_nonempty_capture_does_not_replace_existing_destination(
        self, run, _admin, _preflight, _helper, _tshark, analyze
    ):
        def command(args, timeout=None):
            if args[0] == "WlanHelper.exe":
                if args[2] == "modes":
                    return CommandResult(args, 0, "managed, monitor", "")
                if args[2:4] == ["mode", "monitor"]:
                    return CommandResult(args, 0, "Success", "")
                if args[2] == "mode":
                    return CommandResult(args, 0, "monitor", "")
                if args[2:4] == ["channel", "6"]:
                    return CommandResult(args, 0, "Success", "")
                if args[2] == "channel":
                    return CommandResult(args, 0, "6", "")
            if args[0] == "tshark.exe":
                Path(args[-1]).write_bytes(b"x" * 64)
                return CommandResult(args, 0, "", "")
            raise AssertionError(args)

        run.side_effect = command
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "existing.pcapng"
            original = b"previous-valid-capture"
            output.write_bytes(original)
            interface = r"\Device\NPF_{11111111-1111-1111-1111-111111111111}"
            with self.assertRaisesRegex(RuntimeError, "invalid capture"):
                capture_passive_80211(interface, str(output), 5, 6)
            self.assertEqual(output.read_bytes(), original)
            analyze.assert_called_once()
            self.assertFalse(Path(analyze.call_args.args[0]).exists())

    @patch("wifi_recon.services.radio_analysis.analyze_80211_capture")
    @patch("wifi_recon.services.pcap_review._tshark_path", return_value="tshark.exe")
    @patch("wifi_recon.services.pcap_review._wlanhelper_path", return_value="WlanHelper.exe")
    @patch("wifi_recon.services.pcap_review._require_npcap_raw_80211", return_value=[])
    @patch("wifi_recon.services.pcap_review._is_admin", return_value=True)
    @patch("wifi_recon.services.pcap_review.run_command")
    def test_empty_new_capture_does_not_reuse_or_destroy_existing_destination(
        self, run, _admin, _preflight, _helper, _tshark, analyze
    ):
        run.side_effect = [
            CommandResult(["WlanHelper"], 0, "managed, monitor", ""),
            CommandResult(["WlanHelper"], 0, "Success", ""),
            CommandResult(["WlanHelper"], 0, "monitor", ""),
            CommandResult(["WlanHelper"], 0, "Success", ""),
            CommandResult(["WlanHelper"], 0, "6", ""),
            CommandResult(["tshark.exe"], 0, "", ""),
        ]
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "existing.pcapng"
            original = b"previous-valid-capture"
            output.write_bytes(original)
            interface = r"\Device\NPF_{11111111-1111-1111-1111-111111111111}"
            with self.assertRaisesRegex(RuntimeError, "文件为空"):
                capture_passive_80211(interface, str(output), 5, 6)
            self.assertEqual(output.read_bytes(), original)
            analyze.assert_not_called()

    @patch("wifi_recon.services.pcap_review._is_admin", return_value=True)
    @patch("wifi_recon.services.pcap_review._require_npcap_raw_80211", return_value=[])
    @patch("wifi_recon.services.pcap_review._wlanhelper_path", return_value="WlanHelper.exe")
    @patch("wifi_recon.services.pcap_review.run_command")
    def test_capture_refuses_channel_when_driver_readback_disagrees(
        self, run, _helper, _preflight, _admin
    ):
        from wifi_recon.core.commands import CommandResult
        run.side_effect = [
            CommandResult(["WlanHelper"], 0, "managed, monitor", ""),
            CommandResult(["WlanHelper"], 0, "monitor", ""),
            CommandResult(["WlanHelper"], 0, "monitor", ""),
            CommandResult(["WlanHelper"], 0, "Success", ""),
            CommandResult(["WlanHelper"], 0, "11", ""),
        ]
        with tempfile.TemporaryDirectory() as directory:
            interface = r"\Device\NPF_{11111111-1111-1111-1111-111111111111}"
            with patch("wifi_recon.services.pcap_review._tshark_path", return_value="tshark.exe"):
                with self.assertRaisesRegex(RuntimeError, "回读不一致"):
                    capture_passive_80211(interface, str(Path(directory) / "capture.pcapng"), 5, 6)

    def test_band_uses_captured_frequency_to_disambiguate_6ghz_channel_numbers(self):
        raw = (
            "0x0008\tSixGhz\taa:bb:cc:dd:ee:01\t1\t-45\t5955\n"
            "0x0008\tFiveGhz\taa:bb:cc:dd:ee:02\t36\t-50\t5180"
        )
        parsed = parse_80211_rows(raw)
        self.assertEqual(parsed["networks"][0]["band"], "6 GHz")
        self.assertEqual(parsed["networks"][1]["band"], "5 GHz")

    def test_passive_beacon_fields_include_decoded_security_metadata(self):
        raw = "0x0008\tOffice\taa:bb:cc:dd:ee:ff\t6\t-48\t2437\t1\t2\t4\t4\t\t\t"
        parsed = parse_80211_rows(raw)
        self.assertEqual(parsed["frame_count"], 1)
        self.assertEqual(parsed["networks"][0]["authentication"], "WPA2-Personal")
        self.assertEqual(parsed["networks"][0]["encryption"], "CCMP")

    def test_capture_duration_is_bounded(self):
        with self.assertRaises(ValueError):
            capture_passive_80211(1, "capture.pcapng", 2)

    def test_capture_interface_must_be_positive_integer(self):
        with self.assertRaises(ValueError):
            capture_passive_80211(0, "capture.pcapng", 10)


if __name__ == "__main__":
    unittest.main()
