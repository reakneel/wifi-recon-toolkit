import unittest
from unittest.mock import patch

from wifi_recon.services.capture_validation import (
    evaluate_capture_metadata, inspect_capture_stack,
)


class CaptureValidationTests(unittest.TestCase):
    def test_zero_frames_are_inconclusive_not_failure(self):
        result = evaluate_capture_metadata({"frame_count": 0, "networks": []})
        self.assertEqual(result["status"], "inconclusive")
        self.assertIn("不能据此断言", result["detail"])

    def test_frames_without_channel_are_partial(self):
        result = evaluate_capture_metadata({
            "frame_count": 2,
            "networks": [{"channel": "未知", "signal_dbm": "-50"}],
        })
        self.assertEqual(result["status"], "partial")

    def test_channel_metadata_validates_capture(self):
        result = evaluate_capture_metadata({
            "frame_count": 3,
            "networks": [{"channel": "6", "signal_dbm": "-51"}],
        })
        self.assertEqual(result["status"], "validated")
        self.assertEqual(result["channels"], ["6"])

    @patch("wifi_recon.services.capture_validation.shutil.which", return_value=None)
    def test_missing_tshark_is_blocked(self, _which):
        result = inspect_capture_stack()
        self.assertEqual(result["status"], "blocked")
        self.assertIsNone(result["tshark"])


if __name__ == "__main__":
    unittest.main()
