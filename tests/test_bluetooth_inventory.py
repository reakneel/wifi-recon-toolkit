import unittest
from types import SimpleNamespace
from unittest.mock import patch

from wifi_recon.services.bluetooth_inventory import scan_nearby_ble


class FakeScanner:
    def __init__(self, detection_callback, scanning_mode):
        self.callback = detection_callback
        self.scanning_mode = scanning_mode
        self.stopped = False

    async def start(self):
        device = SimpleNamespace(address="AA:BB:CC:DD:EE:FF", name="BLE fallback name")
        advertisement = SimpleNamespace(
            local_name="Nearby sensor",
            rssi=-67,
            service_uuids=["180F", "180A"],
            manufacturer_data={76: b"\x01\x02"},
            tx_power=-4,
        )
        self.callback(device, advertisement)

    async def stop(self):
        self.stopped = True


class BluetoothInventoryTests(unittest.TestCase):
    @patch("wifi_recon.services.bluetooth_inventory.asyncio.sleep", new=lambda _seconds: _no_wait())
    @patch("wifi_recon.services.bluetooth_inventory._bleak_scanner_class")
    def test_passive_ble_scan_returns_real_advertisement_metadata(self, scanner_class):
        scanner_holder = {}

        def factory(**kwargs):
            scanner = FakeScanner(**kwargs)
            scanner_holder["scanner"] = scanner
            return scanner

        scanner_class.side_effect = factory
        with patch("wifi_recon.services.bluetooth_inventory.os.name", "nt"):
            rows = scan_nearby_ble(1.0)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["name"], "Nearby sensor")
        self.assertEqual(rows[0]["address"], "AA:BB:CC:DD:EE:FF")
        self.assertEqual(rows[0]["rssi"], -67)
        self.assertEqual(rows[0]["scan_mode"], "passive")
        self.assertEqual(rows[0]["manufacturer_data"]["76"], "0102")
        self.assertTrue(scanner_holder["scanner"].stopped)

    @patch("wifi_recon.services.bluetooth_inventory._bleak_scanner_class")
    def test_no_advertisements_returns_empty_list(self, scanner_class):
        class EmptyScanner:
            def __init__(self, detection_callback, scanning_mode):
                self.callback = detection_callback
                self.scanning_mode = scanning_mode

            async def start(self):
                return None

            async def stop(self):
                return None

        scanner_class.return_value = EmptyScanner(None, "passive")
        with patch("wifi_recon.services.bluetooth_inventory.os.name", "nt"), patch(
            "wifi_recon.services.bluetooth_inventory.asyncio.sleep", new=lambda _seconds: _no_wait()
        ):
            self.assertEqual(scan_nearby_ble(1.0), [])

    def test_rejects_invalid_scan_duration(self):
        with patch("wifi_recon.services.bluetooth_inventory.os.name", "nt"):
            with self.assertRaisesRegex(ValueError, "1–60"):
                scan_nearby_ble(0)


async def _no_wait():
    return None


if __name__ == "__main__":
    unittest.main()
