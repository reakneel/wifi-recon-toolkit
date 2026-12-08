import unittest

from wifi_recon.services.bluetooth_inventory import parse_bluetooth_devices


class BluetoothInventoryTests(unittest.TestCase):
    def test_parse_single_device_and_mask_identifier(self):
        rows = parse_bluetooth_devices(
            '{"Status":"OK","FriendlyName":"Keyboard","InstanceId":"BTH\\\\DEV_12345678"}')
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["name"], "Keyboard")
        self.assertEqual(rows[0]["device_id_suffix"], "12345678")

    def test_parse_array_and_empty_payload(self):
        rows = parse_bluetooth_devices(
            '[{"Status":"OK","FriendlyName":"Mouse","InstanceId":"id"},'
            '{"Status":"Error","FriendlyName":"Headset","InstanceId":"id2"}]')
        self.assertEqual(len(rows), 2)
        self.assertEqual(parse_bluetooth_devices(""), [])


if __name__ == "__main__":
    unittest.main()
