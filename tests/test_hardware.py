import json
import unittest
from unittest.mock import patch

from wifi_recon.services.hardware import (
    enumerate_windows_adapters, parse_windows_adapter_inventory,
)


PAYLOAD = {
    "cim_adapters": [
        {
            "name": "Wi-Fi",
            "description": "Intel(R) Wi-Fi 6 AX200 160MHz",
            "status_code": 2,
            "mac": "AA:BB:CC:DD:EE:01",
            "interface_guid": "{11111111-1111-1111-1111-111111111111}",
            "pnp_device_id": r"PCI\VEN_8086&DEV_2723",
            "physical_adapter": True,
            "net_enabled": True,
            "manufacturer": "Intel",
            "source": "Win32_NetworkAdapter",
        },
        {
            "name": "",
            "description": "Qualcomm Atheros AR9271 Wireless Network Adapter",
            "status_code": 5,
            "mac": "AA:BB:CC:DD:EE:02",
            "interface_guid": "{22222222-2222-2222-2222-222222222222}",
            "pnp_device_id": r"USB\VID_0CF3&PID_9271",
            "physical_adapter": True,
            "net_enabled": False,
            "manufacturer": "Qualcomm Atheros",
            "source": "Win32_NetworkAdapter",
        },
    ],
    "net_adapters": [
        {
            "name": "Wi-Fi",
            "description": "Intel(R) Wi-Fi 6 AX200 160MHz",
            "status": "Up",
            "mac": "AA:BB:CC:DD:EE:01",
            "if_index": 12,
            "interface_guid": "{11111111-1111-1111-1111-111111111111}",
            "hardware_interface": True,
            "virtual": False,
            "pnp_device_id": r"PCI\VEN_8086&DEV_2723",
            "source": "Get-NetAdapter",
        }
    ],
    "pnp_devices": [
        {
            "status": "Error",
            "friendly_name": "Qualcomm Atheros AR9271 Wireless Network Adapter",
            "instance_id": r"USB\VID_0CF3&PID_9271",
            "pnp_class": "Net",
            "source": "Get-PnpDevice",
        }
    ],
    "pnp_drivers": [
        {
            "device_id": r"USB\VID_0CF3&PID_9271",
            "driver_name": "Qualcomm Atheros AR9271 Wireless Network Adapter",
            "driver_version": "10.0.0.355",
            "driver_provider": "Qualcomm Atheros Communications Inc.",
            "driver_date": "2021-03-15",
            "driver_inf": "netathrx.inf",
        }
    ],
}


class HardwareInventoryTests(unittest.TestCase):
    def test_merges_cim_netadapter_and_pnp_using_stable_ids(self):
        rows = parse_windows_adapter_inventory(PAYLOAD)
        self.assertEqual(len(rows), 2)
        ax = next(row for row in rows if "AX200" in row["description"])
        ar = next(row for row in rows if "AR9271" in row["description"])
        self.assertEqual(ax["name"], "Wi-Fi")
        self.assertEqual(ax["if_index"], 12)
        self.assertEqual(ax["interface_guid"], "11111111-1111-1111-1111-111111111111")
        self.assertTrue(ax["is_wireless"])
        self.assertTrue(ax["is_physical"])
        self.assertIn("Get-NetAdapter", ax["sources"])
        self.assertEqual(ar["status"], "Hardware disabled")
        self.assertTrue(ar["is_wireless"])
        self.assertTrue(ar["is_physical"])
        self.assertEqual(ar["pnp_status"], "Error")
        self.assertEqual(ar["driver_version"], "10.0.0.355")
        self.assertEqual(ar["driver_provider"], "Qualcomm Atheros Communications Inc.")
        self.assertIn("Win32_PnPSignedDriver", ar["sources"])

    def test_identifies_wireless_adapter_from_windows_hardware_type_even_without_wifi_name(self):
        rows = parse_windows_adapter_inventory({
            "cim_adapters": [{
                "name": "Network Connection 3",
                "description": "Generic Network Adapter",
                "adapter_type_id": 9,
                "physical_adapter": True,
                "pnp_device_id": r"PCI\\VEN_1234&DEV_5678",
            }],
        })
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0]["is_wireless"])
        self.assertTrue(rows[0]["is_physical"])

    def test_unknown_physical_and_virtual_flags_remain_unknown(self):
        rows = parse_windows_adapter_inventory({
            "cim_adapters": [{
                "name": "Wi-Fi",
                "description": "Generic Wireless Adapter",
                "adapter_type_id": 9,
                "interface_guid": "{33333333-3333-3333-3333-333333333333}",
            }],
        })
        self.assertTrue(rows[0]["is_wireless"])
        self.assertIsNone(rows[0]["is_physical"])
        self.assertIsNone(rows[0]["is_virtual"])

    def test_accepts_json_payload(self):
        rows = parse_windows_adapter_inventory(json.dumps(PAYLOAD))
        self.assertEqual(len(rows), 2)

    def test_preserves_unmatched_pnp_device_names(self):
        rows = parse_windows_adapter_inventory({
            "cim_adapters": [],
            "net_adapters": [],
            "pnp_devices": [{
                "status": "OK",
                "friendly_name": "USB Wireless Adapter",
            "instance_id": r"USB\VID_0CF3&PID_9271",
                "pnp_class": "Net",
            }],
        })
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["display_name"], "USB Wireless Adapter")
        self.assertTrue(rows[0]["is_wireless"])

    @patch("wifi_recon.services.hardware.run_command")
    def test_live_enumerator_uses_powershell_and_parses_json(self, run):
        from wifi_recon.core.commands import CommandResult
        run.return_value = CommandResult(["powershell.exe"], 0, json.dumps(PAYLOAD), "")
        rows = enumerate_windows_adapters()
        self.assertEqual(len(rows), 2)
        self.assertEqual(run.call_args.args[0][0], "powershell.exe")


if __name__ == "__main__":
    unittest.main()
