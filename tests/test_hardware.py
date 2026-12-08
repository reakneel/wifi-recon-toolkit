import unittest
from wifi_recon.services.hardware import assess_wireless_hardware, parse_adapter_inventory

ADAPTERS = '''Name : WLAN
InterfaceDescription : Intel(R) Wi-Fi 6 AX200 160MHz
Status : Up
MacAddress : aa:bb:cc:dd:ee:ff

Name : WLAN 2
InterfaceDescription : Qualcomm Atheros AR9271 Wireless Network Adapter
Status : Not Present
MacAddress :
'''
CAPS = '''接口名称: WLAN
网络监视模式 : 不支持
'''
PROFILE = {"ar9271": {"monitor_mode_confirmed": True,
                      "confirmation_note": "用户实机验证"}}

class HardwareTests(unittest.TestCase):
    def test_inventory(self):
        rows = parse_adapter_inventory(ADAPTERS)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[1]["status"], "Not Present")

    def test_ax200_not_monitor_but_ar9271_user_confirmed(self):
        result = assess_wireless_hardware(ADAPTERS, CAPS, PROFILE)
        self.assertFalse(result["monitor_mode_supported"])
        self.assertFalse(result["ar9271_present"])
        self.assertTrue(result["ar9271_monitor_mode_confirmed"])
        self.assertEqual(result["ar9271_state"], "disabled_or_not_enumerated")
        self.assertIn("不代表不支持", result["next_step"])
        self.assertIn("用户已验证支持", result["findings"][1]["monitor_mode"])

    def test_ar9271_present(self):
        adapters = ADAPTERS.replace("Status : Not Present", "Status : Disconnected")
        result = assess_wireless_hardware(adapters, CAPS, PROFILE)
        self.assertTrue(result["ar9271_present"])
        self.assertEqual(result["ar9271_state"], "present")
        self.assertIn("已启用", result["next_step"])

    def test_table_inventory_format(self):
        table = "Name                       InterfaceDescription                             Status\n" \
                "WLAN                       Intel(R) Wi-Fi 6 AX200 160MHz                    Up\n" \
                "WLAN 2                     Qualcomm Atheros AR9271 Wireless Network Adapter Not Present\n"
        rows = parse_adapter_inventory(table)
        self.assertEqual(len(rows), 2)
        self.assertIn("AR9271", rows[1]["description"])
        self.assertEqual(rows[1]["status"], "Not Present")

if __name__ == "__main__":
    unittest.main()
