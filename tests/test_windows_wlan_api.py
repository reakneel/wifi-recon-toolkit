import ctypes
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from wifi_recon.services.windows_wlan_api import (
    DWORD, GUID, HANDLE, WLAN_BSS_ENTRY, WLAN_BSS_LIST_HEADER,
    WLAN_NOTIFICATION_DATA, _filetime_to_iso, filter_bss_entries_for_scan,
    parse_bss_entries, parse_bss_entry,
    scan_managed_interface,
)


def make_entry(ssid="Cafe", bssid=(0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01),
               rssi=-55, frequency_khz=2437000, quality=72, host_timestamp=0):
    entry = WLAN_BSS_ENTRY()
    encoded = ssid.encode("utf-8")
    entry.dot11Ssid.uSSIDLength = len(encoded)
    for index, value in enumerate(encoded):
        entry.dot11Ssid.ucSSID[index] = value
    for index, value in enumerate(bssid):
        entry.dot11Bssid[index] = value
    entry.dot11BssType = 1
    entry.dot11BssPhyType = 7
    entry.lRssi = rssi
    entry.uLinkQuality = quality
    entry.usBeaconPeriod = 100
    entry.usCapabilityInformation = 0x0010
    entry.ulChCenterFrequency = frequency_khz
    entry.ullHostTimestamp = host_timestamp
    return entry


class FakeFunction:
    def __init__(self, fn):
        self.fn = fn
        self.argtypes = None
        self.restype = None

    def __call__(self, *args):
        return self.fn(*args)


def make_rsn_ie():
    oui = b"\x00\x0f\xac"
    body = (
        b"\x01\x00" + oui + b"\x04"
        + b"\x01\x00" + oui + b"\x04"
        + b"\x01\x00" + oui + b"\x02"
        + b"\x00\x00"
    )
    return bytes([48, len(body)]) + body


class FakeWlanApi:
    def __init__(self, emit_notification=True, notification_code=7, information_elements=b""):
        self.callback = None
        self.emit_notification = emit_notification
        self.notification_code = notification_code
        self.information_elements = information_elements
        self.buffer = None
        self.bss_query_called = False
        self.WlanOpenHandle = FakeFunction(self.open_handle)
        self.WlanCloseHandle = FakeFunction(lambda *_args: 0)
        self.WlanRegisterNotification = FakeFunction(self.register)
        self.WlanScan = FakeFunction(self.scan)
        self.WlanGetNetworkBssList = FakeFunction(self.get_bss)
        self.WlanFreeMemory = FakeFunction(lambda *_args: None)

    def open_handle(self, _version, _reserved, negotiated, handle_out):
        ctypes.cast(negotiated, ctypes.POINTER(DWORD)).contents.value = 2
        ctypes.cast(handle_out, ctypes.POINTER(HANDLE)).contents.value = 0x1234
        return 0

    def register(self, _handle, source, _ignore, callback, _context, _reserved, _previous):
        if source == 0x8:
            self.callback = callback
        return 0

    def scan(self, _handle, guid_ptr, _ssid, _ie, _reserved):
        if self.emit_notification:
            notification = WLAN_NOTIFICATION_DATA()
            notification.NotificationSource = 0x8
            notification.NotificationCode = self.notification_code
            ctypes.memmove(
                ctypes.byref(notification.InterfaceGuid),
                guid_ptr,
                ctypes.sizeof(GUID),
            )
            self.callback(ctypes.byref(notification), None)
        return 0

    def get_bss(self, _handle, _guid, _ssid, _bss_type, _secured, _reserved, output):
        self.bss_query_called = True
        entry = make_entry()
        header_size = ctypes.sizeof(WLAN_BSS_LIST_HEADER)
        entry_size = ctypes.sizeof(WLAN_BSS_ENTRY)
        if self.information_elements:
            entry.ulIeOffset = entry_size
            entry.ulIeSize = len(self.information_elements)
        total_size = header_size + entry_size + len(self.information_elements)
        self.buffer = ctypes.create_string_buffer(total_size)
        header = WLAN_BSS_LIST_HEADER.from_buffer(self.buffer)
        header.dwTotalSize = total_size
        header.dwNumberOfItems = 1
        ctypes.memmove(
            ctypes.addressof(self.buffer) + header_size,
            ctypes.byref(entry),
            entry_size,
        )
        if self.information_elements:
            ctypes.memmove(
                ctypes.addressof(self.buffer) + header_size + entry_size,
                self.information_elements,
                len(self.information_elements),
            )
        ctypes.cast(output, ctypes.POINTER(ctypes.c_void_p)).contents.value = ctypes.addressof(self.buffer)
        return 0


class NativeWlanBssTests(unittest.TestCase):
    def test_wlan_bss_entry_matches_windows_abi_layout(self):
        self.assertEqual(ctypes.sizeof(WLAN_BSS_ENTRY), 360)
        self.assertEqual(WLAN_BSS_ENTRY.ullTimestamp.offset, 72)
        self.assertEqual(WLAN_BSS_ENTRY.ullHostTimestamp.offset, 80)
        self.assertEqual(WLAN_BSS_ENTRY.ulIeOffset.offset, 352)
        self.assertEqual(WLAN_BSS_ENTRY.ulIeSize.offset, 356)

    def test_non_utf8_ssid_bytes_are_preserved_instead_of_replaced(self):
        entry = make_entry(ssid="")
        raw_ssid = bytes([255, 254, 129])
        entry.dot11Ssid.uSSIDLength = len(raw_ssid)
        for index, value in enumerate(raw_ssid):
            entry.dot11Ssid.ucSSID[index] = value
        row = parse_bss_entry(entry)
        self.assertEqual(row["ssid"], "<非 UTF-8 SSID: fffe81>")

    def test_ssid_control_bytes_are_rendered_as_hex(self):
        entry = make_entry(ssid="")
        raw_ssid = bytes([65, 0, 66])
        entry.dot11Ssid.uSSIDLength = len(raw_ssid)
        for index, value in enumerate(raw_ssid):
            entry.dot11Ssid.ucSSID[index] = value
        self.assertEqual(parse_bss_entry(entry)["ssid"], "<SSID bytes: 410042>")

    def test_invalid_ssid_length_is_rejected_instead_of_truncated(self):
        entry = make_entry(ssid="")
        entry.dot11Ssid.uSSIDLength = 33
        with self.assertRaisesRegex(ValueError, "无效 SSID 长度"):
            parse_bss_entry(entry)

    def test_bss_entry_decodes_ssid_bssid_rssi_channel_and_privacy(self):
        row = parse_bss_entry(make_entry())
        self.assertEqual(row["ssid"], "Cafe")
        self.assertEqual(row["bssid"], "aa:bb:cc:dd:ee:01")
        self.assertEqual(row["signal_dbm"], -55)
        self.assertEqual(row["link_quality_pct"], 72)
        self.assertEqual(row["channel_num"], 6)
        self.assertEqual(row["frequency_mhz"], 2437)
        self.assertEqual(row["band"], "2.4 GHz")
        self.assertTrue(row["privacy_enabled"])
        self.assertEqual(row["authentication"], "Legacy Privacy")
        self.assertEqual(row["encryption"], "Unknown")

    def test_bss_list_deduplicates_same_bssid_by_strongest_rssi(self):
        rows = parse_bss_entries([
            make_entry(rssi=-72),
            make_entry(rssi=-44),
        ])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["signal_dbm"], -44)

    def test_filetime_timestamp_and_current_scan_window_filter(self):
        started = datetime(2026, 12, 14, 0, 0, 0, tzinfo=timezone.utc)
        finished = started + timedelta(seconds=8)
        filetime = int((started.timestamp() + 11_644_473_600 + 3) * 10_000_000)
        observed_at = _filetime_to_iso(filetime)
        self.assertTrue(observed_at.startswith("2026-12-14T00:00:03"))
        rows, stale = filter_bss_entries_for_scan([
            {"bssid": "aa:bb:cc:dd:ee:01", "observed_at": observed_at},
            {"bssid": "aa:bb:cc:dd:ee:02", "observed_at": "2026-12-13T23:59:00+00:00"},
            {"bssid": "aa:bb:cc:dd:ee:03", "observed_at": None},
        ], started, finished)
        self.assertEqual(len(rows), 2)
        self.assertEqual(stale, 1)
        self.assertEqual(rows[0]["scan_freshness"], "current-scan")
        self.assertEqual(rows[1]["scan_freshness"], "timestamp-unavailable")

    def test_duplicate_bss_prefers_latest_observation_and_matching_signal(self):
        started = datetime(2026, 12, 14, 0, 0, 0, tzinfo=timezone.utc)
        old_filetime = int((started.timestamp() + 11_644_473_600 - 30) * 10_000_000)
        new_filetime = int((started.timestamp() + 11_644_473_600 + 5) * 10_000_000)
        rows = parse_bss_entries([
            make_entry(rssi=-40, host_timestamp=old_filetime),
            make_entry(rssi=-55, host_timestamp=new_filetime),
        ])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["signal_dbm"], -55)
        self.assertTrue(rows[0]["observed_at"].startswith("2026-12-14T00:00:05"))

    def test_frequency_to_channel_mapping_for_24_5_and_6_ghz(self):
        from wifi_recon.services.windows_wlan_api import channel_from_frequency_khz
        self.assertEqual(channel_from_frequency_khz(2437000), (6, "2.4 GHz", 2437))
        self.assertEqual(channel_from_frequency_khz(5180000), (36, "5 GHz", 5180))
        self.assertEqual(channel_from_frequency_khz(5955000), (1, "6 GHz", 5955))

    @patch("wifi_recon.services.windows_wlan_api._load_wlanapi")
    def test_native_scan_waits_for_completion_then_reads_bss_list(self, load_api):
        api = FakeWlanApi(information_elements=make_rsn_ie())
        load_api.return_value = api
        rows = scan_managed_interface("11111111-1111-1111-1111-111111111111", timeout_seconds=1)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["ssid"], "Cafe")
        self.assertEqual(rows[0]["authentication"], "WPA2-Personal")
        self.assertEqual(rows[0]["encryption"], "CCMP")
        self.assertTrue(api.bss_query_called)

    @patch("wifi_recon.services.windows_wlan_api._load_wlanapi")
    def test_native_scan_timeout_does_not_return_cached_bss_list(self, load_api):
        api = FakeWlanApi(emit_notification=False)
        load_api.return_value = api
        with self.assertRaisesRegex(TimeoutError, "未读取旧缓存"):
            scan_managed_interface("11111111-1111-1111-1111-111111111111", timeout_seconds=1)
        self.assertFalse(api.bss_query_called)

    @patch("wifi_recon.services.windows_wlan_api._load_wlanapi")
    def test_native_scan_failure_notification_is_reported(self, load_api):
        api = FakeWlanApi(emit_notification=True, notification_code=8)
        load_api.return_value = api
        with self.assertRaisesRegex(RuntimeError, "报告扫描失败"):
            scan_managed_interface("11111111-1111-1111-1111-111111111111", timeout_seconds=1)
        self.assertFalse(api.bss_query_called)


if __name__ == "__main__":
    unittest.main()
