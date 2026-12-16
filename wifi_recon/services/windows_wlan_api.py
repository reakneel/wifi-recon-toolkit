"""Windows Native WLAN API scan and BSS-list decoding.

WlanScan is asynchronous. This module registers for the ACM scan-complete
notification, waits for that exact interface, then reads its BSS list. It does
not return a pre-scan netsh cache as if it were fresh.
"""
from __future__ import annotations

import ctypes
import os
import threading
import uuid
from datetime import datetime, timedelta, timezone
from ctypes import POINTER, Structure, byref, c_int32, c_uint8, c_uint16, c_uint32, c_uint64, c_void_p
from typing import Iterable

from wifi_recon.core.security_audit import parse_security_information_elements


DWORD = c_uint32
BOOL = c_int32
HANDLE = c_void_p
WLAN_NOTIFICATION_SOURCE_ACM = 0x00000008
WLAN_NOTIFICATION_SOURCE_NONE = 0x00000000
WLAN_NOTIFICATION_ACM_SCAN_COMPLETE = 7
WLAN_NOTIFICATION_ACM_SCAN_FAIL = 8
DOT11_BSS_TYPE_ANY = 3
DOT11_SSID_MAX_LENGTH = 32


class GUID(Structure):
    _fields_ = [
        ("Data1", c_uint32),
        ("Data2", c_uint16),
        ("Data3", c_uint16),
        ("Data4", c_uint8 * 8),
    ]


class DOT11_SSID(Structure):
    _fields_ = [("uSSIDLength", DWORD), ("ucSSID", c_uint8 * DOT11_SSID_MAX_LENGTH)]


class WLAN_RATE_SET(Structure):
    _fields_ = [("uRateSetLength", DWORD), ("usRateSet", c_uint16 * 126)]


class WLAN_BSS_ENTRY(Structure):
    _fields_ = [
        ("dot11Ssid", DOT11_SSID),
        ("uPhyId", DWORD),
        ("dot11Bssid", c_uint8 * 6),
        ("dot11BssType", DWORD),
        ("dot11BssPhyType", DWORD),
        ("lRssi", c_int32),
        ("uLinkQuality", DWORD),
        ("bInRegDomain", c_uint8),
        ("usBeaconPeriod", c_uint16),
        ("ullTimestamp", c_uint64),
        ("ullHostTimestamp", c_uint64),
        ("usCapabilityInformation", c_uint16),
        ("ulChCenterFrequency", DWORD),
        ("wlanRateSet", WLAN_RATE_SET),
        ("ulIeOffset", DWORD),
        ("ulIeSize", DWORD),
    ]


class WLAN_BSS_LIST_HEADER(Structure):
    _fields_ = [("dwTotalSize", DWORD), ("dwNumberOfItems", DWORD)]


class WLAN_NOTIFICATION_DATA(Structure):
    _fields_ = [
        ("NotificationSource", DWORD),
        ("NotificationCode", DWORD),
        ("InterfaceGuid", GUID),
        ("dwDataSize", DWORD),
        ("pData", c_void_p),
    ]


_CALLBACK_FACTORY = getattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE)
WLAN_NOTIFICATION_CALLBACK = _CALLBACK_FACTORY(
    None, POINTER(WLAN_NOTIFICATION_DATA), c_void_p
)


def _guid(value: str) -> GUID:
    try:
        parsed = uuid.UUID(str(value).strip().strip("{}"))
    except (ValueError, AttributeError, TypeError) as exc:
        raise ValueError(f"Windows Interface GUID 无效：{value!r}") from exc
    return GUID.from_buffer_copy(parsed.bytes_le)


def _guid_key(value: GUID) -> bytes:
    return ctypes.string_at(ctypes.byref(value), ctypes.sizeof(GUID))


def channel_from_frequency_khz(frequency_khz: int) -> tuple[int | None, str, int]:
    mhz = round(int(frequency_khz) / 1000)
    if 2412 <= mhz <= 2472:
        return (mhz - 2407) // 5, "2.4 GHz", mhz
    if mhz == 2484:
        return 14, "2.4 GHz", mhz
    if 5000 <= mhz < 5925:
        return (mhz - 5000) // 5, "5 GHz", mhz
    if 5955 <= mhz <= 7115:
        return (mhz - 5950) // 5, "6 GHz", mhz
    return None, "未知", mhz


def _filetime_to_iso(value: int) -> str | None:
    """Convert Windows FILETIME (100 ns since 1601-01-01) to UTC ISO-8601."""
    if not value:
        return None
    unix_seconds = int(value) / 10_000_000 - 11_644_473_600
    try:
        return datetime.fromtimestamp(unix_seconds, timezone.utc).isoformat(timespec="milliseconds")
    except (OverflowError, OSError, ValueError):
        return None


def filter_bss_entries_for_scan(
    rows: list[dict], scan_started_at: datetime, scan_finished_at: datetime,
    start_grace_seconds: float = 1.0, end_grace_seconds: float = 2.0,
) -> tuple[list[dict], int]:
    """Exclude cached BSS entries last observed outside this scan window."""
    fresh = []
    stale_count = 0
    lower = scan_started_at - timedelta(seconds=start_grace_seconds)
    upper = scan_finished_at + timedelta(seconds=end_grace_seconds)
    for source in rows:
        row = dict(source)
        observed_at = row.get("observed_at")
        if not observed_at:
            row["scan_freshness"] = "timestamp-unavailable"
            fresh.append(row)
            continue
        try:
            observed = datetime.fromisoformat(str(observed_at).replace("Z", "+00:00"))
            if observed.tzinfo is None:
                observed = observed.replace(tzinfo=timezone.utc)
        except ValueError:
            row["scan_freshness"] = "timestamp-unavailable"
            fresh.append(row)
            continue
        if lower <= observed <= upper:
            row["scan_freshness"] = "current-scan"
            fresh.append(row)
        else:
            stale_count += 1
    return fresh, stale_count


def parse_bss_entry(entry: WLAN_BSS_ENTRY, information_elements: bytes = b"") -> dict:
    """Convert one WLAN_BSS_ENTRY into an AP row without inventing security data."""
    length = int(entry.dot11Ssid.uSSIDLength)
    if not 0 <= length <= DOT11_SSID_MAX_LENGTH:
        raise ValueError(f"Windows WLAN 返回了无效 SSID 长度：{length} bytes。")
    ssid_bytes = bytes(entry.dot11Ssid.ucSSID[:length])
    if not ssid_bytes:
        ssid = "<隐藏 SSID>"
    else:
        try:
            decoded_ssid = ssid_bytes.decode("utf-8")
        except UnicodeDecodeError:
            decoded_ssid = ""
        if decoded_ssid and decoded_ssid.isprintable():
            ssid = decoded_ssid
        else:
            # SSIDs are opaque octets. Preserve invalid UTF-8 and control bytes
            # in a stable display form rather than truncating or injecting controls.
            ssid = f"<SSID bytes: {ssid_bytes.hex()}>"
    bssid = ":".join(f"{value:02x}" for value in entry.dot11Bssid)
    channel, band, frequency_mhz = channel_from_frequency_khz(entry.ulChCenterFrequency)
    rssi = int(entry.lRssi)
    privacy_enabled = bool(int(entry.usCapabilityInformation) & 0x0010)
    security = parse_security_information_elements(information_elements, privacy_enabled)
    return {
        "ssid": ssid,
        "bssid": bssid,
        "signal": f"{rssi} dBm",
        "signal_dbm": rssi,
        "link_quality_pct": int(entry.uLinkQuality),
        "channel": str(channel) if channel is not None else "未知",
        "channel_num": channel,
        "band": band,
        "frequency_mhz": frequency_mhz,
        **security,
        "beacon_period": int(entry.usBeaconPeriod),
        "bss_type": int(entry.dot11BssType),
        "phy_type": int(entry.dot11BssPhyType),
        "observed_at": _filetime_to_iso(int(entry.ullHostTimestamp)),
        "scan_backend": "windows-wlan-native",
    }


def parse_bss_entries(entries: list[tuple[WLAN_BSS_ENTRY, bytes]]) -> list[dict]:
    """Deduplicate by BSSID, keeping signal and metadata from the latest observation."""
    unique: dict[str, dict] = {}
    for item in entries:
        if isinstance(item, tuple) and len(item) == 2:
            entry, ies = item
        else:
            entry, ies = item, b""
        row = parse_bss_entry(entry, ies)
        bssid = row["bssid"]
        old = unique.get(bssid)
        if old is None:
            unique[bssid] = row
            continue
        old_seen = old.get("observed_at") or ""
        new_seen = row.get("observed_at") or ""
        if new_seen and (not old_seen or new_seen > old_seen):
            if row.get("ssid") == "<隐藏 SSID>" and old.get("ssid") != "<隐藏 SSID>":
                row["ssid"] = old["ssid"]
            if old.get("security_ie_present") and (
                not row.get("security_ie_present")
                or "AKM unknown" in str(row.get("authentication", ""))
            ):
                for field in (
                    "authentication", "encryption", "security_protocols", "akm_suites",
                    "cipher_suites", "privacy_enabled", "security_ie_present",
                ):
                    row[field] = old.get(field)
            unique[bssid] = row
            continue
        if not new_seen and not old_seen and row["signal_dbm"] > old["signal_dbm"]:
            old["signal_dbm"] = row["signal_dbm"]
            old["signal"] = row["signal"]
            old["link_quality_pct"] = row["link_quality_pct"]
        if row.get("security_ie_present") and (
            not old.get("security_ie_present") or "AKM unknown" in str(old.get("authentication", ""))
        ):
            for field in (
                "authentication", "encryption", "security_protocols", "akm_suites",
                "cipher_suites", "privacy_enabled", "security_ie_present",
            ):
                old[field] = row.get(field)
    return list(unique.values())


def _load_wlanapi():
    if os.name != "nt" or not hasattr(ctypes, "WinDLL"):
        raise RuntimeError("Windows Native WLAN API 只能在 Windows 10/11 上运行。")
    api = ctypes.WinDLL("wlanapi.dll")
    api.WlanOpenHandle.argtypes = [DWORD, c_void_p, POINTER(DWORD), POINTER(HANDLE)]
    api.WlanOpenHandle.restype = DWORD
    api.WlanCloseHandle.argtypes = [HANDLE, c_void_p]
    api.WlanCloseHandle.restype = DWORD
    api.WlanRegisterNotification.argtypes = [
        HANDLE, DWORD, BOOL, WLAN_NOTIFICATION_CALLBACK, c_void_p, c_void_p, POINTER(DWORD)
    ]
    api.WlanRegisterNotification.restype = DWORD
    api.WlanScan.argtypes = [HANDLE, POINTER(GUID), c_void_p, c_void_p, c_void_p]
    api.WlanScan.restype = DWORD
    api.WlanGetNetworkBssList.argtypes = [
        HANDLE, POINTER(GUID), c_void_p, DWORD, BOOL, c_void_p, POINTER(c_void_p)
    ]
    api.WlanGetNetworkBssList.restype = DWORD
    api.WlanFreeMemory.argtypes = [c_void_p]
    api.WlanFreeMemory.restype = None
    return api


def _win_error(code: int) -> str:
    try:
        return ctypes.FormatError(int(code)).strip()
    except (AttributeError, OSError):
        return f"Windows WLAN API error {code}"


def scan_managed_interface(
    interface_guid: str, timeout_seconds: float = 8.0, progress_callback=None,
) -> list[dict]:
    """Trigger a real WLAN scan, wait for its completion notification, then read BSS entries."""
    if not 1.0 <= float(timeout_seconds) <= 30.0:
        raise ValueError("Native WLAN 扫描超时必须在 1–30 秒之间。")
    target_guid = _guid(interface_guid)
    scan_started_at = datetime.now(timezone.utc)
    if progress_callback:
        progress_callback("已匹配 Windows WLAN 接口；正在请求驱动执行真实扫描……")
    api = _load_wlanapi()
    handle = HANDLE()
    negotiated_version = DWORD()
    status = api.WlanOpenHandle(2, None, byref(negotiated_version), byref(handle))
    if status != 0:
        raise RuntimeError(f"WlanOpenHandle 失败：{_win_error(status)}")

    scan_complete = threading.Event()
    scan_failed = threading.Event()
    scan_finished = threading.Event()
    failure_reason = {"code": 0}
    target_key = _guid_key(target_guid)

    def on_notification(data_ptr, _context):
        if not data_ptr:
            return
        data = data_ptr.contents
        if data.NotificationSource != WLAN_NOTIFICATION_SOURCE_ACM:
            return
        if _guid_key(data.InterfaceGuid) != target_key:
            return
        if data.NotificationCode == WLAN_NOTIFICATION_ACM_SCAN_COMPLETE:
            scan_complete.set()
            scan_finished.set()
        elif data.NotificationCode == WLAN_NOTIFICATION_ACM_SCAN_FAIL:
            if data.pData:
                failure_reason["code"] = ctypes.cast(data.pData, POINTER(DWORD)).contents.value
            scan_failed.set()
            scan_finished.set()

    callback = WLAN_NOTIFICATION_CALLBACK(on_notification)
    registered = False
    bss_pointer = c_void_p()
    try:
        previous_source = DWORD()
        status = api.WlanRegisterNotification(
            handle, WLAN_NOTIFICATION_SOURCE_ACM, False, callback,
            None, None, byref(previous_source),
        )
        if status != 0:
            raise RuntimeError(f"WlanRegisterNotification 失败：{_win_error(status)}")
        registered = True

        status = api.WlanScan(handle, byref(target_guid), None, None, None)
        if status != 0:
            raise RuntimeError(f"WlanScan 无法启动：{_win_error(status)}")

        if progress_callback:
            progress_callback("WlanScan 已启动；正在等待该接口的扫描完成通知……")
        if not scan_finished.wait(float(timeout_seconds)):
            raise TimeoutError(
                f"网卡 {interface_guid} 在 {timeout_seconds:g} 秒内没有报告 WLAN 扫描完成；"
                "未读取旧缓存作为本次结果。请检查驱动、WLAN AutoConfig 和无线电状态。"
            )
        if scan_failed.is_set():
            reason = failure_reason["code"]
            detail = _win_error(reason) if reason else "驱动未提供 WLAN_REASON_CODE。"
            raise RuntimeError(f"Windows WLAN 驱动报告扫描失败：{detail}")

        status = api.WlanGetNetworkBssList(
            handle, byref(target_guid), None, DOT11_BSS_TYPE_ANY, False, None, byref(bss_pointer)
        )
        if status != 0:
            raise RuntimeError(f"WlanGetNetworkBssList 失败：{_win_error(status)}")
        if not bss_pointer:
            return []

        header = ctypes.cast(bss_pointer, POINTER(WLAN_BSS_LIST_HEADER)).contents
        count = int(header.dwNumberOfItems)
        total_size = int(header.dwTotalSize)
        entry_size = ctypes.sizeof(WLAN_BSS_ENTRY)
        alignment = ctypes.alignment(WLAN_BSS_ENTRY)
        entries_offset = (ctypes.sizeof(WLAN_BSS_LIST_HEADER) + alignment - 1) & ~(alignment - 1)
        entry_stride = (entry_size + alignment - 1) & ~(alignment - 1)
        minimum_size = entries_offset + count * entry_stride
        if count > 4096 or total_size < minimum_size:
            raise RuntimeError(
                f"Windows 返回的 WLAN_BSS_LIST 长度异常：count={count}, total={total_size}, minimum={minimum_size}"
            )
        base_address = bss_pointer.value
        entries = []
        for index in range(count):
            entry_offset = entries_offset + index * entry_stride
            entry_address = base_address + entry_offset
            entry = ctypes.cast(entry_address, POINTER(WLAN_BSS_ENTRY)).contents
            ie_offset = int(entry.ulIeOffset)
            ie_size = int(entry.ulIeSize)
            if ie_size > 2324:
                raise RuntimeError(f"WLAN BSS IE 长度异常：{ie_size} bytes。")
            information_elements = b""
            if ie_size:
                if ie_offset < entry_size or entry_offset + ie_offset + ie_size > total_size:
                    raise RuntimeError(
                        f"WLAN BSS IE 偏移越界：entry={index}, offset={ie_offset}, size={ie_size}, total={total_size}。"
                    )
                information_elements = ctypes.string_at(entry_address + ie_offset, ie_size)
            entries.append((entry, information_elements))
        scan_finished_at = datetime.now(timezone.utc)
        rows = parse_bss_entries(entries)
        fresh_rows, stale_count = filter_bss_entries_for_scan(rows, scan_started_at, scan_finished_at)
        if progress_callback:
            progress_callback(
                f"Windows BSS 列表 {len(rows)} 条：本轮时间窗内 {len(fresh_rows)} 条，过滤旧缓存 {stale_count} 条。"
            )
        return fresh_rows
    finally:
        if bss_pointer:
            api.WlanFreeMemory(bss_pointer)
        if registered:
            previous_source = DWORD()
            api.WlanRegisterNotification(
                handle, WLAN_NOTIFICATION_SOURCE_NONE, False, None,
                None, None, byref(previous_source),
            )
        api.WlanCloseHandle(handle, None)
