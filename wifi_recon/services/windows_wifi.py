"""Real Windows WLAN and Npcap-based passive Wi-Fi discovery."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Iterable

from wifi_recon.core.commands import run_command
from wifi_recon.services.hardware import enumerate_windows_adapters
from wifi_recon.services.pcap_review import _wlanhelper_path, scan_monitor_adapter
from wifi_recon.services.windows_wlan_api import scan_managed_interface


LABELS = {
    "signal": ("Signal", "信号", "シグナル"),
    "channel": ("Channel", "信道", "チャネル"),
    "authentication": ("Authentication", "身份验证", "验证", "認証"),
    "encryption": ("Encryption", "加密", "暗号化"),
    "radio": ("Radio type", "无线电类型", "無線の種類"),
}


def _value(line: str, aliases: Iterable[str]):
    for alias in aliases:
        match = re.match(rf"^\s*{re.escape(alias)}\s*:\s*(.*?)\s*$", line, re.I)
        if match:
            return match.group(1).strip()
    return None


def _normal_guid(value: str | None) -> str:
    return str(value or "").strip().strip("{}").casefold()


def parse_networks(text: str) -> list[dict]:
    """Parse netsh output into one row per BSSID; keep SSID-level security fields."""
    networks: list[dict] = []
    current: dict | None = None
    bssid_data: dict | None = None

    def save_bssid():
        if current is None:
            return
        row = dict(current)
        if bssid_data:
            row.update(bssid_data)
        bssid = str(row.get("bssid") or "").strip().lower().replace("-", ":")
        row["bssid"] = bssid or None
        signal_match = re.search(r"(\d+)\s*%", row.get("signal", ""))
        channel_match = re.search(r"\d+", row.get("channel", ""))
        row["signal_pct"] = int(signal_match.group(1)) if signal_match else None
        row["channel_num"] = int(channel_match.group(0)) if channel_match else None
        row["band"] = ("2.4 GHz" if 1 <= row["channel_num"] <= 14 else
                       "5 GHz/6 GHz" if row["channel_num"] else "未知")
        networks.append(row)

    def save_network():
        nonlocal current, bssid_data
        if current is not None:
            save_bssid()
        current, bssid_data = None, None

    for line in text.splitlines():
        match = re.match(r"^\s*SSID\s+\d+\s*:\s*(.*)$", line, re.I)
        if match:
            save_network()
            current = {"ssid": match.group(1).strip() or "(隐藏 SSID)"}
            continue
        if current is None:
            continue
        match = re.match(r"^\s*BSSID\s+\d+\s*:\s*(.*)$", line, re.I)
        if match:
            if bssid_data is not None:
                save_bssid()
            bssid_data = {"bssid": match.group(1).strip()}
            continue
        target = bssid_data if bssid_data is not None else current
        for key, aliases in LABELS.items():
            value = _value(line, aliases)
            if value is not None:
                target[key] = value
                break

    save_network()
    unique: dict[str, dict] = {}
    anonymous: list[dict] = []
    for row in networks:
        bssid = row.get("bssid")
        if not bssid:
            anonymous.append(row)
            continue
        previous = unique.get(bssid)
        if previous is None or (row.get("signal_pct") or -1) > (previous.get("signal_pct") or -1):
            unique[bssid] = row
    return list(unique.values()) + anonymous


def parse_managed_interfaces(text: str) -> list[dict]:
    """Parse netsh WLAN interface blocks without relying on the OS language."""
    aliases = {
        "name": ("Name", "名称", "名前"),
        "description": ("Description", "描述", "説明"),
        "guid": ("GUID",),
        "state": ("State", "状态", "状態"),
        "physical_address": ("Physical address", "物理地址", "物理アドレス"),
    }
    interfaces: list[dict] = []
    current: dict | None = None
    for line in text.splitlines():
        found = None
        for key, labels in aliases.items():
            found = _value(line, labels)
            if found is not None:
                if key == "name":
                    if current:
                        interfaces.append(current)
                    current = {}
                if current is not None:
                    current[key] = found
                break
    if current:
        interfaces.append(current)
    for item in interfaces:
        item["guid"] = _normal_guid(item.get("guid"))
    return interfaces


def find_managed_interface(adapter: dict, interfaces: list[dict] | None = None) -> dict | None:
    if interfaces is None:
        result = run_command(["netsh", "wlan", "show", "interfaces"], timeout=15)
        if result.returncode != 0:
            return None
        interfaces = parse_managed_interfaces(result.stdout)
    guid = _normal_guid(adapter.get("interface_guid"))
    name = str(adapter.get("name") or "").casefold()
    if guid:
        matches = [item for item in interfaces if item.get("guid") == guid]
    else:
        matches = [
            item for item in interfaces
            if name and str(item.get("name") or "").casefold() == name
        ]
    return matches[0] if len(matches) == 1 else None


def _check_wlan_service() -> None:
    service = run_command(["sc.exe", "query", "WlanSvc"], timeout=10)
    if service.returncode == 0 and "STOPPED" in service.stdout.upper():
        raise RuntimeError(
            "Windows WLAN AutoConfig（WlanSvc）未运行。请启动该服务，或选择 Npcap Monitor 扫描后端。"
        )


def _scan_managed(
    adapter: dict, interface: dict, progress_callback=None,
) -> tuple[list[dict], str]:
    """Use WlanScan completion notification and WlanGetNetworkBssList for fresh AP data."""
    if progress_callback:
        progress_callback("正在检查 WLAN AutoConfig 服务……")
    _check_wlan_service()
    name = str(interface.get("name") or adapter.get("name") or "").strip()
    guid = _normal_guid(adapter.get("interface_guid") or interface.get("guid"))
    if not guid:
        raise RuntimeError(f"托管网卡 {name or '未知'} 没有 Interface GUID，无法调用 Native WLAN API。")
    if progress_callback:
        rows = scan_managed_interface(guid, timeout_seconds=8.0, progress_callback=progress_callback)
    else:
        rows = scan_managed_interface(guid, timeout_seconds=8.0)
    for row in rows:
        row["scan_backend"] = "windows-wlan-native"
        row["interface_name"] = name
        row["interface_guid"] = guid
    message = (
        f"扫描后端：Windows Native WLAN API · 接口：{name} · "
        f"扫描完成通知已收到 · 读取 {len(rows)} 个本轮 BSSID。"
    )
    if not rows:
        message += " 本轮时间窗内没有新的 BSS 观测；未使用旧缓存填充结果。"
    return rows, message


def _monitor_mode_active(adapter: dict) -> bool:
    """Read the selected adapter's current Npcap mode when WlanHelper is available."""
    guid = str(adapter.get("interface_guid") or "").strip().strip("{}")
    if not guid:
        return False
    try:
        helper = _wlanhelper_path()
        result = run_command([helper, guid, "mode"], timeout=10)
    except (OSError, RuntimeError):
        return False
    return result.returncode == 0 and "monitor" in (result.stdout + result.stderr).casefold()


def _monitor_mode_supported(adapter: dict) -> bool:
    guid = str(adapter.get("interface_guid") or "").strip().strip("{}")
    if not guid:
        return False
    try:
        helper = _wlanhelper_path()
        result = run_command([helper, guid, "modes"], timeout=10)
    except (OSError, RuntimeError):
        return False
    return result.returncode == 0 and "monitor" in (result.stdout + result.stderr).casefold()


def scan_wifi(
    adapter: dict | None = None, backend: str = "auto",
    monitor_channels=range(1, 15), dwell_seconds: float = 1.5,
    progress_callback=None,
) -> tuple[list[dict], str]:
    """Scan the selected physical adapter using its real available backend."""
    if adapter is None:
        candidates = [
            item for item in enumerate_windows_adapters()
            if item.get("is_wireless")
            and item.get("is_physical") is True
            and item.get("is_virtual") is not True
        ]
        if not candidates:
            raise RuntimeError("没有枚举到可用的无线网卡。请先刷新真实网卡清单并检查驱动/设备管理器。")
        adapter = candidates[0]

    if adapter.get("is_wireless") is not True:
        raise RuntimeError(
            f"所选设备 {adapter.get('display_name')} 未被识别为无线网卡；请不要对虚拟/有线网卡发起 Wi-Fi 扫描。"
        )
    if adapter.get("is_physical") is not True or adapter.get("is_virtual") is True:
        raise RuntimeError(
            f"所选设备 {adapter.get('display_name') or adapter.get('description')} 的物理硬件身份未通过 Windows 元数据确认；"
            "请刷新网卡清单并选择 Windows 明确标记为物理硬件的无线网卡。"
        )
    status = str(adapter.get("status") or adapter.get("pnp_status") or "").casefold()
    if "disabled" in status or "not present" in status or "hardware not present" in status:
        raise RuntimeError(
            f"所选网卡 {adapter.get('display_name')} 当前状态为 {adapter.get('status') or adapter.get('pnp_status')}。"
            "请在 Windows 设备管理器中启用/连接该网卡，再刷新硬件清单。"
        )
    selected_backend = backend.casefold()
    if selected_backend not in {"auto", "managed", "monitor"}:
        raise ValueError("扫描后端必须是 auto、managed 或 monitor。")
    managed = find_managed_interface(adapter)
    monitor_active = _monitor_mode_active(adapter)

    if selected_backend == "managed":
        if monitor_active:
            raise RuntimeError("所选网卡当前已处于 Npcap Monitor Mode，不能走 Windows WLAN 托管扫描；请选择 Monitor 后端。")
        if not managed:
            raise RuntimeError(
                f"网卡 {adapter.get('display_name')} 当前没有对应的 Windows WLAN 托管接口。"
                "如果它处于 Monitor Mode，请选择 Npcap Monitor 后端。"
            )
        if progress_callback:
            progress_callback(f"正在通过 Windows WLAN API 扫描 {managed.get('name') or managed.get('guid')}……")
        result = _scan_managed(adapter, managed, progress_callback) if progress_callback else _scan_managed(adapter, managed)
        if progress_callback:
            progress_callback(f"Windows WLAN 扫描完成：本轮识别 {len(result[0])} 个 BSSID。")
        return result

    if selected_backend == "monitor":
        return scan_monitor_adapter(
            adapter, channels=monitor_channels, dwell_seconds=dwell_seconds,
            progress_callback=progress_callback,
        )

    if managed and not monitor_active:
        if progress_callback:
            progress_callback(f"正在通过 Windows WLAN API 扫描 {managed.get('name') or managed.get('guid')}……")
        try:
            result = _scan_managed(adapter, managed, progress_callback) if progress_callback else _scan_managed(adapter, managed)
        except Exception as managed_error:
            if not _monitor_mode_supported(adapter):
                raise
            if progress_callback:
                progress_callback(
                    "Windows WLAN 托管扫描失败，驱动支持 Monitor Mode；正在尝试 Npcap 被动扫描……"
                )
            try:
                rows, raw = scan_monitor_adapter(
                    adapter, channels=monitor_channels, dwell_seconds=dwell_seconds,
                    progress_callback=progress_callback,
                )
            except Exception as monitor_error:
                raise RuntimeError(
                    f"Windows WLAN 托管扫描失败：{managed_error}\n"
                    f"Npcap Monitor 回退也失败：{monitor_error}"
                ) from monitor_error
            return rows, (
                f"Windows WLAN 托管扫描失败，已回退到 Npcap Monitor：{managed_error}\n\n{raw}"
            )
        if progress_callback:
            progress_callback(f"Windows WLAN 扫描完成：本轮识别 {len(result[0])} 个 BSSID。")
        return result

    return scan_monitor_adapter(
        adapter, channels=monitor_channels, dwell_seconds=dwell_seconds,
        progress_callback=progress_callback,
    )

def get_interfaces():
    """Return actual adapter records for the UI, not a preformatted placeholder."""
    return enumerate_windows_adapters()


def get_profiles():
    # Profile names only; saved credentials are never extracted.
    result = run_command(["netsh", "wlan", "show", "profiles"])
    return result.stdout or result.stderr


class AccessPointInventory:
    """Session-scoped AP inventory, deduplicated by BSSID (not SSID)."""

    def __init__(self):
        self._records: dict[str, dict] = {}
        self._anonymous: list[dict] = []

    def merge_scan(self, rows: Iterable[dict], observed_at: str | None = None) -> list[dict]:
        timestamp = observed_at or datetime.now(timezone.utc).isoformat(timespec="seconds")
        self._anonymous = []
        for source in rows:
            row = dict(source)
            bssid = str(row.get("bssid") or "").strip().lower().replace("-", ":")
            if not bssid:
                row.setdefault("first_seen", timestamp)
                row["last_seen"] = timestamp
                row["scan_count"] = 1
                row["identity_confidence"] = "unknown"
                self._anonymous.append(row)
                continue
            existing = self._records.get(bssid)
            if existing is None:
                row["first_seen"] = timestamp
                row["scan_count"] = 1
            else:
                row = {**existing, **row}
                row["first_seen"] = existing["first_seen"]
                row["scan_count"] = existing["scan_count"] + 1
            row["bssid"] = bssid
            row["last_seen"] = timestamp
            self._records[bssid] = row
        return self.snapshot()

    def snapshot(self) -> list[dict]:
        return sorted(
            [dict(x) for x in self._records.values()] + [dict(x) for x in self._anonymous],
            key=lambda x: (x.get("ssid", "").casefold(), x.get("bssid") or ""),
        )

    def __len__(self) -> int:
        return len(self._records) + len(self._anonymous)
