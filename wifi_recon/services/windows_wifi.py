"""Windows WLAN discovery and access-point inventory helpers.

The WLAN scan path intentionally uses Windows' managed WLAN interface (netsh,
which fronts the Native Wi-Fi API). Monitor-mode adapters are handled by the
separate Npcap capture service and are not treated as WLAN-managed interfaces.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Iterable

from wifi_recon.core.commands import run_command

LABELS = {
    "signal": ("Signal", "信号"),
    "channel": ("Channel", "信道"),
    "authentication": ("Authentication", "身份验证", "验证"),
    "encryption": ("Encryption", "加密"),
    "radio": ("Radio type", "无线电类型"),
}


def _value(line: str, aliases: Iterable[str]):
    for alias in aliases:
        match = re.match(rf"^\s*{re.escape(alias)}\s*:\s*(.*?)\s*$", line, re.I)
        if match:
            return match.group(1).strip()
    return None


def _channel_band(channel: int | None) -> str:
    if channel is None:
        return "未知"
    return "2.4 GHz" if 1 <= channel <= 14 else "5 GHz/6 GHz"


def _normalise_bssid(value: str | None) -> str | None:
    if not value:
        return None
    return value.strip().lower().replace("-", ":")


def parse_networks(text: str) -> list[dict]:
    """Return one AP row per BSSID, preserving same-SSID multi-radio APs."""
    networks: list[dict] = []
    current: dict | None = None
    bssid_data: dict | None = None

    def save_bssid():
        if current is None:
            return
        row = dict(current)
        if bssid_data:
            row.update(bssid_data)
        row["bssid"] = _normalise_bssid(row.get("bssid"))
        signal_match = re.search(r"(\d+)\s*%", row.get("signal", ""))
        channel_match = re.search(r"\d+", row.get("channel", ""))
        row["signal_pct"] = int(signal_match.group(1)) if signal_match else None
        row["channel_num"] = int(channel_match.group(0)) if channel_match else None
        row["band"] = _channel_band(row["channel_num"])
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
    no_bssid: list[dict] = []
    for row in networks:
        key = row.get("bssid")
        if not key:
            no_bssid.append(row)
            continue
        old = unique.get(key)
        if old is None or (row.get("signal_pct") or -1) > (old.get("signal_pct") or -1):
            unique[key] = row
    return list(unique.values()) + no_bssid


def _check_wlan_service() -> None:
    service = run_command(["sc", "query", "WlanSvc"], timeout=10)
    if service.returncode == 0 and "STOPPED" in service.stdout.upper():
        raise RuntimeError("Windows WLAN AutoConfig（WlanSvc）未运行。请在 services.msc 中启动 WLAN AutoConfig 后重试。")


def _has_managed_interface(output: str) -> bool:
    """Recognise the interface-name field in English and Chinese netsh output."""
    return bool(re.search(r"^\s*(?:Name|名称)\s*:", output, re.I | re.M))


def scan_wifi() -> tuple[list[dict], str]:
    """Run a managed WLAN scan and return normalised AP rows plus raw output."""
    _check_wlan_service()
    interfaces = run_command(["netsh", "wlan", "show", "interfaces"], timeout=15)
    if interfaces.returncode != 0:
        raise RuntimeError(interfaces.stderr or interfaces.stdout or "无法读取 Windows WLAN 接口状态。")
    if not _has_managed_interface(interfaces.stdout):
        raise RuntimeError(
            "Windows WLAN API 当前没有可用的托管无线接口。请检查 WLAN AutoConfig、无线网卡驱动和设备启用状态。"
            "AR9271 若处于 Monitor Mode，通常应通过 Npcap/TShark 被动捕获路径使用，而不是 netsh WLAN 扫描。"
        )
    result = run_command(["netsh", "wlan", "show", "networks", "mode=bssid"], timeout=35)
    if result.returncode != 0:
        detail = result.stderr or result.stdout or "netsh WLAN 扫描失败。"
        raise RuntimeError(f"Windows WLAN 扫描失败（退出码 {result.returncode}）：{detail}")
    rows = parse_networks(result.stdout)
    if not rows and not re.search(r"There are\s+\d+\s+networks|没有可用的无线网络|没有找到任何网络", result.stdout, re.I):
        raise RuntimeError("扫描命令已执行，但输出中没有可识别的 AP 数据。请检查 WLAN 驱动和系统语言格式；原始输出可在诊断中查看。")
    return rows, result.stdout


class AccessPointInventory:
    """Session-scoped AP inventory, deduplicated by BSSID (not SSID)."""

    def __init__(self):
        self._records: dict[str, dict] = {}
        self._anonymous: list[dict] = []

    def merge_scan(self, rows: Iterable[dict], observed_at: str | None = None) -> list[dict]:
        timestamp = observed_at or datetime.now(timezone.utc).isoformat(timespec="seconds")
        # Anonymous observations have no stable radio identity. Keep only the
        # latest scan's anonymous rows instead of accumulating duplicates across
        # scans or pretending that SSID alone uniquely identifies an AP.
        self._anonymous = []
        for source in rows:
            row = dict(source)
            bssid = _normalise_bssid(row.get("bssid"))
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


def get_interfaces():
    result = run_command(["netsh", "wlan", "show", "interfaces"])
    return result.stdout or result.stderr


def get_profiles():
    # Profile names only; saved credentials are never extracted.
    result = run_command(["netsh", "wlan", "show", "profiles"])
    return result.stdout or result.stderr
