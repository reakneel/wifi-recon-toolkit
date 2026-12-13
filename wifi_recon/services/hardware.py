"""Reliable Windows network-adapter inventory.

Do not infer hardware from a hard-coded model name or localized table output.
The inventory combines CIM, NetAdapter and PnP records using PnP instance IDs
and interface GUIDs, retaining the original Windows names and identifiers.
"""
from __future__ import annotations

import json
import re
from typing import Any

from wifi_recon.core.commands import run_command


POWERSHELL_INVENTORY = r"""
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$netAdapters = @()
if (Get-Command Get-NetAdapter -ErrorAction SilentlyContinue) {
  $netAdapters = @(Get-NetAdapter -IncludeHidden | ForEach-Object {
    [pscustomobject]@{
      name = [string]$_.Name
      description = [string]$_.InterfaceDescription
      status = [string]$_.Status
      mac = [string]$_.MacAddress
      if_index = $_.ifIndex
      interface_guid = [string]$_.InterfaceGuid
      hardware_interface = $_.HardwareInterface
      virtual = $_.Virtual
      ndis_physical_medium = [string]$_.NdisPhysicalMedium
      pnp_device_id = [string]$_.PnPDeviceID
      driver_info = [string]$_.DriverInformation
      source = 'Get-NetAdapter'
    }
  })
}
$cimAdapters = @(Get-CimInstance Win32_NetworkAdapter | ForEach-Object {
  [pscustomobject]@{
    name = [string]$_.NetConnectionID
    description = [string]$_.Name
    status_code = $_.NetConnectionStatus
    mac = [string]$_.MACAddress
    interface_guid = [string]$_.GUID
    pnp_device_id = [string]$_.PNPDeviceID
    physical_adapter = $_.PhysicalAdapter
    net_enabled = $_.NetEnabled
    service_name = [string]$_.ServiceName
    manufacturer = [string]$_.Manufacturer
    adapter_type = [string]$_.AdapterType
    adapter_type_id = $_.AdapterTypeID
    source = 'Win32_NetworkAdapter'
  }
})
$pnpDevices = @()
if (Get-Command Get-PnpDevice -ErrorAction SilentlyContinue) {
  $pnpDevices = @(Get-PnpDevice -Class Net -PresentOnly:$false | ForEach-Object {
    [pscustomobject]@{
      status = [string]$_.Status
      friendly_name = [string]$_.FriendlyName
      instance_id = [string]$_.InstanceId
      pnp_class = [string]$_.Class
      source = 'Get-PnpDevice'
    }
  })
}
$driverRecords = @(Get-CimInstance Win32_PnPSignedDriver -Filter "DeviceClass='NET'" | ForEach-Object {
  [pscustomobject]@{
    device_id = [string]$_.DeviceID
    driver_name = [string]$_.DeviceName
    driver_version = [string]$_.DriverVersion
    driver_provider = [string]$_.DriverProviderName
    driver_date = [string]$_.DriverDate
    driver_inf = [string]$_.InfName
    source = 'Win32_PnPSignedDriver'
  }
})
@{net_adapters=$netAdapters; cim_adapters=$cimAdapters; pnp_devices=$pnpDevices; pnp_drivers=$driverRecords} |
  ConvertTo-Json -Depth 6 -Compress
"""


def _as_list(value: Any) -> list[dict]:
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]
    return []


def _norm(value: Any) -> str:
    return str(value or "").strip().casefold()


def _guid(value: Any) -> str:
    return str(value or "").strip().strip("{}").casefold()


def _wireless_hint(row: dict) -> bool:
    searchable = " ".join(str(row.get(key) or "") for key in (
        "name", "description", "manufacturer", "service_name", "adapter_type",
        "friendly_name", "driver_info", "pnp_device_id", "ndis_physical_medium",
    )).casefold()
    medium = _norm(row.get("ndis_physical_medium"))
    try:
        adapter_type_id = int(row.get("adapter_type_id"))
    except (TypeError, ValueError):
        adapter_type_id = None
    if medium in {"1", "9", "wireless lan", "native 802.11", "native802_11"} or adapter_type_id == 9:
        return True
    return bool(re.search(
        r"wi[ -]?fi|wireless|wlan|802\.11|無線|ワイヤレス|ar9271|ax\s?200",
        searchable,
    ))


def parse_windows_adapter_inventory(payload: str | dict) -> list[dict]:
    """Merge Get-NetAdapter, Win32_NetworkAdapter and PnP records."""
    if isinstance(payload, str):
        try:
            data = json.loads(payload)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Windows 网卡枚举返回的 JSON 无法解析：{exc}") from exc
    else:
        data = payload
    if not isinstance(data, dict):
        raise ValueError("Windows 网卡枚举结果格式无效。")

    records: list[dict] = []
    by_pnp: dict[str, dict] = {}
    by_guid: dict[str, dict] = {}

    for source in _as_list(data.get("cim_adapters")):
        row = dict(source)
        pnp_id = _norm(row.get("pnp_device_id"))
        guid = _guid(row.get("interface_guid"))
        row["sources"] = [row.get("source", "Win32_NetworkAdapter")]
        row["name"] = str(row.get("name") or "").strip()
        row["description"] = str(row.get("description") or "").strip()
        row["interface_guid"] = guid
        row["pnp_device_id"] = str(row.get("pnp_device_id") or "").strip()
        records.append(row)
        if pnp_id:
            by_pnp[pnp_id] = row
        if guid:
            by_guid[guid] = row

    for source in _as_list(data.get("net_adapters")):
        pnp_id = _norm(source.get("pnp_device_id"))
        guid = _guid(source.get("interface_guid"))
        target = by_pnp.get(pnp_id) if pnp_id else None
        target = target or (by_guid.get(guid) if guid else None)
        if target is None:
            target = dict(source)
            target["sources"] = []
            target["name"] = str(target.get("name") or "").strip()
            target["description"] = str(target.get("description") or "").strip()
            target["interface_guid"] = guid
            target["pnp_device_id"] = str(target.get("pnp_device_id") or "").strip()
            records.append(target)
            if pnp_id:
                by_pnp[pnp_id] = target
            if guid:
                by_guid[guid] = target
        for key, value in source.items():
            if value not in (None, "") and (target.get(key) in (None, "", False) or key in {
                "name", "status", "mac", "if_index", "interface_guid",
                "hardware_interface", "virtual", "driver_info",
            }):
                target[key] = value
        if pnp_id:
            by_pnp[pnp_id] = target
        if guid:
            by_guid[guid] = target
        target.setdefault("sources", []).append(source.get("source", "Get-NetAdapter"))

    for source in _as_list(data.get("pnp_devices")):
        pnp_id = _norm(source.get("instance_id"))
        target = by_pnp.get(pnp_id) if pnp_id else None
        if target is None:
            # Preserve unmatched PnP devices: this is how disabled/not-present
            # adapters remain visible even when NDIS has no active interface.
            target = {
                "name": "", "description": str(source.get("friendly_name") or ""),
                "status": str(source.get("status") or "Unknown"),
                "pnp_device_id": str(source.get("instance_id") or ""),
                "interface_guid": "", "sources": [],
            }
            records.append(target)
            if pnp_id:
                by_pnp[pnp_id] = target
        target["pnp_status"] = str(source.get("status") or "")
        target["pnp_friendly_name"] = str(source.get("friendly_name") or "")
        target["pnp_class"] = str(source.get("pnp_class") or "Net")
        target.setdefault("sources", []).append("Get-PnpDevice")

    for source in _as_list(data.get("pnp_drivers")):
        pnp_id = _norm(source.get("device_id"))
        target = by_pnp.get(pnp_id) if pnp_id else None
        if target is not None:
            for key in ("driver_name", "driver_version", "driver_provider", "driver_date", "driver_inf"):
                value = source.get(key)
                if value not in (None, ""):
                    target[key] = value
            target.setdefault("sources", []).append("Win32_PnPSignedDriver")

    status_map = {
        0: "Disconnected", 1: "Connecting", 2: "Connected", 3: "Disconnecting",
        4: "Hardware not present", 5: "Hardware disabled", 6: "Hardware malfunction",
        7: "Media disconnected", 8: "Authenticating", 9: "Authentication succeeded",
        10: "Authentication failed", 11: "Invalid address", 12: "Credentials required",
    }
    for row in records:
        if not row.get("status") or row["status"] == "Unknown":
            code = row.get("status_code")
            if code is not None:
                row["status"] = status_map.get(int(code), f"Unknown ({code})")
            elif row.get("net_enabled") is False:
                row["status"] = "Disabled"
            elif row.get("pnp_status"):
                row["status"] = row["pnp_status"]
        row["interface_guid"] = _guid(row.get("interface_guid"))
        row["is_wireless"] = _wireless_hint(row)
        physical_flags = [
            bool(row[key]) for key in ("hardware_interface", "physical_adapter")
            if row.get(key) is not None
        ]
        row["is_physical"] = (
            physical_flags[0] if physical_flags and all(value == physical_flags[0] for value in physical_flags)
            else None
        )
        row["is_virtual"] = bool(row["virtual"]) if row.get("virtual") is not None else None
        row["display_name"] = row.get("name") or row.get("description") or row.get("pnp_friendly_name") or "Unknown network device"
        row["sources"] = sorted(set(row.get("sources", [])))
    def status_priority(item: dict) -> int:
        status = str(item.get("status") or item.get("pnp_status") or "").casefold()
        if status in {"up", "connected", "已连接"}:
            return 0
        if status in {"disconnected", "media disconnected", "已断开连接", "已断开"}:
            return 1
        if "disabled" in status or "禁用" in status:
            return 2
        if "not present" in status or "not present" in status:
            return 3
        return 4

    return sorted(records, key=lambda item: (
        not item["is_wireless"], not item["is_physical"], status_priority(item),
        str(item.get("display_name", "")).casefold(),
    ))


def enumerate_windows_adapters() -> list[dict]:
    """Enumerate physical, virtual, disabled and present Windows network devices."""
    result = run_command([
        "powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive",
        "-ExecutionPolicy", "Bypass", "-Command", POWERSHELL_INVENTORY,
    ], timeout=45)
    if result.returncode != 0:
        detail = result.stderr or result.stdout or "PowerShell 网卡枚举失败。"
        raise RuntimeError(f"无法读取 Windows 真实网卡清单：{detail}")
    if not result.stdout.strip():
        raise RuntimeError("Windows 网卡枚举没有返回数据；请检查 PowerShell/CIM 服务。")
    return parse_windows_adapter_inventory(result.stdout)
