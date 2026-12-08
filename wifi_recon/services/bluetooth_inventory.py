"""Read-only inventory of Windows-enumerated Bluetooth devices."""
from __future__ import annotations

import json

from wifi_recon.core.commands import run_command


def parse_bluetooth_devices(payload: str) -> list[dict]:
    if not payload.strip():
        return []
    try:
        data = json.loads(payload)
    except json.JSONDecodeError as exc:
        raise ValueError(f"蓝牙设备 JSON 输出无法解析：{exc}") from exc
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        raise ValueError("蓝牙设备输出格式不正确。")
    devices = []
    for item in data:
        if not isinstance(item, dict):
            continue
        name = str(item.get("FriendlyName") or "").strip()
        if not name:
            continue
        instance_id = str(item.get("InstanceId") or "")
        devices.append({
            "name": name,
            "status": str(item.get("Status") or "Unknown"),
            "device_id_suffix": instance_id[-8:] if instance_id else "",
            "source": "Windows PnP paired/known device inventory",
        })
    return devices


def enumerate_bluetooth_devices() -> list[dict]:
    """List devices already enumerated by Windows; does not actively scan or pair."""
    script = (
        "Get-PnpDevice -Class Bluetooth -PresentOnly:$true -ErrorAction SilentlyContinue "
        "| Select-Object Status,FriendlyName,InstanceId | ConvertTo-Json -Compress"
    )
    result = run_command(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
        timeout=30,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr or result.stdout or "无法读取 Windows 蓝牙设备。")
    return parse_bluetooth_devices(result.stdout)
