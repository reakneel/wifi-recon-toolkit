"""Passive nearby BLE advertisement discovery using Bleak/Windows WinRT."""
from __future__ import annotations

import asyncio
import os
from datetime import datetime, timezone


def _bleak_scanner_class():
    try:
        from bleak import BleakScanner
    except ImportError as exc:
        raise RuntimeError("未安装 Bleak。请执行 pip install -r requirements.txt 后重试。") from exc
    return BleakScanner


def scan_nearby_ble(timeout_seconds: float = 8.0) -> list[dict]:
    """Listen for BLE advertisements passively; never connect or pair with devices."""
    if os.name != "nt":
        raise RuntimeError("当前 BLE 扫描后端针对 Windows 10/11 WinRT 实现。")
    if not 1.0 <= float(timeout_seconds) <= 60.0:
        raise ValueError("BLE 扫描时长必须在 1–60 秒之间。")
    scanner_class = _bleak_scanner_class()
    discovered: dict[str, dict] = {}

    def on_advertisement(device, advertisement):
        address = str(getattr(device, "address", "") or "")
        if not address:
            return
        manufacturer_data = getattr(advertisement, "manufacturer_data", {}) or {}
        discovered[address] = {
            "name": str(
                getattr(advertisement, "local_name", None)
                or getattr(device, "name", None)
                or "未知 BLE 设备"
            ),
            "address": address,
            "rssi": getattr(advertisement, "rssi", None),
            "service_uuids": sorted(str(value) for value in (
                getattr(advertisement, "service_uuids", []) or []
            )),
            "manufacturer_data": {
                str(company_id): bytes(payload).hex()
                for company_id, payload in manufacturer_data.items()
            },
            "tx_power": getattr(advertisement, "tx_power", None),
            "observed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "scan_mode": "passive",
        }

    async def run_scan():
        scanner = scanner_class(
            detection_callback=on_advertisement,
            scanning_mode="passive",
        )
        await scanner.start()
        try:
            await asyncio.sleep(float(timeout_seconds))
        finally:
            await scanner.stop()

    try:
        asyncio.run(run_scan())
    except Exception as exc:
        raise RuntimeError(
            "BLE 被动扫描失败。请确认 Windows 蓝牙适配器已启用、Bluetooth Support Service 正常，"
            f"并检查 Windows 蓝牙/定位隐私权限。详细信息：{exc}"
        ) from exc

    return sorted(
        discovered.values(),
        key=lambda item: (
            item["rssi"] is None,
            -(int(item["rssi"]) if item["rssi"] is not None else -127),
            item["address"],
        ),
    )
