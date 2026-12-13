"""Explicit Npcap/TShark preflight and passive-capture evidence assessment."""
from __future__ import annotations

import ctypes
import re

from wifi_recon.core.commands import run_command
from wifi_recon.services.pcap_review import (
    _is_admin, _npcap_dot11_support, _tshark_path, list_capture_interfaces,
)


def inspect_capture_stack() -> dict:
    notes: list[str] = []
    admin = _is_admin()
    dot11 = _npcap_dot11_support()
    service = run_command(["sc.exe", "query", "npcap"], timeout=10)
    service_text = service.stdout or service.stderr
    service_running = service.returncode == 0 and "RUNNING" in service_text.upper()

    try:
        tshark = _tshark_path()
        version_result = run_command([tshark, "-v"], timeout=15)
        version = version_result.stdout + version_result.stderr
        npcap_loaded = version_result.returncode == 0 and bool(
            re.search(r"(?im)^\s*npcap version\b", version)
        )
    except RuntimeError as exc:
        tshark, version, npcap_loaded = None, "", False
        notes.append(str(exc))

    try:
        interfaces = list_capture_interfaces()
    except Exception as exc:
        interfaces = []
        notes.append(str(exc))

    if dot11 is not True:
        notes.append(
            "Npcap raw 802.11 未确认启用；请检查 Dot11Support 注册表值并重新运行 Npcap 安装程序。"
        )
    if not service_running:
        notes.append("Npcap 驱动服务未处于 RUNNING 状态。")
    if not npcap_loaded:
        notes.append("TShark 未确认加载 Npcap runtime。")
    if not interfaces:
        notes.append("TShark 未枚举到可用 Npcap 接口。")
    if not admin:
        notes.append("当前进程不是管理员；Monitor Mode 切换和抓包可能失败。")

    runtime_ready = dot11 is True and service_running and npcap_loaded and bool(interfaces)
    monitor_ready = runtime_ready and admin
    return {
        "status": "ready" if monitor_ready else ("runtime-ready" if runtime_ready else "not-ready"),
        "is_admin": admin,
        "dot11_support": dot11,
        "npcap_service": service_text,
        "npcap_service_running": service_running,
        "tshark": tshark,
        "tshark_version": version,
        "npcap_loaded": npcap_loaded,
        "interfaces": interfaces,
        "monitor_ready": monitor_ready,
        "notes": notes,
    }


def evaluate_capture_metadata(result: dict) -> dict:
    """Assess the captured file's observable management-frame evidence."""
    frame_count = int(result.get("frame_count") or 0)
    network_count = len(result.get("networks") or [])
    if frame_count > 0 and network_count > 0:
        return {
            "status": "validated",
            "detail": f"解析到 {frame_count} 个 Beacon/Probe Response 管理帧和 {network_count} 个 BSSID。",
        }
    if frame_count > 0:
        return {
            "status": "partial",
            "detail": f"捕获到 {frame_count} 个管理帧，但没有形成可识别的 BSSID 清单。",
        }
    return {
        "status": "inconclusive",
        "detail": "没有解析到 Beacon/Probe Response；不能据此判定网卡不支持 Monitor Mode。",
    }
