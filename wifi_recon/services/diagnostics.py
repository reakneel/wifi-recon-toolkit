"""Windows hardware and capture-stack diagnostics."""
from __future__ import annotations

import ctypes
import os
import platform
import shutil

from wifi_recon.core.commands import run_command
from wifi_recon.services.hardware import enumerate_windows_adapters
from wifi_recon.services.pcap_review import _npcap_dot11_support, _tshark_path, list_capture_interfaces
from wifi_recon.services.windows_wifi import parse_managed_interfaces


def _is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def collect_diagnostics() -> dict:
    """Return structured, live device records plus raw command output."""
    notes: list[str] = []
    try:
        adapters = enumerate_windows_adapters()
    except Exception as exc:
        adapters = []
        notes.append(f"Windows 网卡枚举失败：{exc}")

    wlan = run_command(["netsh", "wlan", "show", "interfaces"], timeout=20)
    capabilities = run_command(["netsh", "wlan", "show", "wirelesscapabilities"], timeout=20)
    try:
        capture_interfaces = list_capture_interfaces()
        capture_raw = "\\n".join(
            f"{item['id']}. {item['name']} | GUID={item.get('interface_guid') or 'unknown'}"
            for item in capture_interfaces
        )
    except Exception as exc:
        capture_interfaces = []
        capture_raw = str(exc)
        notes.append(f"Npcap/TShark 接口枚举失败：{exc}")

    npcap_dot11_support = _npcap_dot11_support()
    npcap_service = run_command(["sc.exe", "query", "npcap"], timeout=10)
    try:
        tshark_version_result = run_command([_tshark_path(), "-v"], timeout=15)
        tshark_version = tshark_version_result.stdout or tshark_version_result.stderr
    except RuntimeError:
        tshark_version = ""

    root = os.environ.get("SystemRoot", r"C:\Windows")
    npcap_paths = [
        os.path.join(root, "System32", "Npcap", "wpcap.dll"),
        os.path.join(root, "System32", "Npcap", "Packet.dll"),
        os.path.join(root, "System32", "drivers", "npcap.sys"),
        os.path.join(root, "System32", "Npcap", "WlanHelper.exe"),
    ]
    existing = [path for path in npcap_paths if os.path.exists(path)]
    if npcap_dot11_support is False:
        notes.append("Npcap Dot11Support=0：未启用 raw 802.11 / Monitor Mode 安装选项。")
    elif npcap_dot11_support is None:
        notes.append("无法读取 Npcap Dot11Support 注册表值；Monitor Mode 安装能力未验证。")
    if npcap_service.returncode != 0 or "RUNNING" not in npcap_service.stdout.upper():
        notes.append("Npcap 服务 npcap 未处于 RUNNING 状态。")
    if "npcap version" not in tshark_version.casefold():
        notes.append("TShark 未确认加载 Npcap runtime；不能声明 raw 802.11 可用。")
    try:
        tshark_path = _tshark_path()
    except RuntimeError:
        tshark_path = None
        notes.append("未找到 tshark.exe；Npcap 接口枚举和被动扫描不可用。")
    if not existing:
        notes.append("常见 Npcap 文件路径均未检测到；请确认 Npcap 安装状态。")
    if not adapters:
        notes.append("未枚举到任何网络设备；请检查 Windows 设备管理器和 CIM/NetAdapter 服务。")
    wireless = [item for item in adapters if item.get("is_wireless")]
    if not wireless:
        notes.append("Windows 设备清单中没有识别到无线网卡；不会显示虚构的默认网卡。")
    managed = parse_managed_interfaces(wlan.stdout) if wlan.returncode == 0 else []
    return {
        "os": platform.platform(),
        "is_admin": _is_admin(),
        "adapters": adapters,
        "wireless_adapters": wireless,
        "managed_interfaces": managed,
        "wlan_interfaces_raw": wlan.stdout or wlan.stderr,
        "wireless_capabilities": capabilities.stdout or capabilities.stderr,
        "capture_interfaces": capture_interfaces,
        "capture_interfaces_raw": capture_raw,
        "tshark": tshark_path,
        "tshark_version": tshark_version,
        "npcap_service": npcap_service.stdout or npcap_service.stderr,
        "npcap_dot11_support": npcap_dot11_support,
        "npcap_files": existing,
        "notes": notes,
    }
