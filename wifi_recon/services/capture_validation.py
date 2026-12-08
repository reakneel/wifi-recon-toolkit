"""Read-only preflight checks for the Windows Npcap/TShark capture path."""
from __future__ import annotations

import re
import shutil

from wifi_recon.core.commands import run_command
from wifi_recon.services.pcap_review import parse_capture_interfaces


def inspect_capture_stack() -> dict:
    """Inspect local capture prerequisites without opening an adapter or capturing."""
    executable = shutil.which("tshark")
    checks = []
    if not executable:
        return {
            "status": "blocked",
            "tshark": None,
            "version": None,
            "interfaces": [],
            "checks": [{"name": "TShark executable", "status": "fail",
                        "detail": "未找到 tshark.exe；请安装 Wireshark/TShark 并配置 PATH。"}],
        }

    version_result = run_command([executable, "--version"], timeout=15)
    version_text = (version_result.stdout or version_result.stderr).strip()
    version_match = re.search(r"TShark \(Wireshark\) (\S+)", version_text)
    checks.append({
        "name": "TShark version",
        "status": "pass" if version_result.returncode == 0 and version_match else "fail",
        "detail": version_match.group(1) if version_match else (version_text or "无法读取版本"),
    })

    interfaces_result = run_command([executable, "-D"], timeout=30)
    interfaces = parse_capture_interfaces(interfaces_result.stdout)
    checks.append({
        "name": "Capture interface enumeration",
        "status": "pass" if interfaces_result.returncode == 0 and interfaces else "fail",
        "detail": f"发现 {len(interfaces)} 个接口" if interfaces else
                  (interfaces_result.stderr or interfaces_result.stdout or "未发现抓包接口"),
    })
    return {
        "status": "ready" if all(item["status"] == "pass" for item in checks) else "blocked",
        "tshark": executable,
        "version": version_match.group(1) if version_match else None,
        "interfaces": interfaces,
        "checks": checks,
        "limitations": [
            "接口枚举成功不等于网卡支持 Monitor Mode。",
            "必须在本机选择 AR9271 对应接口，并通过实际 802.11 管理帧验证 raw 802.11 捕获。",
            "此预检不启动抓包、不切换信道、不发送任何无线帧。",
        ],
    }


def evaluate_capture_metadata(summary: dict) -> dict:
    """Return an explicit compatibility verdict from a passive capture summary."""
    frames = int(summary.get("frame_count", 0) or 0)
    networks = summary.get("networks", [])
    channels = sorted({str(row.get("channel")) for row in networks
                       if row.get("channel") not in (None, "", "未知")})
    signal_rows = sum(1 for row in networks
                      if row.get("signal_dbm") not in (None, "", "未知"))
    if frames <= 0:
        status = "inconclusive"
        detail = "没有观察到 Beacon/Probe Response；不能据此断言网卡不支持 Monitor Mode。"
    elif not channels:
        status = "partial"
        detail = "已捕获管理帧，但没有可解析信道字段；请检查驱动和 radiotap 元数据。"
    else:
        status = "validated"
        detail = "已观察到 802.11 Beacon/Probe Response 和信道元数据。"
    return {
        "status": status,
        "frame_count": frames,
        "network_count": len(networks),
        "channels": channels,
        "signal_metadata_rows": signal_rows,
        "detail": detail,
    }
