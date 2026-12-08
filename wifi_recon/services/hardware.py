"""Interpret Windows WLAN diagnostics and the user's validated adapter profile."""
from __future__ import annotations

import json
import re
from pathlib import Path

PROFILE_PATH = Path(__file__).resolve().parents[2] / "config" / "hardware_profile.json"


def load_hardware_profile(path: Path | None = None) -> dict:
    """Load locally maintained hardware facts; return safe defaults if absent/invalid."""
    target = path or PROFILE_PATH
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _extract_field(block: str, labels: tuple[str, ...]) -> str | None:
    for line in block.splitlines():
        for label in labels:
            match = re.match(rf"^\s*{re.escape(label)}\s*:\s*(.*?)\s*$", line, re.I)
            if match:
                return match.group(1).strip()
    return None


def parse_adapter_inventory(text: str) -> list[dict]:
    """Parse Get-NetAdapter Format-List or Format-Table output conservatively."""
    rows: list[dict] = []
    blocks = re.split(r"\n\s*\n", text.strip()) if text.strip() else []
    for block in blocks:
        name = _extract_field(block, ("Name",))
        desc = _extract_field(block, ("InterfaceDescription", "描述"))
        status = _extract_field(block, ("Status", "状态"))
        mac = _extract_field(block, ("MacAddress", "物理地址"))
        if name or desc:
            rows.append({"name": name or "", "description": desc or "",
                         "status": status or "Unknown", "mac": mac or ""})
    if not rows:
        for line in text.splitlines():
            if "InterfaceDescription" in line or set(line.strip()) <= {"-", " "}:
                continue
            parts = re.split(r"\s{2,}", line.strip())
            if len(parts) >= 3 and parts[0].lower() != "name":
                rows.append({"name": parts[0], "description": parts[1],
                             "status": parts[2], "mac": parts[3] if len(parts) > 3 else ""})
            elif len(parts) == 2 and parts[0].lower() != "name":
                status_match = re.search(r"\s+(Up|Down|Disconnected|Not Present|Disabled|已连接|已断开连接|已断开|已禁用)\s*$", parts[1], re.I)
                if status_match:
                    rows.append({"name": parts[0], "description": parts[1][:status_match.start()].strip(),
                                 "status": status_match.group(1), "mac": ""})
    return rows


def assess_wireless_hardware(adapter_text: str, capabilities_text: str,
                             profile: dict | None = None) -> dict:
    profile = profile if profile is not None else load_hardware_profile()
    adapters = parse_adapter_inventory(adapter_text)
    ax200 = next((a for a in adapters if "AX200" in a["description"].upper()), None)
    ar9271 = next((a for a in adapters if "AR9271" in a["description"].upper()), None)
    monitor = _extract_field(capabilities_text, ("Network monitor mode", "网络监视模式"))
    monitor_supported = None
    if monitor:
        normalized = monitor.strip().lower()
        if normalized in {"supported", "支持", "yes", "true"}:
            monitor_supported = True
        elif normalized in {"not supported", "不支持", "no", "false"}:
            monitor_supported = False

    ar_status = (ar9271 or {}).get("status", "未启用 / 当前未枚举")
    status_norm = ar_status.strip().lower()
    disabled_tokens = {"disabled", "已禁用"}
    absent_tokens = {"not present", "未枚举到设备"}
    present_tokens = {"up", "disconnected", "down", "已连接", "已断开连接", "已断开"}
    ar_present = bool(ar9271 and status_norm in present_tokens)
    ar_disabled_or_absent = not ar_present

    confirmed = bool(profile.get("ar9271", {}).get("monitor_mode_confirmed", False))
    confirmation_note = profile.get("ar9271", {}).get("confirmation_note", "")
    ar_monitor_text = "用户已验证支持（等待启用后验证 Windows/Npcap 实时捕获链路）" if confirmed else "待验证"

    findings = []
    if ax200:
        findings.append({"device": ax200["description"], "status": ax200["status"],
                         "monitor_mode": "不支持" if monitor_supported is False else
                         ("支持（待实测）" if monitor_supported is True else "未知"),
                         "role": "当前连接网卡；用于 Windows 原生扫描，不作为 Monitor Mode 抓包设备" if monitor_supported is False else "能力待验证"})
    findings.append({"device": "Qualcomm Atheros AR9271", "status": ar_status,
                     "monitor_mode": ar_monitor_text,
                     "role": ("已按用户确认支持 Monitor Mode；当前未启用，暂不参与扫描/抓包" if confirmed and ar_disabled_or_absent
                              else "已启用，准备验证驱动与 Npcap 捕获链路" if confirmed
                              else "当前未启用/未枚举；用户启用后继续验证")})

    if ar_disabled_or_absent and confirmed:
        next_step = "AR9271 的 Monitor Mode 能力已按用户实测记录；当前设备未启用，因此 Not Present 不代表不支持。启用 AR9271 后刷新诊断，继续检查 Npcap raw 802.11 捕获和实际被动帧接收。"
    elif ar_present and confirmed:
        next_step = "AR9271 已启用且 Monitor Mode 能力已确认；下一步验证 Npcap 驱动、接口 monitor 配置和实际被动捕获。"
    elif ar_disabled_or_absent:
        next_step = "AR9271 当前未启用/未枚举；启用设备后刷新诊断，再确认 Windows 驱动与 Npcap 的实时捕获链路。"
    else:
        next_step = "检查 AR9271 的 Windows 驱动能力、Npcap raw 802.11 选项和实际被动捕获结果。"

    return {"adapters": adapters, "monitor_mode_supported": monitor_supported,
            "ar9271_present": ar_present, "ar9271_monitor_mode_confirmed": confirmed,
            "ar9271_confirmation_note": confirmation_note,
            "ar9271_state": "disabled_or_not_enumerated" if ar_disabled_or_absent else "present",
            "findings": findings, "next_step": next_step}
