from __future__ import annotations

import shutil
from pathlib import Path

from wifi_recon.core.commands import run_command
from wifi_recon.services.radio_analysis import build_radio_summary


def _tshark_path() -> str:
    tshark = shutil.which("tshark")
    if not tshark:
        raise RuntimeError("未找到 TShark。请安装 Wireshark，并将 tshark.exe 加入 PATH。")
    return tshark


def review_capture(path):
    result = run_command([_tshark_path(), "-r", str(path), "-q", "-z", "io,phs"], timeout=90)
    if result.returncode != 0:
        raise RuntimeError(result.stderr or "TShark 读取文件失败")
    return result.stdout or result.stderr or "文件已读取，但没有可显示的协议统计。"


def parse_capture_interfaces(text):
    """Parse `tshark -D` output while preserving interface IDs for selection."""
    import re
    interfaces = []
    for line in text.splitlines():
        match = re.match(r"^\s*(\d+)\.\s+(.+?)\s*$", line)
        if match:
            interfaces.append({"id": int(match.group(1)), "name": match.group(2)})
    return interfaces


def list_capture_interfaces():
    """List Npcap/TShark capture interfaces; does not start a capture."""
    result = run_command([_tshark_path(), "-D"], timeout=30)
    if result.returncode != 0:
        raise RuntimeError(result.stderr or result.stdout or "无法枚举抓包接口")
    interfaces = parse_capture_interfaces(result.stdout)
    if not interfaces:
        raise RuntimeError("TShark 未返回抓包接口。请检查 Npcap 服务及安装选项。")
    return interfaces


def capture_passive_80211(interface_id: int, output_path: str, duration_seconds: int = 30):
    """Capture passively in monitor mode; no channel hopping, injection, or transmission."""
    if not isinstance(interface_id, int) or interface_id < 1:
        raise ValueError("抓包接口编号无效，请重新枚举接口。")
    if not 5 <= int(duration_seconds) <= 300:
        raise ValueError("抓包时长必须在 5–300 秒之间。")
    target = Path(output_path).expanduser().resolve()
    if target.suffix.lower() not in {".pcap", ".pcapng"}:
        raise ValueError("输出文件扩展名必须为 .pcap 或 .pcapng。")
    target.parent.mkdir(parents=True, exist_ok=True)
    args = [
        _tshark_path(), "-i", str(interface_id), "-I",
        "-a", f"duration:{int(duration_seconds)}", "-w", str(target),
    ]
    result = run_command(args, timeout=int(duration_seconds) + 45)
    if result.returncode != 0:
        details = result.stderr or result.stdout or "TShark 未能完成抓包。"
        raise RuntimeError(
            "被动监听启动/抓包失败。请确认已选择 AR9271 对应接口、以管理员身份运行、"
            "Npcap 已安装并启用 raw 802.11/monitor 支持，以及 Windows 驱动允许 Monitor Mode。\n" + details
        )
    if not target.exists() or target.stat().st_size <= 24:
        raise RuntimeError("抓包命令已结束，但输出文件为空或不完整；请检查接口和驱动支持。")
    return summarize_80211_capture(str(target))


def parse_80211_rows(text: str):
    """Parse tab-separated TShark fields for beacon and probe-response frames."""
    records = {}
    frame_count = 0
    for line in text.splitlines():
        fields = line.split("\t")
        fields += [""] * (6 - len(fields))
        subtype, ssid, bssid, channel, signal, _frequency = fields[:6]
        if not subtype:
            continue
        frame_count += 1
        key = (bssid.lower(), ssid, channel)
        record = records.setdefault(key, {
            "ssid": ssid or "<隐藏 SSID>", "bssid": bssid or "未知",
            "channel": channel or "未知", "signal_dbm": signal or "未知",
            "beacon_count": 0, "probe_response_count": 0,
        })
        if subtype == "0x0008":
            record["beacon_count"] += 1
        elif subtype == "0x0005":
            record["probe_response_count"] += 1
        if signal:
            record["signal_dbm"] = signal
    return {"frame_count": frame_count, "networks": list(records.values())}


def summarize_80211_capture(path: str):
    """Extract only passive beacon/probe-response metadata from an existing capture."""
    display_filter = "wlan.fc.type_subtype == 8 || wlan.fc.type_subtype == 5"
    args = [
        _tshark_path(), "-r", path, "-Y", display_filter, "-T", "fields",
        "-E", "separator=/t", "-E", "quote=n",
        "-e", "wlan.fc.type_subtype", "-e", "wlan.ssid", "-e", "wlan.bssid",
        "-e", "wlan_radio.channel", "-e", "radiotap.dbm_antsignal", "-e", "wlan_radio.frequency",
    ]
    result = run_command(args, timeout=90)
    if result.returncode != 0:
        raise RuntimeError(result.stderr or "无法解析 802.11 管理帧。")
    parsed = parse_80211_rows(result.stdout)
    if parsed["frame_count"] == 0:
        parsed["message"] = (
            "未解析到 Beacon / Probe Response 管理帧。可能原因：接口并未真正进入 Monitor Mode、"
            "当前信道没有可见广播、驱动/Npcap 仅输出以太网帧，或附近无线活动较少。"
        )
    else:
        parsed["message"] = "已解析被动管理帧；结果仅反映本次监听时长和当前信道可见的广播信息。"
    parsed["radio_summary"] = build_radio_summary(parsed["networks"])
    return parsed
