"""Npcap/TShark capture and passive 2.4 GHz discovery.

The adapter is matched by its Windows interface GUID, never by an unstable
TShark numeric index. This module only receives beacon/probe-response metadata.
"""
from __future__ import annotations

import ctypes
import os
import re
import shutil
import tempfile
from pathlib import Path
from datetime import datetime, timezone

from wifi_recon.core.commands import run_command
from wifi_recon.core.security_audit import parse_tshark_security_fields


MANAGEMENT_FILTER = "wlan.fc.type_subtype == 8 || wlan.fc.type_subtype == 5"
FIELD_ARGS = [
    "-T", "fields", "-E", "separator=/t", "-E", "quote=n",
    "-E", "occurrence=a", "-E", "aggregator=,",
    "-e", "wlan.fc.type_subtype", "-e", "wlan.ssid", "-e", "wlan.bssid",
    "-e", "wlan_radio.channel", "-e", "radiotap.dbm_antsignal",
    "-e", "wlan_radio.frequency", "-e", "wlan.fixed.capabilities.privacy",
    "-e", "wlan.rsn.akms.type", "-e", "wlan.rsn.pcs.type",
    "-e", "wlan.rsn.gcs.type", "-e", "wlan.wfa.ie.wpa.akms.type",
    "-e", "wlan.wfa.ie.wpa.ucs", "-e", "wlan.wfa.ie.wpa.mcs",
    "-e", "wlan.rsn.version", "-e", "frame.time_epoch",
]


def _tshark_path() -> str:
    path = shutil.which("tshark") or shutil.which("tshark.exe")
    if path:
        return path
    program_files = [os.environ.get("ProgramFiles"), os.environ.get("ProgramFiles(x86)")]
    for root in program_files:
        if root:
            candidate = Path(root) / "Wireshark" / "tshark.exe"
            if candidate.is_file():
                return str(candidate)
    raise RuntimeError("未找到 TShark。请安装 Wireshark，或将 tshark.exe 所在目录加入 PATH。")


def _wlanhelper_path() -> str:
    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    candidates = [
        Path(system_root) / "System32" / "Npcap" / "WlanHelper.exe",
        Path(system_root) / "SysWOW64" / "Npcap" / "WlanHelper.exe",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    found = shutil.which("WlanHelper.exe") or shutil.which("WlanHelper")
    if found:
        return found
    raise RuntimeError(
        "未找到 Npcap WlanHelper.exe。请重新安装 Npcap，并确认无线网卡 raw 802.11 / Monitor Mode 组件已启用。"
    )


def _is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def _normal_guid(value: str | None) -> str:
    return str(value or "").strip().strip("{}").casefold()

def _read_channel_number(text: str) -> int | None:
    value = str(text or "")
    labelled = re.search(r"(?i)\bchannel\s*[:=]?\s*(\d{1,2})\b", value)
    if labelled:
        return int(labelled.group(1))
    for line in value.splitlines():
        exact = re.fullmatch(r"\s*(\d{1,2})\s*", line)
        if exact:
            return int(exact.group(1))
    return None


def _npcap_dot11_support() -> bool | None:
    """Read Npcap's documented Dot11Support install flag (None if unavailable)."""
    try:
        import winreg
        key_path = r"SYSTEM\CurrentControlSet\Services\npcap\Parameters"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as key:
            value, _kind = winreg.QueryValueEx(key, "Dot11Support")
        return bool(int(value))
    except (ImportError, OSError, ValueError, TypeError):
        return None


def _require_npcap_raw_80211() -> list[str]:
    """Fail fast unless the Npcap service and raw 802.11 runtime are usable."""
    notes: list[str] = []
    dot11_support = _npcap_dot11_support()
    if dot11_support is False:
        raise RuntimeError(
            "Npcap 的 Dot11Support 安装选项为关闭。请重新运行 Npcap 安装程序，"
            "勾选 Support raw 802.11 traffic (and monitor mode) for wireless adapters。"
        )
    if dot11_support is None:
        raise RuntimeError(
            "无法从 Windows 注册表确认 Npcap Dot11Support。请以管理员身份检查 "
            r"HKLM\SYSTEM\CurrentControlSet\Services\npcap\Parameters\Dot11Support，"
            "并重新运行 Npcap 安装程序确认已启用 raw 802.11 / Monitor Mode。"
        )
    service = run_command(["sc.exe", "query", "npcap"], timeout=10)
    if service.returncode != 0 or "RUNNING" not in service.stdout.upper():
        raise RuntimeError(
            "Npcap 驱动服务 npcap 未运行。请检查 Npcap 安装/服务状态。\n"
            + (service.stderr or service.stdout)
        )
    version = run_command([_tshark_path(), "-v"], timeout=15)
    version_text = version.stdout + version.stderr
    if version.returncode != 0 or not re.search(r"(?im)^\s*npcap version\b", version_text):
        raise RuntimeError(
            "当前 TShark 没有报告正在使用 Npcap（可能加载了 WinPcap 或其他 pcap 库）。"
            "请修复 Wireshark/Npcap 安装后重试。\n" + version_text
        )
    notes.extend(line.strip() for line in version_text.splitlines()[:3] if line.strip())
    return notes




def parse_capture_interfaces(text: str) -> list[dict]:
    """Parse TShark -D while preserving the stable NPF GUID."""
    interfaces = []
    for line in text.splitlines():
        match = re.match(r"^\s*(\d+)\.\s+(.+?)\s*$", line)
        if not match:
            continue
        name = match.group(2)
        guid_match = re.search(r"NPF_\{?([0-9a-fA-F-]{36})\}?", name, re.I)
        interfaces.append({
            "id": int(match.group(1)),
            "name": name,
            "interface_path": name.split(" (", 1)[0].strip(),
            "interface_guid": _normal_guid(guid_match.group(1)) if guid_match else "",
        })
    return interfaces


def list_capture_interfaces() -> list[dict]:
    result = run_command([_tshark_path(), "-D"], timeout=30)
    if result.returncode != 0:
        raise RuntimeError(result.stderr or result.stdout or "无法枚举 Npcap 抓包接口。")
    interfaces = parse_capture_interfaces(result.stdout)
    if not interfaces:
        raise RuntimeError("TShark 未返回抓包接口。请检查 Npcap 驱动服务和安装选项。")
    return interfaces


def match_capture_interface(adapter: dict, interfaces: list[dict] | None = None) -> dict:
    guid = _normal_guid(adapter.get("interface_guid"))
    if not guid:
        raise RuntimeError(
            f"网卡 {adapter.get('display_name') or adapter.get('description') or '未知'} 没有 Windows Interface GUID，"
            "无法安全映射到 Npcap 接口。"
        )
    available = interfaces if interfaces is not None else list_capture_interfaces()
    matches = [item for item in available if _normal_guid(item.get("interface_guid")) == guid]
    if len(matches) != 1:
        raise RuntimeError(
            f"未能将真实网卡 GUID {guid} 唯一映射到 Npcap 接口（匹配 {len(matches)} 个）。"
            "请检查 Npcap 安装和设备驱动；程序不会猜测 TShark 接口编号。"
        )
    return matches[0]


def review_capture(path):
    result = run_command([_tshark_path(), "-r", str(path), "-q", "-z", "io,phs"], timeout=90)
    if result.returncode != 0:
        raise RuntimeError(result.stderr or "TShark 读取文件失败")
    return result.stdout or result.stderr or "文件已读取，但没有可显示的协议统计。"


def _band_for_radio(channel: str, frequency_mhz: str) -> str:
    try:
        frequency = int(float(frequency_mhz))
    except (TypeError, ValueError):
        frequency = None
    if frequency is not None:
        if 2400 <= frequency < 2500:
            return "2.4 GHz"
        if 4900 <= frequency < 5925:
            return "5 GHz"
        if 5925 <= frequency <= 7125:
            return "6 GHz"
    if str(channel).isdigit():
        return "2.4 GHz" if 1 <= int(channel) <= 14 else "5 GHz/6 GHz"
    return "未知"


def parse_80211_rows(text: str) -> dict:
    """Parse Beacon / Probe Response fields from one channel capture."""
    records: dict[str, dict] = {}
    frame_count = 0
    for line in text.splitlines():
        fields = line.split("\t")
        fields += [""] * (15 - len(fields))
        subtype, ssid, bssid, channel, signal, frequency = fields[:6]
        security = parse_tshark_security_fields(
            *fields[6:13],
            rsn_version_value=fields[13],
        )
        try:
            observed_at = datetime.fromtimestamp(
                float(fields[14]), timezone.utc
            ).isoformat(timespec="milliseconds")
        except (TypeError, ValueError, OverflowError, OSError):
            observed_at = None
        try:
            subtype_value = int(subtype, 0)
        except (TypeError, ValueError):
            continue
        if subtype_value not in (0x0008, 0x0005):
            continue
        normalized_bssid = bssid.strip().casefold()
        if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", normalized_bssid):
            continue
        frame_count += 1
        record = records.setdefault(normalized_bssid, {
            "ssid": ssid or "<隐藏 SSID>",
            "bssid": normalized_bssid,
            "channel": channel or "未知",
            "channel_num": int(channel) if channel.isdigit() else None,
            "band": _band_for_radio(channel, frequency),
            "frequency_mhz": frequency or "",
            **security,
            "signal_dbm": None,
            "beacon_count": 0,
            "probe_response_count": 0,
            "signal_samples_dbm": [],
            "observed_at": None,
            "scan_freshness": "current-scan",
        })
        # One AP identity is one BSSID. A hidden Beacon and a named Probe
        # Response from the same BSSID must not become two AP rows.
        if ssid and record["ssid"] == "<隐藏 SSID>":
            record["ssid"] = ssid
        if subtype_value == 0x0008:
            record["beacon_count"] += 1
        else:
            record["probe_response_count"] += 1
        if channel:
            record["channel"] = channel
            record["channel_num"] = int(channel) if channel.isdigit() else None
            record["band"] = _band_for_radio(channel, frequency or record.get("frequency_mhz", ""))
        if frequency:
            record["frequency_mhz"] = frequency
            record["band"] = _band_for_radio(channel or record.get("channel", ""), frequency)
        if observed_at and (not record.get("observed_at") or observed_at > record["observed_at"]):
            record["observed_at"] = observed_at
        current_security_incomplete = "AKM unknown" in str(record.get("authentication", ""))
        incoming_security_complete = "AKM unknown" not in str(security.get("authentication", ""))
        if security.get("security_ie_present") and (
            not record.get("security_ie_present")
            or (current_security_incomplete and incoming_security_complete)
        ):
            record.update(security)
        try:
            signal_value = int(signal)
        except (TypeError, ValueError):
            signal_value = None
        if signal_value is not None:
            record["signal_dbm"] = signal_value
            record["signal_samples_dbm"].append(signal_value)
    return {"frame_count": frame_count, "networks": list(records.values())}


def _capture_channel(interface_path: str, channel: int, dwell_seconds: float) -> dict:
    args = [
        _tshark_path(), "-I", "-i", interface_path,
        "-a", f"duration:{dwell_seconds:g}",
        "-Y", MANAGEMENT_FILTER, *FIELD_ARGS,
    ]
    result = run_command(args, timeout=int(dwell_seconds) + 20)
    if result.returncode != 0:
        detail = result.stderr or result.stdout or "TShark 采集失败。"
        raise RuntimeError(f"信道 {channel} 被动采集失败：{detail}")
    parsed = parse_80211_rows(result.stdout)
    for row in parsed["networks"]:
        row["channel"] = row.get("channel") or str(channel)
    return parsed


def scan_monitor_adapter(
    adapter: dict, channels=range(1, 15), dwell_seconds: float = 1.5,
    progress_callback=None,
) -> tuple[list[dict], str]:
    """Passively sweep 2.4 GHz channels using the selected physical adapter."""
    if not _is_admin():
        raise RuntimeError("Npcap Monitor Mode 需要管理员权限。请以管理员身份启动本程序后重试。")
    if not 0.5 <= float(dwell_seconds) <= 10:
        raise ValueError("每个信道的监听时长必须在 0.5–10 秒之间。")
    if progress_callback:
        progress_callback("正在检查 Npcap raw 802.11 和 Monitor Mode 能力……")
    runtime_notes = _require_npcap_raw_80211()
    helper = _wlanhelper_path()
    interface = match_capture_interface(adapter)
    guid = _normal_guid(adapter.get("interface_guid"))

    modes = run_command([helper, guid, "modes"], timeout=10)
    if modes.returncode != 0:
        raise RuntimeError(modes.stderr or modes.stdout or "无法读取网卡支持的工作模式。")
    if "monitor" not in (modes.stdout + modes.stderr).casefold():
        raise RuntimeError(
            f"网卡 {adapter.get('display_name')} 的驱动没有向 Npcap 暴露 Monitor Mode。"
            "这与芯片组理论能力不同；请检查实际 Windows 驱动和 Npcap raw 802.11 安装选项。"
        )

    mode = run_command([helper, guid, "mode", "monitor"], timeout=15)
    if mode.returncode != 0:
        raise RuntimeError(
            "无法将所选网卡切换到 Monitor Mode。请确认管理员权限、Npcap 驱动和网卡驱动。\n"
            + (mode.stderr or mode.stdout)
        )
    verified_mode = run_command([helper, guid, "mode"], timeout=10)
    if verified_mode.returncode != 0 or "monitor" not in (verified_mode.stdout + verified_mode.stderr).casefold():
        raise RuntimeError("WlanHelper 未能确认网卡已进入 Monitor Mode；已停止扫描，避免输出伪造结果。")

    combined: dict[str, dict] = {}
    log = [
        f"物理网卡：{adapter.get('name') or '(无 Windows 连接名称)'}",
        f"设备描述：{adapter.get('description') or adapter.get('display_name')}",
        f"Interface GUID：{guid}",
        f"Npcap 接口：{interface['interface_path']}",
        "后端：Npcap/TShark · Monitor Mode · 2.4 GHz 被动信道扫描",
        *runtime_notes,
    ]
    scanned_channels = 0
    channel_list = list(channels)
    for channel_index, channel in enumerate(channel_list, start=1):
        if progress_callback:
            progress_callback(f"信道 {channel_index}/{len(channel_list)}：正在切换并验证信道 {channel}……")
        channel_result = run_command([helper, guid, "channel", str(int(channel))], timeout=10)
        if channel_result.returncode != 0:
            detail = channel_result.stderr or channel_result.stdout or "驱动拒绝设置该信道"
            log.append(f"信道 {channel}: 跳过（{detail.strip()}）")
            if progress_callback:
                progress_callback(f"信道 {channel_index}/{len(channel_list)}：驱动拒绝信道 {channel}，已跳过。")
            continue
        # Do not count a channel as scanned just because the set command
        # returned success. Read the driver state back before starting capture.
        channel_state = run_command([helper, guid, "channel"], timeout=10)
        channel_text = (channel_state.stdout + " " + channel_state.stderr).strip()
        actual_channel = _read_channel_number(channel_text)
        if channel_state.returncode != 0 or actual_channel != int(channel):
            log.append(
                f"信道 {channel}: 跳过（设置后回读为 {actual_channel if actual_channel is not None else '未知'}；"
                f"{channel_text or '驱动未返回当前信道'}）"
            )
            if progress_callback:
                progress_callback(f"信道 {channel_index}/{len(channel_list)}：回读不匹配，已跳过。")
            continue
        if progress_callback:
            progress_callback(f"信道 {channel_index}/{len(channel_list)}：正在监听 {dwell_seconds:g} 秒……")
        parsed = _capture_channel(interface["interface_path"], int(channel), float(dwell_seconds))
        scanned_channels += 1
        log.append(f"信道 {channel}: {parsed['frame_count']} 个 Beacon/Probe Response")
        if progress_callback:
            progress_callback(f"信道 {channel_index}/{len(channel_list)}：捕获 {parsed['frame_count']} 个管理帧，识别 {len(parsed['networks'])} 个 BSSID。")
        for row in parsed["networks"]:
            key = row["bssid"]
            current = combined.get(key)
            if current is None:
                combined[key] = row
            else:
                if current["ssid"] == "<隐藏 SSID>" and row["ssid"] != "<隐藏 SSID>":
                    current["ssid"] = row["ssid"]
                current["beacon_count"] += row["beacon_count"]
                current["probe_response_count"] += row["probe_response_count"]
                current["signal_samples_dbm"].extend(row["signal_samples_dbm"])
                if row.get("security_ie_present") and (
                    not current.get("security_ie_present")
                    or "AKM unknown" in str(current.get("authentication", ""))
                ):
                    for field in (
                        "authentication", "encryption", "security_protocols",
                        "akm_suites", "cipher_suites", "privacy_enabled", "security_ie_present",
                    ):
                        current[field] = row.get(field)
                newer_observation = bool(row.get("observed_at")) and (
                    not current.get("observed_at") or row["observed_at"] > current["observed_at"]
                )
                no_timestamps = not row.get("observed_at") and not current.get("observed_at")
                if newer_observation:
                    current["observed_at"] = row["observed_at"]
                if newer_observation or no_timestamps:
                    for field in ("signal_dbm", "channel", "channel_num", "band", "frequency_mhz"):
                        if row.get(field) is not None:
                            current[field] = row[field]
                current["scan_freshness"] = "current-scan"

    if scanned_channels == 0:
        raise RuntimeError("所有请求的 2.4 GHz 信道都无法设置；请检查 AR9271 驱动、监管域和 Monitor Mode。")
    rows = sorted(combined.values(), key=lambda row: (row["ssid"].casefold(), row["bssid"]))
    for row in rows:
        samples = row.pop("signal_samples_dbm", [])
        row["signal_sample_count"] = len(samples)
        row["signal_average_dbm"] = round(sum(samples) / len(samples), 1) if samples else None
        row["signal_minimum_dbm"] = min(samples) if samples else None
        row["signal_maximum_dbm"] = max(samples) if samples else None
        row["signal"] = f"{row['signal_dbm']} dBm" if row["signal_dbm"] is not None else "未知"
        row["channel_num"] = int(row["channel"]) if str(row["channel"]).isdigit() else None
        row["band"] = "2.4 GHz"
        row["scan_backend"] = "npcap-monitor"
    log.append(f"扫描结束：发现 {len(rows)} 个唯一 BSSID。")
    if not rows:
        log.append("本次没有接收到 Beacon/Probe Response。此结果是 0 AP 观测，不会伪造网络；请检查信道、驱动和 Npcap raw 802.11。")
    return rows, "\n".join(log)


def capture_passive_80211(
    interface_path: str,
    output_path: str,
    duration_seconds: int = 30,
    channel: int = 6,
):
    """Set the mapped adapter to Monitor Mode/channel and save a raw 802.11 capture."""
    if not isinstance(interface_path, str) or not interface_path.startswith(r"\Device\NPF_"):
        raise ValueError("必须选择已枚举的 Npcap 无线接口，不能使用猜测的数字编号。")
    if not 5 <= int(duration_seconds) <= 300:
        raise ValueError("抓包时长必须在 5–300 秒之间。")
    if not 1 <= int(channel) <= 14:
        raise ValueError("AR9271 2.4 GHz 抓包信道必须在 1–14 之间。")
    guid_match = re.search(r"NPF_\{?([0-9a-fA-F-]{36})\}?", interface_path, re.I)
    if not guid_match:
        raise ValueError("所选 Npcap 接口没有稳定的 Windows GUID，拒绝使用不确定的接口编号。")
    guid = _normal_guid(guid_match.group(1))
    target = Path(output_path).expanduser().resolve()
    if target.suffix.casefold() not in {".pcap", ".pcapng"}:
        raise ValueError("输出文件扩展名必须为 .pcap 或 .pcapng。")
    if not _is_admin():
        raise RuntimeError("Npcap 被动抓包需要管理员权限。请以管理员身份启动本程序后重试。")
    _require_npcap_raw_80211()
    helper = _wlanhelper_path()
    modes = run_command([helper, guid, "modes"], timeout=10)
    if modes.returncode != 0 or "monitor" not in (modes.stdout + modes.stderr).casefold():
        raise RuntimeError("所选 Npcap 接口没有向 WlanHelper 暴露 Monitor Mode。")
    mode = run_command([helper, guid, "mode", "monitor"], timeout=15)
    if mode.returncode != 0:
        raise RuntimeError(mode.stderr or mode.stdout or "无法切换到 Monitor Mode。")
    verified_mode = run_command([helper, guid, "mode"], timeout=10)
    if verified_mode.returncode != 0 or "monitor" not in (verified_mode.stdout + verified_mode.stderr).casefold():
        raise RuntimeError("WlanHelper 未能确认 Monitor Mode，已停止抓包。")
    channel_result = run_command([helper, guid, "channel", str(int(channel))], timeout=10)
    if channel_result.returncode != 0:
        raise RuntimeError(channel_result.stderr or channel_result.stdout or f"无法设置抓包信道 {channel}。")
    channel_state = run_command([helper, guid, "channel"], timeout=10)
    channel_text = channel_state.stdout + " " + channel_state.stderr
    actual_channel = _read_channel_number(channel_text)
    if channel_state.returncode != 0 or actual_channel != int(channel):
        raise RuntimeError(
            f"抓包信道回读不一致：请求 {channel}，驱动返回 {actual_channel or '未知'}。"
        )
    target.parent.mkdir(parents=True, exist_ok=True)
    # Capture into a fresh sibling file. Never mistake a previous capture at
    # the destination for output from this run, and preserve it if capture
    # fails or produces an empty file.
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{target.stem}.", suffix=target.suffix, dir=str(target.parent)
    )
    os.close(descriptor)
    temporary_target = Path(temporary_name)
    try:
        result = run_command([
            _tshark_path(), "-I", "-i", interface_path,
            "-a", f"duration:{int(duration_seconds)}", "-w", str(temporary_target),
        ], timeout=int(duration_seconds) + 45)
        if result.returncode != 0:
            raise RuntimeError(result.stderr or result.stdout or "Npcap 被动抓包失败。")
        if not temporary_target.exists() or temporary_target.stat().st_size <= 24:
            raise RuntimeError("抓包完成但文件为空；没有产生有效 PCAP 数据。")
        # Parse the temporary capture before publishing it. A non-empty but
        # corrupt file must not replace a previously valid destination.
        from wifi_recon.services.radio_analysis import analyze_80211_capture
        analysis = analyze_80211_capture(str(temporary_target))
        # Publish only after the full parser/protocol-hierarchy pass succeeds.
        temporary_target.replace(target)
    finally:
        temporary_target.unlink(missing_ok=True)

    return analysis


def summarize_80211_capture(path: str) -> dict:
    """Read only Beacon and Probe Response metadata from a saved capture."""
    result = run_command([
        _tshark_path(), "-r", path, "-Y", MANAGEMENT_FILTER, *FIELD_ARGS,
    ], timeout=90)
    if result.returncode != 0:
        raise RuntimeError(result.stderr or result.stdout or "无法解析抓包文件中的 802.11 管理帧。")
    parsed = parse_80211_rows(result.stdout)
    parsed["message"] = (
        "已解析被动 Beacon/Probe Response 元数据。"
        if parsed["frame_count"] else
        "抓包文件中没有解析到 Beacon/Probe Response；请检查 Monitor Mode、驱动、信道和采集窗口。"
    )
    return parsed
