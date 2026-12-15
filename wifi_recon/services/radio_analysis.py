"""802.11 channel and signal analysis from a saved PCAP/PCAPNG."""
from __future__ import annotations

from collections import defaultdict

from wifi_recon.core.commands import run_command
from wifi_recon.services.pcap_review import (
    FIELD_ARGS, MANAGEMENT_FILTER, _tshark_path, parse_80211_rows,
)


def summarize_radio_observations(parsed: dict) -> dict:
    networks = list(parsed.get("networks", []))
    channels: dict[tuple[str, int], dict] = {}
    signal_samples: list[int] = []
    for network in networks:
        channel = network.get("channel_num")
        if channel is not None:
            band = str(network.get("band") or "未知")
            key = (band, int(channel))
            item = channels.setdefault(key, {
                "band": band, "channel": int(channel), "ap_count": 0,
                "beacon_count": 0, "probe_response_count": 0,
            })
            item["ap_count"] += 1
            item["beacon_count"] += int(network.get("beacon_count") or 0)
            item["probe_response_count"] += int(network.get("probe_response_count") or 0)
        signal_samples.extend(
            int(value) for value in network.get("signal_samples_dbm", [])
            if value is not None
        )

    channel_distribution = [channels[key] for key in sorted(channels, key=lambda item: (item[0], item[1]))]
    signal_summary = {
        "sample_count": len(signal_samples),
        "average_dbm": round(sum(signal_samples) / len(signal_samples), 1) if signal_samples else None,
        "minimum_dbm": min(signal_samples) if signal_samples else None,
        "maximum_dbm": max(signal_samples) if signal_samples else None,
    }
    return {
        "frame_count": int(parsed.get("frame_count", 0)),
        "ap_count": len(networks),
        "channel_distribution": channel_distribution,
        "signal_summary": signal_summary,
        "interpretation": (
            "信道统计表示本抓包文件中观察到的 AP / 管理帧数量，不是空口占用率或信道利用率。"
            "RSSI 只在 Radiotap 提供信号样本时计算。"
        ),
    }


def analyze_80211_capture(path: str) -> dict:
    """Parse Beacon/Probe Response frames and protocol hierarchy from a capture."""
    tshark = _tshark_path()
    fields = run_command([
        tshark, "-r", str(path), "-Y", MANAGEMENT_FILTER, *FIELD_ARGS,
    ], timeout=120)
    if fields.returncode != 0:
        raise RuntimeError(fields.stderr or fields.stdout or "无法解析 PCAP 中的 802.11 管理帧。")
    parsed = parse_80211_rows(fields.stdout)
    summary = summarize_radio_observations(parsed)
    hierarchy = run_command([tshark, "-r", str(path), "-q", "-z", "io,phs"], timeout=90)
    if hierarchy.returncode != 0:
        raise RuntimeError(hierarchy.stderr or hierarchy.stdout or "无法读取抓包协议层级。")
    return {
        **summary,
        "networks": parsed["networks"],
        "protocol_summary": hierarchy.stdout or hierarchy.stderr or "无协议层级统计。",
        "message": (
            "已完成 Beacon / Probe Response 解析。"
            if summary["frame_count"] else
            "抓包文件中没有解析到 Beacon / Probe Response；请确认抓包接口、Monitor Mode、信道和捕获窗口。"
        ),
    }
