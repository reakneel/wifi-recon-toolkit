"""Aggregate passive 802.11 management-frame observations for visualization."""
from __future__ import annotations


def _as_dbm(value):
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def build_radio_summary(networks: list[dict]) -> dict:
    """Build channel occupancy and signal summaries from observed AP records.

    Counts are observations in the current capture, not airtime utilization.
    """
    channels = {}
    signals = []
    for row in networks:
        channel = str(row.get("channel") or "未知")
        entry = channels.setdefault(channel, {"channel": channel, "ap_count": 0,
                                               "beacon_count": 0, "probe_response_count": 0})
        entry["ap_count"] += 1
        entry["beacon_count"] += int(row.get("beacon_count", 0) or 0)
        entry["probe_response_count"] += int(row.get("probe_response_count", 0) or 0)
        dbm = _as_dbm(row.get("signal_dbm"))
        if dbm is not None:
            signals.append(dbm)

    channel_rows = sorted(
        channels.values(),
        key=lambda item: (item["channel"] == "未知",
                          int(item["channel"]) if item["channel"].isdigit() else 10_000),
    )
    if signals:
        signal_summary = {
            "sample_count": len(signals),
            "minimum_dbm": min(signals),
            "maximum_dbm": max(signals),
            "average_dbm": round(sum(signals) / len(signals), 1),
        }
    else:
        signal_summary = {
            "sample_count": 0, "minimum_dbm": None,
            "maximum_dbm": None, "average_dbm": None,
        }
    return {
        "channel_distribution": channel_rows,
        "signal_summary": signal_summary,
        "interpretation": (
            "信道 AP 数和管理帧数量仅代表本次监听窗口观察到的广播，不等于信道占用率或吞吐量。"
        ),
    }
