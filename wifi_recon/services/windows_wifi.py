import re
from wifi_recon.core.commands import run_command

LABELS = {
    "signal": ("Signal", "信号"),
    "channel": ("Channel", "信道"),
    "authentication": ("Authentication", "身份验证", "验证"),
    "encryption": ("Encryption", "加密"),
    "radio": ("Radio type", "无线电类型"),
}

def _value(line, aliases):
    for alias in aliases:
        m = re.match(rf"^\s*{re.escape(alias)}\s*:\s*(.*?)\s*$", line, re.I)
        if m:
            return m.group(1).strip()
    return None

def parse_networks(text):
    networks, current, bssid_data = [], None, None

    def save_bssid():
        if current is not None and bssid_data is not None:
            row = dict(current)
            row.update(bssid_data)
            networks.append(row)

    def save_network():
        nonlocal current, bssid_data
        save_bssid()
        if current is not None and not any(x.get("ssid") == current.get("ssid") for x in networks):
            networks.append(dict(current))
        current, bssid_data = None, None

    for line in text.splitlines():
        m = re.match(r"^\s*SSID\s+\d+\s*:\s*(.*)$", line, re.I)
        if m:
            save_network()
            current = {"ssid": m.group(1).strip() or "(隐藏 SSID)"}
            continue
        if current is None:
            continue
        m = re.match(r"^\s*BSSID\s+\d+\s*:\s*(.*)$", line, re.I)
        if m:
            save_bssid()
            bssid_data = {"bssid": m.group(1).strip()}
            continue
        target = bssid_data if bssid_data is not None else current
        for key, aliases in LABELS.items():
            value = _value(line, aliases)
            if value is not None:
                target[key] = value
                break

    save_network()
    for row in networks:
        m = re.search(r"(\d+)\s*%", row.get("signal", ""))
        row["signal_pct"] = int(m.group(1)) if m else None
        m = re.search(r"\d+", row.get("channel", ""))
        row["channel_num"] = int(m.group()) if m else None
    return networks

def scan_wifi():
    result = run_command(["netsh", "wlan", "show", "networks", "mode=bssid"])
    if result.returncode != 0:
        raise RuntimeError(result.stderr or result.stdout or "netsh 扫描失败")
    return parse_networks(result.stdout), result.stdout

def get_interfaces():
    result = run_command(["netsh", "wlan", "show", "interfaces"])
    return result.stdout or result.stderr

def get_profiles():
    # Profile names only; saved credentials are never extracted.
    result = run_command(["netsh", "wlan", "show", "profiles"])
    return result.stdout or result.stderr
