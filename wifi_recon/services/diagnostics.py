import os
import platform
import shutil
from wifi_recon.core.commands import run_command
from wifi_recon.services.hardware import assess_wireless_hardware


def collect_diagnostics():
    adapter = run_command(["powershell", "-NoProfile", "-NonInteractive", "-Command",
        "Get-NetAdapter | Select-Object Name,InterfaceDescription,Status,MacAddress | Format-List"])
    pnp = run_command(["powershell", "-NoProfile", "-NonInteractive", "-Command",
        "Get-PnpDevice -Class Net -PresentOnly:$false | Select-Object Status,Class,FriendlyName,InstanceId | Format-List"], timeout=35)
    caps = run_command(["netsh", "wlan", "show", "wirelesscapabilities"])
    interfaces = run_command(["netsh", "wlan", "show", "interfaces"])
    paths = [r"C:\\Windows\\System32\\Npcap\\wpcap.dll",
             r"C:\\Windows\\System32\\Npcap\\Packet.dll",
             r"C:\\Windows\\System32\\drivers\\npcap.sys"]
    adapter_text = adapter.stdout or adapter.stderr
    caps_text = caps.stdout or caps.stderr
    assessment = assess_wireless_hardware(adapter_text, caps_text)
    return {
        "os": platform.platform(),
        "adapters": adapter_text or "无法读取网卡信息",
        "pnp_devices": pnp.stdout or pnp.stderr or "无法读取 PnP 网卡设备信息",
        "wireless_capabilities": caps_text or "无法读取 WLAN 能力",
        "interfaces": interfaces.stdout or interfaces.stderr or "未发现 WLAN 接口",
        "hardware_assessment": assessment,
        "npcap_files": [p for p in paths if os.path.exists(p)],
        "tshark": shutil.which("tshark"),
    }
