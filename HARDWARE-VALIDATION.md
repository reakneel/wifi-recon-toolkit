# Hardware validation — hardware-first rebuild

## Known target environment

- OS: Windows 10 x64.
- USB adapter: Qualcomm Atheros AR9271, 2.4 GHz.
- Built-in adapter: Intel Wi-Fi 6 AX200 160MHz.
- User-reported test arrangement: AR9271 enabled and dedicated to Monitor Mode; AX200 disabled.
- User has independently verified that the AR9271 device supports Monitor Mode. This confirms the adapter's reported capability, not that this application's Npcap capture chain has been validated.
- Python is installed.

No current hardware pass is claimed by this document. The software must collect a fresh Windows inventory and actual packet evidence.

## What the application must discover

The hardware page must show actual Windows data, not a configured profile:

- Windows adapter connection name (when assigned).
- InterfaceDescription / PnP FriendlyName.
- Status from NDIS/CIM/PnP, including disabled and not-present devices.
- MAC address.
- Interface GUID.
- ifIndex where available.
- PnP Instance ID.
- Whether Windows reports it as a physical adapter.
- Whether its description identifies it as a wireless adapter.
- The source records used to reconcile the device.

AX200 being disabled must not hide AR9271. A disabled AX200 must not be selected as a scan target. No code may silently substitute a hard-coded adapter name.

## Required 0.2 tests — actual AP discovery

### A. Windows device inventory

Run the app's “刷新真实网卡” action and confirm both the active AR9271 and disabled AX200 (if still present in PnP/CIM) are represented correctly.

Diagnostic commands for comparison:

```powershell
Get-NetAdapter -IncludeHidden |
  Format-List Name,InterfaceDescription,Status,MacAddress,ifIndex,InterfaceGuid,HardwareInterface,Virtual,PnPDeviceID

Get-CimInstance Win32_NetworkAdapter |
  Format-List NetConnectionID,Name,NetConnectionStatus,MACAddress,GUID,PNPDeviceID,PhysicalAdapter,NetEnabled

Get-PnpDevice -Class Net -PresentOnly:$false |
  Format-List Status,FriendlyName,InstanceId
```

Pass criteria:
- The displayed name/description matches Windows Device Manager and PowerShell.
- The AR9271 is not replaced by a static label or inferred from a profile.
- AX200 disabled state is preserved.
- Interface GUID and PnP Instance ID are present when Windows exposes them.

### B. Npcap raw 802.11 prerequisites

- Install Npcap and select **Support raw 802.11 traffic (and monitor mode) for wireless adapters**.
- Install Wireshark/TShark.
- Start the application with Administrator privileges for Monitor Mode.
- Confirm TShark enumerates an NPF interface whose GUID matches the selected AR9271 Windows Interface GUID.
- Confirm WlanHelper reports that the selected interface supports monitor mode.

Npcap documentation: https://npcap.com/guide/npcap-devguide.html

### C. Real nearby Wi-Fi scan

- Select the actual Qualcomm Atheros AR9271 device in the app.
- Choose “Npcap Monitor 被动扫描” or “自动选择” when AX200 remains disabled and AR9271 has no managed WLAN interface.
- The application must map the Windows adapter GUID to the matching NPF GUID; it must never guess from TShark's numeric interface order.
- The 2.4 GHz scan sweeps channels 1–13. Each channel's actual Beacon / Probe Response count is displayed.
- Compare discovered SSIDs/BSSIDs against a separate trusted Wi-Fi analyzer or a known test AP nearby.

Pass criteria:
- At least one known nearby AP is discovered when its Beacon frames are observable on the supported channels.
- The SSID, BSSID and channel match independent observation.
- RSSI is present only when Radiotap supplies it.
- If no frames are received, the result is 0 AP with diagnostic details; it is not a pass and is not converted into a fake success state.
- No credentials, deauthentication, injection, or active probing is performed.

### D. Managed WLAN fallback

When AX200 is intentionally re-enabled for this test:
- The app must identify its actual Windows WLAN interface by GUID.
- It must call Native WLAN API WlanScan on that exact interface and wait for its ACM scan-complete notification.
- Only after completion may it call WlanGetNetworkBssList to retrieve the BSSID list.
- A timeout or scan-fail notification must be an explicit failure; the app must not return the pre-scan BSS cache as if it were new.
- It must preserve multiple BSSIDs belonging to one SSID.
- The Native WLAN BSS structure provides RSSI, link quality and center frequency; authentication/cipher details remain “未解析” until the relevant information elements are decoded.

Microsoft API references:
- https://learn.microsoft.com/en-us/windows/win32/api/wlanapi/nf-wlanapi-wlanscan
- https://learn.microsoft.com/en-us/windows/win32/api/wlanapi/nf-wlanapi-wlangetnetworkbsslist
- https://learn.microsoft.com/en-us/windows/win32/api/wlanapi/nf-wlanapi-wlanregisternotification

## 0.3 Npcap capture validation

- Select the exact AR9271 NPF interface.
- Capture for 30–60 seconds.
- Verify the saved PCAPNG contains 802.11 Beacon / Probe Response frames.
- Inspect channel and Radiotap signal fields in Wireshark.
- A successful TShark process exit with zero management frames is inconclusive, not a successful hardware validation.

## Evidence record

| Item | Result |
|---|---|
| Windows adapter inventory | Pending target-machine validation |
| AR9271 exact Windows name / description | Pending |
| AR9271 Interface GUID ↔ NPF GUID match | Pending |
| Npcap raw 802.11 option confirmed | Pending |
| WlanHelper monitor capability | Pending |
| 2.4 GHz channel sweep | Pending |
| Known AP SSID/BSSID independently matched | Pending |
| PCAPNG management-frame verification | Pending |

**No hardware acceptance is claimed until the pending evidence is recorded from the user's Windows 10 machine.**
