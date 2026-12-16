# Hardware acceptance — hardware-first rebuild 0.2–0.6

## Target environment

- Windows 10 x64.
- USB Wi-Fi adapter: Qualcomm Atheros AR9271, 2.4 GHz.
- Built-in Wi-Fi adapter: Intel Wi-Fi 6 AX200 160MHz.
- User-reported arrangement: AR9271 enabled for Monitor Mode; AX200 disabled.
- User has independently verified AR9271 Monitor Mode capability. This does **not** prove that the application's Npcap/TShark chain works.
- Python is installed.

All results below are **pending target-machine validation**. GitHub Actions passing is not hardware acceptance.

## 0.2 — actual Windows adapter inventory and nearby AP discovery

### A. Verify real Windows device identity

Run “刷新真实网卡” and compare the UI with:

```powershell
Get-NetAdapter -IncludeHidden |
  Format-List Name,InterfaceDescription,Status,MacAddress,ifIndex,InterfaceGuid,HardwareInterface,Virtual,NdisPhysicalMedium,PnPDeviceID

Get-CimInstance Win32_NetworkAdapter |
  Format-List NetConnectionID,Name,NetConnectionStatus,MACAddress,GUID,PNPDeviceID,PhysicalAdapter,NetEnabled,AdapterTypeID,AdapterType

Get-PnpDevice -Class Net -PresentOnly:$false |
  Format-List Status,FriendlyName,InstanceId

Get-CimInstance Win32_PnPSignedDriver -Filter "DeviceClass='NET'" |
  Format-List DeviceName,DriverVersion,DriverProviderName,DriverDate,InfName,DeviceID
```

Pass criteria:
- AR9271's actual Windows connection name, InterfaceDescription, status, MAC, GUID and PnP Instance ID are shown when Windows exposes them.
- Driver provider/version is displayed from signed PnP driver metadata.
- Disabled AX200 remains visible as disabled if Windows exposes it; it is never selected as a scan target while disabled.
- Unknown physical/virtual status is displayed as unknown, not guessed.
- No adapter name, GUID or MAC is hard-coded.

### B. AX200 managed WLAN scan

Temporarily enable AX200 for this test while keeping AR9271 dedicated to Monitor Mode.

- Confirm WLAN AutoConfig is running.
- Confirm AX200 appears in `netsh wlan show interfaces`.
- Confirm the interface GUID exactly matches the Windows adapter GUID.
- Start a scan and verify the app calls Native WLAN API `WlanScan`.
- Confirm it waits for that interface's ACM scan-complete notification before calling `WlanGetNetworkBssList`.
- Compare SSID/BSSID/channel/RSSI/link quality against a known nearby AP and another trusted Wi-Fi analyzer.
- Run a second scan and confirm the persistent history increments only for BSSIDs observed in that scan.

A scan timeout or driver failure must be shown as a failure. The application must never return a pre-scan cache as a new scan result.

### C. AR9271 Npcap passive scan

- Install Npcap with **Support raw 802.11 traffic (and monitor mode) for wireless adapters** enabled.
- Confirm registry value `HKLM\SYSTEM\CurrentControlSet\Services\npcap\Parameters\Dot11Support=1`.
- Confirm Windows service `npcap` is RUNNING.
- Confirm `tshark -v` reports an **Npcap version**, not WinPcap.
- Run the app elevated as Administrator.
- Confirm WlanHelper reports Monitor Mode support for the selected AR9271 GUID.
- Confirm TShark's NPF GUID exactly matches that Windows Interface GUID.
- Run the 2.4 GHz passive channel sweep. Channels 1–14 are attempted; a channel rejected by the driver/regulatory domain is recorded as skipped, not treated as scanned.
- Compare observed SSID/BSSID/channel with a known nearby AP.

Pass criteria:
- At least one known nearby AP is discovered when its Beacon/Probe Response frames are observable during the scan window.
- BSSID and channel match independent observation.
- RSSI is displayed only when Radiotap provides a valid signal sample.
- Zero frames is an inconclusive/failed capture result, never a successful scan.
- No deauthentication, injection, jamming, credential capture or password cracking.

## 0.3 — Npcap/TShark capture validation

- Run “检查 Npcap / Monitor Mode”.
- Confirm Dot11Support, Npcap service, TShark Npcap runtime, Administrator status and NPF interface enumeration.
- Capture an authorized test network for 30–60 seconds.
- Verify PCAPNG exists and is non-empty.
- Open the capture in Wireshark and verify Beacon/Probe Response frames and Radiotap metadata.
- If TShark exits successfully but no management frames are present, record the result as inconclusive.

## 0.4 — protocol and radio analysis

- Import the captured PCAP/PCAPNG.
- Compare parsed Beacon/Probe Response count and BSSID list against Wireshark.
- Confirm channel distribution uses observed AP/frame counts, not a fabricated airtime/utilization percentage.
- Confirm RSSI average/minimum/maximum only appears when Radiotap samples exist.
- Confirm all decoded management-frame subtype counts (Association, Probe, Beacon, Authentication, Deauthentication, Action, etc.) match Wireshark display filters.
- Confirm AP inventory remains limited to Beacon/Probe Response and is not inflated by other management frames.
- Confirm RSN/WPA/privacy information is extracted from actual IEs where available; missing security metadata remains unknown.

## 0.5 — local history and security audit

- Complete at least two scans of the same known AP.
- Confirm SQLite database exists at `%LOCALAPPDATA%\WiFiReconToolkit\history.sqlite3`.
- Confirm BSSID identity, first_seen, last_seen and scan_count persist after closing and reopening the app.
- Confirm one scan with duplicate observations increments scan_count only once per BSSID.
- Confirm open/WEP/legacy privacy/TKIP/WPA/WPA2/WPA3 and WPA2/WPA3 transition findings reflect decoded fields.
- Confirm WPA3 Enterprise Suite-B / Suite-B-192 AKM values are not mislabeled as WPA2 Enterprise.
- Confirm unknown authentication/encryption is not silently labelled open.
- Confirm no passwords, PSKs or credentials are stored.
- Confirm database operations release file handles and the database can be moved/removed after the app closes.

## 0.6 — passive BLE, GPS and GeoJSON survey

- Install Bleak from `requirements.txt`.
- Run “扫描附近 BLE（被动广播）”; verify nearby advertisement address, local name, RSSI, advertised service UUIDs, Manufacturer Data and Tx Power.
- Confirm scan mode is passive and the app does not connect, pair or read GATT characteristics.
- Click “刷新 GPS 串口”; verify the actual USB GPS COM port appears, or enter the COM port manually.
- Select the receiver baud rate (commonly 9600) and read a live NMEA RMC fix from the USB/serial GPS receiver.
- Confirm invalid checksums and void (V) fixes are ignored and the serial port is closed after a valid fix or timeout.
- Also import a user-provided NMEA log containing checksummed RMC sentences.
- Confirm active fixes, UTC timestamps, hemisphere and decimal coordinates parse correctly.
- Confirm invalid checksums and void (V) fixes are rejected.
- Complete Wi-Fi and/or BLE observations at a known location.
- Explicitly confirm the GPS association dialog and verify the selected fix time corresponds to the observation window.
- Export GeoJSON and open it in QGIS or another local GeoJSON viewer.
- Verify coordinate order is longitude, latitude and AP/BLE properties match the selected observations.
- Review SSIDs, BSSIDs, BLE addresses and precise location before sharing the export.

## Evidence record

| Evidence | Status |
|---|---|
| Real AR9271 Windows name / description / GUID / PnP ID | Pending |
| Signed AR9271 driver provider/version | Pending |
| AX200 Native WLAN scan returns known nearby BSSID | Pending |
| AR9271 Npcap GUID match and Dot11Support=1 | Pending |
| AR9271 passive Beacon/Probe Response capture | Pending |
| PCAPNG Wireshark comparison | Pending |
| 0.4 channel/RSSI analysis comparison | Pending |
| 0.5 persistence and audit findings | Pending |
| BLE passive advertisement scan | Pending |
| NMEA RMC import and checksum rejection | Pending |
| GeoJSON opened and coordinate order verified | Pending |

**No target-hardware acceptance is claimed until the evidence above is collected from the user's Windows 10 machine.**
