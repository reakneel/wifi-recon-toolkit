# Hardware-first acceptance plan — restart from real discovery

This document deliberately does NOT claim that 0.2–0.6 are accepted. The current rebuild is focused on the 0.2 foundation: real Windows adapter inventory and real nearby Wi-Fi discovery. Later milestones remain blocked until the actual scan path is reviewed and shown to work.

## 0.2 — real Windows adapter inventory

- [ ] Extract the latest source ZIP to a clean directory.
- [ ] Run the application on Windows 10 x64.
- [ ] Click “刷新真实网卡”.
- [ ] Compare each row against Windows Device Manager and these commands:

    Get-NetAdapter -IncludeHidden | Format-List Name,InterfaceDescription,Status,MacAddress,ifIndex,InterfaceGuid,HardwareInterface,Virtual,PnPDeviceID

    Get-CimInstance Win32_NetworkAdapter | Format-List NetConnectionID,Name,NetConnectionStatus,MACAddress,GUID,PNPDeviceID,PhysicalAdapter,AdapterTypeID

    Get-PnpDevice -Class Net -PresentOnly:$false | Format-List Status,FriendlyName,InstanceId

- [ ] Confirm the actual AR9271 Windows name, interface description, status, MAC, GUID, PnP Instance ID and driver version are displayed.
- [ ] Confirm AX200 remains visible with its real disabled state if Windows reports it.
- [ ] Confirm virtual Wi-Fi Direct adapters remain visible in inventory but are not offered as physical scan targets.
- [ ] Confirm no model name is hard-coded as a substitute for the live Windows result.

## 0.2 — actual nearby Wi-Fi discovery

### Managed WLAN path (AX200)

- [ ] Temporarily enable AX200 in Windows Device Manager.
- [ ] Refresh the adapter inventory and select the AX200 row.
- [ ] Choose “Windows WLAN 托管扫描”.
- [ ] Confirm the app uses the matching Interface GUID, triggers Native WLAN WlanScan, waits for the scan-complete notification, and then reads WlanGetNetworkBssList.
- [ ] Compare SSID, BSSID, channel and signal against a separate trusted Wi-Fi analyzer.
- [ ] Confirm a timeout or failed scan produces an explicit error, not stale AP data.

### Passive Monitor path (AR9271)

- [ ] Keep AX200 disabled if testing the dedicated AR9271 setup.
- [ ] Install Npcap with “Support raw 802.11 traffic (and monitor mode) for wireless adapters” enabled.
- [ ] Install Wireshark/TShark and run the app as Administrator.
- [ ] Confirm Npcap Dot11Support is enabled and the npcap service is running.
- [ ] Confirm WlanHelper reports Monitor Mode support for the selected AR9271.
- [ ] Confirm the Windows Interface GUID maps to exactly one NPF GUID; the app must not guess by interface number.
- [ ] Start a 2.4 GHz passive scan and confirm the driver channel readback matches each requested channel before TShark capture begins.
- [ ] Compare known nearby AP SSIDs/BSSIDs with a separate trusted Wi-Fi analyzer.
- [ ] Confirm the UI shows only this scan's AP rows. A zero-result scan must clear the current result table rather than leaving old APs visible.
- [ ] Confirm zero frames are reported as zero observations, not a successful scan.

## 0.3 — Npcap capture validation (blocked on 0.2 hardware evidence)

- [ ] Only begin after the AR9271 scan path above is reviewed.
- [ ] Capture a 30–60 second PCAPNG on the confirmed AR9271 NPF interface.
- [ ] Inspect Beacon / Probe Response frames and Radiotap channel/RSSI metadata in Wireshark.
- [ ] Record the exact TShark version, Npcap version, driver version and frame count.

## 0.4–0.6 — not ready for acceptance

Protocol/radio analysis, audit history, BLE scanning, GPS import and GeoJSON mapping must be re-reviewed and re-tested after 0.2 and 0.3 are confirmed. Their presence in the repository or UI is not evidence that those milestones are complete.

## Evidence to return

For a failure, include the exact step, adapter name/description, driver provider/version, app error, scripts/doctor.bat output and (where relevant) TShark interface list. Redact private SSIDs, device addresses and precise coordinates if they are not needed.

**Acceptance status: Pending. No Windows 10 hardware pass is claimed by CI.**
