# Local acceptance — rebuilt 0.2 through 0.6

This checklist is for the user's Windows 10 x64 computer. GitHub Actions passing does not replace any hardware step below.

## Prepare

- [ ] Extract the source ZIP to a clean folder.
- [ ] Run PowerShell as Administrator for Monitor Mode / Npcap tests.
- [ ] Install Python 3.11, Npcap, Wireshark/TShark and Bleak dependencies.
- [ ] Run `scripts\doctor.bat` and save the full output.
- [ ] Record Windows build, AR9271 driver provider/version, AX200 driver provider/version, Npcap version and TShark version.
- [ ] Keep the original main v0.4.0 baseline untouched.

## 0.2 — real Windows adapter and Wi-Fi discovery

- [ ] Click “刷新真实网卡”; compare the AR9271 name, description, status, MAC, GUID, PnP ID and driver version with Device Manager / PowerShell.
- [ ] Confirm disabled AX200 remains visible as disabled if PnP exposes it; it must not be selected while disabled.
- [ ] For managed scan, temporarily enable AX200; verify Native WLAN scan-complete notification and BSS results.
- [ ] Confirm known nearby AP SSID/BSSID/channel/RSSI against a separate trusted analyzer.
- [ ] Keep AX200 disabled for the AR9271 Monitor Mode test.
- [ ] Select AR9271; run Npcap Monitor scan; confirm real Beacon/Probe Response rows are shown.
- [ ] Confirm a zero-frame result stays zero and includes diagnostics.
- [ ] Run a second scan and verify first/last seen and scan counts.

## 0.3 — Npcap compatibility

- [ ] Confirm Npcap installer option “Support raw 802.11 traffic (and monitor mode) for wireless adapters” is enabled.
- [ ] Confirm registry `Dot11Support=1`.
- [ ] Confirm service `npcap` is RUNNING.
- [ ] Confirm `tshark -v` reports Npcap version.
- [ ] Confirm WlanHelper Monitor Mode capability and exact Windows GUID ↔ NPF GUID match.
- [ ] Capture 30–60 seconds; inspect the resulting PCAPNG in Wireshark for Beacon/Probe Response frames.
- [ ] Record actual frame count and Radiotap availability.

## 0.4 — protocol and radio analysis

- [ ] Import the captured PCAP/PCAPNG in the Packet Analysis tab.
- [ ] Compare BSSID, Beacon/Probe Response counts and channel against Wireshark.
- [ ] Verify channel distribution reflects observed AP/frame counts only.
- [ ] Verify RSSI min/max/average appears only when Radiotap samples exist.
- [ ] Confirm RSN/WPA/privacy metadata matches Wireshark packet details where present.

## 0.5 — history and audit

- [ ] Run at least two scans of the same AP.
- [ ] Confirm database exists at `%LOCALAPPDATA%\WiFiReconToolkit\history.sqlite3`.
- [ ] Confirm BSSID, first_seen, last_seen and scan_count persist after app restart.
- [ ] Confirm duplicate BSSID rows in one scan increment the scan count only once.
- [ ] Confirm open/WEP/Legacy Privacy/TKIP/WPA/WPA2/WPA3 rules reflect actual parsed metadata.
- [ ] Confirm unknown security fields remain unknown rather than being called open.
- [ ] Confirm no password, PSK or credential material is stored.

## 0.6 — BLE, GPS and mapping

- [ ] Click “扫描附近 BLE（被动广播）”; confirm nearby advertisements appear with address, local name, RSSI and service UUIDs.
- [ ] Confirm passive mode; no pairing, connection or GATT read is performed.
- [ ] Import a checksummed NMEA RMC log; verify active fixes and UTC time.
- [ ] Confirm invalid checksum and void fixes are rejected.
- [ ] Run Wi-Fi and/or BLE observations at a known location.
- [ ] Select the correct GPS fix and explicitly confirm the location association.
- [ ] Export GeoJSON and open it in QGIS or another local viewer.
- [ ] Verify longitude/latitude order and inspect SSID/BSSID/BLE address properties before sharing.

## Evidence to return

For failures, include the exact step, Windows adapter name/description, driver version, error text and relevant screenshots/logs. Redact SSIDs, MAC/BLE addresses and precise coordinates if they are not needed for debugging.

Acceptance status: **Pending user-side Windows 10 validation.**
