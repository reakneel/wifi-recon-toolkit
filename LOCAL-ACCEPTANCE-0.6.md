# Local acceptance checklist — 0.2 through 0.6

This checklist is for the user's Windows 10 machine. GitHub Actions passing does not satisfy hardware acceptance. Record actual outputs and attach screenshots/logs where appropriate.

## Before testing

- [ ] Extract the release ZIP to a clean working folder.
- [ ] Run `scripts\doctor.bat` and save the complete output.
- [ ] Record Windows build, Python version, AX200 driver version, AR9271 driver version, Npcap version and TShark version.
- [ ] Confirm the test networks/devices are owned by you or explicitly authorized.
- [ ] Keep the original main v0.4.0 baseline ZIP unchanged.

## 0.2 — Windows WLAN API and AP inventory

**Hardware arrangement:** temporarily enable Intel AX200 for managed WLAN scanning. AR9271 remains dedicated to Monitor Mode and should not be treated as the netsh managed interface.

- [ ] Confirm WLAN AutoConfig (WlanSvc) is running.
- [ ] Run `netsh wlan show interfaces`; confirm AX200 appears as a managed WLAN interface.
- [ ] Run one app scan; confirm SSID, BSSID, signal, channel, authentication and encryption populate.
- [ ] Confirm multiple BSSIDs sharing one SSID appear as separate AP rows.
- [ ] Run a second scan; confirm stable BSSID rows keep first_seen, update last_seen and increment scan_count.
- [ ] Confirm records without BSSID do not accumulate as false stable AP identities.
- [ ] Export CSV and inspect UTF-8 headers and timestamps.
- [ ] Disable AX200 again if the dedicated AR9271 capture arrangement is required.

**Pass evidence:** screenshots of interface status and AP table, exported CSV, app log.

## 0.3 — Npcap / TShark compatibility

- [ ] Install Npcap with raw 802.11 / monitor-mode support enabled.
- [ ] Install Wireshark/TShark and ensure `tshark.exe` is on PATH.
- [ ] In 数据包分析, run “检查 Npcap/TShark 环境”; record version and interface enumeration.
- [ ] Enumerate interfaces and manually identify the AR9271 interface. Do not guess by interface number.
- [ ] Start a 30–60 second passive capture on an authorized test network.
- [ ] Confirm the output PCAP/PCAPNG exists and is non-empty.
- [ ] Confirm Beacon / Probe Response frames and channel metadata are present.
- [ ] If zero frames appear, record the result as inconclusive and preserve TShark output; do not label the adapter unsupported.

**Pass evidence:** TShark version, interface list, capture file metadata, parsed frame count and channel list.

## 0.4 — 802.11 protocol and radio analysis

- [ ] Import a known PCAP/PCAPNG containing authorized Beacon / Probe Response traffic.
- [ ] Confirm SSID, BSSID, channel, signal metadata and frame counts parse correctly.
- [ ] Compare a sample against Wireshark packet details.
- [ ] Confirm channel distribution is shown.
- [ ] Confirm signal sample count, min/max/average are shown when radiotap signal values exist.
- [ ] Confirm the UI labels these as observations, not airtime utilization.

**Pass evidence:** source capture, UI output and Wireshark comparison notes.

## 0.5 — Audit rules and SQLite history

- [ ] Run a scan and confirm a local SQLite database is created under `%LOCALAPPDATA%\WiFiReconToolkit\history.sqlite3`.
- [ ] Confirm AP rows appear in 历史数据库.
- [ ] Run another scan and confirm scan_count increments by BSSID.
- [ ] Confirm first_seen remains stable and last_seen updates.
- [ ] Confirm open/WEP/legacy WPA findings are classified by the defensive rules.
- [ ] Close and reopen the application; confirm history remains.
- [ ] Inspect database contents and verify no passwords, PSKs or credential material are stored.

**Pass evidence:** history table screenshots and database file path/size.

## 0.6 — Bluetooth, GPS and environment mapping

- [ ] Run “枚举 Windows 蓝牙设备”; verify the result reflects Windows PnP-enumerated devices only.
- [ ] Confirm the UI does not claim to perform active BLE advertising scans or pairing.
- [ ] Import a user-provided NMEA RMC log and confirm valid fixes and UTC timestamps are parsed.
- [ ] Confirm invalid/inactive fixes and bad checksums are rejected.
- [ ] Complete a Wi-Fi scan and, if desired, enumerate Bluetooth devices.
- [ ] Explicitly confirm the GPS association dialog before recording coordinates.
- [ ] Export GeoJSON and open it in a local GIS/GeoJSON viewer.
- [ ] Verify coordinate order is longitude, latitude and that SSID/BSSID/device metadata is correct.
- [ ] Review the GeoJSON for sensitive location and device information before sharing.

**Pass evidence:** NMEA sample (redacted if needed), Bluetooth inventory, GeoJSON file and local viewer screenshot.

## Final acceptance

- [ ] All applicable tests above pass.
- [ ] Any failed or inconclusive hardware tests are documented with exact logs.
- [ ] No unsupported hardware claim is inferred from CI or interface enumeration alone.
- [ ] User confirms 0.2–0.6 acceptance before any 1.0 packaging/release work begins.

Acceptance status: **Pending user-side Windows 10 validation.**
