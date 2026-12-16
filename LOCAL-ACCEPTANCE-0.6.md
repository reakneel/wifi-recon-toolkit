# 0.4–0.6 implementation and Windows hardware acceptance

This document separates source implementation, automated tests and physical-device acceptance. A passing CI run does not prove that the target Windows 10 adapters or GPS receiver work.

## 0.4 — 802.11 protocol and radio analysis

- [ ] Import the same PCAP/PCAPNG into the app and Wireshark.
- [ ] Compare management-frame subtype counts using Wireshark display filters for Association, Reassociation, Probe, Beacon, Authentication, Disassociation, Deauthentication and Action.
- [ ] Verify AP inventory contains Beacon/Probe Response BSSIDs only; subtype totals must not be reported as AP count.
- [ ] Compare channel and BSSID counts with the capture.
- [ ] Compare Radiotap RSSI samples; absent signal metadata must remain unknown.
- [ ] Confirm channel counts are observations, not airtime utilization or spectrum occupancy.

## 0.5 — history database and defensive security audit

- [ ] Complete at least two scans of the same AP and confirm BSSID, first_seen, last_seen, scan_count and per-session observations persist after restart.
- [ ] Confirm duplicate BSSIDs within one scan increment scan_count once.
- [ ] Confirm Open, WEP, Legacy Privacy, TKIP, legacy WPA, WPA2, WPA2/WPA3 transition, WPA3-Personal, WPA3-Enterprise and Suite-B-192 are classified from decoded fields.
- [ ] Confirm unknown/missing security fields remain UNKNOWN and are never inferred to be Open.
- [ ] Confirm audit findings retain session, BSSID, timestamp, severity and defensive advice.
- [ ] Confirm no passwords, PSKs or credentials are stored.

## 0.6 — BLE, live GPS and environment mapping

- [ ] Run passive BLE scan and compare address, local name, RSSI, Service UUIDs, Manufacturer Data and Tx Power with a trusted BLE scanner.
- [ ] Confirm passive mode; the app must not connect, pair or read GATT characteristics.
- [ ] Refresh GPS serial ports and identify the actual USB GPS COM port.
- [ ] Select the receiver's baud rate and read a live checksummed RMC fix.
- [ ] Confirm void fixes, invalid checksums and invalid coordinates are rejected.
- [ ] Import a historical NMEA file and verify valid fixes and rejected-line reporting.
- [ ] Complete Wi-Fi and/or BLE observations at a known location and explicitly confirm GPS association.
- [ ] Export GeoJSON; verify longitude/latitude coordinate order and retained BLE manufacturer metadata.
- [ ] Review precise coordinates, SSIDs, BSSIDs and BLE addresses before sharing the export.

## Evidence record

| Evidence | Status |
|---|---|
| 802.11 management subtype counts match Wireshark | Pending |
| Channel / Radiotap RSSI comparison | Pending |
| SQLite persistence and migrations | Pending |
| Defensive audit rule coverage | Pending |
| BLE passive scan on target adapter | Pending |
| BLE Manufacturer Data / Tx Power retained in GeoJSON | Pending |
| USB GPS COM port enumeration | Pending |
| Live GPS RMC fix | Pending |
| GeoJSON opens in QGIS or another viewer | Pending |
| Windows EXE and installer launch | Pending |

**Acceptance status: Pending target Windows 10 evidence. No physical-hardware pass is claimed by source code or CI alone.**
