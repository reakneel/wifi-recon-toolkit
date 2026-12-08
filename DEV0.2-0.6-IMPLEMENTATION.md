# Development implementation report — 0.2 through 0.6

## Branching and baseline

- Base: user's manually uploaded `main` v0.4.0 baseline.
- 0.2 work began on `dev0.2.0`.
- Continued milestone work is on `dev0.6.0`, which includes the 0.2 AP inventory correction and sequential 0.3–0.6 commits.
- Neither branch is merged into `main` by this work.

## Milestone implementation

### 0.2 — WLAN discovery and AP inventory
- Parse Windows managed WLAN output by BSSID.
- Preserve multi-BSSID SSIDs and normalize BSSID formatting.
- Track session-level first/last seen and scan counts.
- Anonymous rows without BSSID are limited to the current scan to avoid fake identity accumulation.
- CSV export includes normalized fields and inventory metadata.

### 0.3 — Npcap/TShark compatibility
- Read-only TShark version and interface enumeration preflight.
- Explicit capture metadata verdict: validated, partial or inconclusive.
- Zero-frame capture is not treated as proof of unsupported Monitor Mode.
- Preflight is wired into the packet-analysis UI.

### 0.4 — Protocol and radio analysis
- Parse Beacon and Probe Response metadata from TShark fields.
- Aggregate AP and management-frame counts by channel.
- Summarize available signal samples.
- UI describes channel counts as observed broadcasts, not airtime utilization.

### 0.5 — Defensive audit history
- Local SQLite schema for scan sessions, AP inventory, scan observations, audit findings and geolocated observations.
- Parameterized SQL and bounded list queries.
- Automatic local persistence after a successful scan.
- History UI lists stable BSSID records.
- No credential fields or secret collection.

### 0.6 — Bluetooth, GPS and mapping
- Read Windows PnP Bluetooth devices already enumerated by the operating system.
- Parse user-imported NMEA RMC logs; do not access OS location services automatically.
- Require an explicit UI confirmation before associating AP/Bluetooth inventory with GPS coordinates.
- Export survey observations as GeoJSON.

## Verification boundary

Automated unit tests and Windows GitHub Actions are intended to validate parsing, database behavior and packaging. They cannot verify the user's specific AR9271 driver, Npcap raw 802.11 support, AX200 managed WLAN scan, physical GPS receiver or Windows Bluetooth device list. Those checks remain pending in `LOCAL-ACCEPTANCE-0.6.md`.

## Security boundary

No deauthentication, jamming, packet injection, credential capture, Wi-Fi password cracking, active Bluetooth pairing or attacks against third-party devices are implemented.
