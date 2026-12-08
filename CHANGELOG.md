# Changelog

## dev0.6.0 — Bluetooth, GPS and wireless environment mapping
- Add Windows PnP Bluetooth device inventory for devices already enumerated by the OS; no active pairing or BLE scan is implied.
- Add NMEA RMC log import with checksum handling, valid-fix filtering, UTC timestamps and coordinate conversion.
- Add explicit user-confirmed association between the current AP scan and an imported GPS point.
- Persist geolocated observations in the local SQLite history store.
- Export local survey observations as GeoJSON.
- Keep location acquisition local and user-initiated; no location upload or online map dependency.

## dev0.5.0 — Defensive audit history
- Add local SQLite scan sessions, AP inventory history and audit findings.
- Track AP first/last seen and scan counts by normalized BSSID.
- Keep anonymous AP observations out of the stable BSSID inventory.
- Add a local history view in the desktop UI; no credentials are stored.

## dev0.4.0 — 802.11 protocol and radio analysis
- Aggregate Beacon / Probe Response counts by observed channel.
- Summarize available radiotap signal samples.
- Show channel distribution and signal summaries in the capture UI.
- Explicitly label channel counts as observations, not airtime utilization.

## dev0.3.0 — Npcap/TShark compatibility preflight
- Add read-only TShark version and capture-interface checks.
- Add capture metadata verdicts: validated, partial, or inconclusive.
- Treat zero-frame captures as inconclusive rather than proof of unsupported hardware.
- Add a preflight action to the packet-analysis UI.

## dev0.2.0 — Windows WLAN and AP inventory
- Parse and normalize AP records by BSSID, preserving multiple BSSIDs for the same SSID.
- Deduplicate repeated BSSID rows within a scan and retain the strongest signal observation.
- Maintain a session-scoped inventory with first/last seen timestamps and scan counts.
- Avoid accumulating anonymous no-BSSID rows across scans.
- Add band and inventory metadata to the discovery table and CSV export.
- Report WLAN AutoConfig and missing managed WLAN interface conditions explicitly.
- Keep managed WLAN discovery separate from AR9271 Monitor Mode / Npcap capture.

## 0.4.0 baseline
- Add bounded-duration passive capture through TShark/Npcap with an explicit Monitor Mode request.
- Add interface selection and capture-duration controls.
- Save raw captures as PCAP/PCAPNG and summarize Beacon / Probe Response metadata.
- Capture is receive-only; no injection, deauthentication, channel hopping, or credential collection.
