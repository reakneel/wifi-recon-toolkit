# External code review checklist — hardware-first rebuild

This repository is under independent review. Please review implementation correctness, not just style or whether unit tests pass. Do not assume that a green CI run proves hardware compatibility.

## 1. Windows physical adapter inventory (0.1 / 0.2)

- Verify Get-NetAdapter, Win32_NetworkAdapter, Get-PnpDevice and Win32_PnPSignedDriver data are merged by stable identifiers (Interface GUID / PnP Instance ID), not display-name guessing.
- Verify the UI displays the actual Windows interface alias, device description, MAC, status, Interface GUID, PnP ID, driver provider/version and physical/virtual classification.
- Verify conflicting or missing physical-device metadata is treated as unknown, not silently assumed physical.
- Verify virtual Wi-Fi Direct adapters remain visible but cannot be used as physical scan targets.
- Verify there are no hard-coded adapter names or sample APs in the runtime path.

## 2. Windows Native WLAN scanning (0.2)

- Audit ctypes layouts, alignment, pointer arithmetic, allocation/free ownership and callback lifetime against Microsoft's WLAN API documentation.
- Verify WlanScan is called on the selected adapter GUID, the app waits for that interface's ACM scan-complete notification, and WlanGetNetworkBssList reads the same interface.
- Verify BSS entries are parsed from the documented structure offsets and IE bounds are checked before reading.
- Verify ullHostTimestamp is converted as FILETIME and old cached BSS entries are excluded from the current scan window; entries without timestamps must remain explicitly unknown.
- Verify zero BSS results, scan failures and timeouts never fall back to stale or fabricated AP rows.

Reference: https://learn.microsoft.com/en-us/windows/win32/api/wlanapi/ns-wlanapi-wlan_bss_entry

## 3. Npcap Monitor Mode passive discovery (0.3)

- Verify the selected Windows Interface GUID maps to exactly one NPF GUID. No guessed TShark numeric index is acceptable.
- Verify Npcap raw 802.11 / Dot11Support, npcap service, TShark version, administrator permission and WlanHelper Monitor Mode support are checked.
- Verify WlanHelper mode and channel are read back after setting them.
- Verify TShark uses monitor-mode capture and only Beacon / Probe Response metadata is parsed for AP discovery.
- Verify BSSID is the AP identity; hidden Beacon and named Probe Response frames from the same BSSID must merge.
- Verify a failed channel switch or mismatched channel readback is not counted as a scan.
- Verify the application does not silently switch a managed adapter into Monitor Mode after a managed scan failure.

Reference: https://npcap.com/guide/npcap-devguide.html

## 4. Current scan truthfulness and UI

- Verify each scan starts with an empty current-results view.
- Verify a zero-result scan clears the current AP table and CSV data; historical AP inventory is shown separately.
- Verify per-channel progress reaches the UI thread safely and the UI remains responsive.
- Verify observation timestamps and freshness labels are derived from real frame/BSS timestamps, never generated to make results look fresh.

## 5. Protocol analysis and security audit (0.4 / 0.5)

- Verify TShark field positions match FIELD_ARGS exactly, including RSN version and frame.time_epoch.
- Verify 2.4/5/6 GHz classification uses captured frequency where available.
- Verify channel counts are described as observed AP/management-frame counts, not airtime utilization.
- Verify RSSI is shown only when Radiotap samples exist.
- Verify AKM/cipher parsing supports numeric and display-name forms without prefix collisions (CCMP vs CCMP-256, SAE vs FT-SAE).
- Verify incomplete RSN metadata remains UNKNOWN instead of being mislabeled open, legacy or WPA2.
- Verify SQLite migrations preserve old data, every connection closes, scan_count increments once per BSSID per scan, and first_seen/last_seen use observation timestamps.

## 6. Bluetooth, GPS and GeoJSON (0.6)

- Verify BLE scanning is passive and uses the supported Windows backend; no pairing or device modification.
- Verify manufacturer/service metadata is not fabricated when absent.
- Verify NMEA RMC checksums, active-fix status, hemisphere and coordinate ranges are validated.
- Verify GPS association requires explicit user confirmation and preserves the observation timestamp separately from the GPS fix timestamp.
- Verify GeoJSON uses [longitude, latitude] coordinate order and warns that exported SSIDs, device addresses and coordinates are sensitive.

## 7. Security and release gates

- No deauthentication, jamming, packet injection, credential capture, password cracking or active Bluetooth pairing.
- Do not mark hardware compatibility as passed based on CI or mocked tests.
- Keep main unchanged until the user reviews the code and accepts the staged results.
- Report every finding with file/line, severity, reproducible scenario and a proposed test. Distinguish confirmed defects from hardware-dependent hypotheses.
