# dev0.2.0 implementation record

## Base and branch lineage
- Base: the complete user-uploaded main v0.4.0 source baseline.
- Development branch: dev0.2.0.
- The branch is now based on the main v0.4.0 commit; the earlier standalone development commits were consolidated into this branch update.
- Scope: Windows WLAN discovery reliability and AP inventory management.

## Implemented
- Parse each BSSID as an individual AP, preserving multiple radios advertising the same SSID.
- Normalize BSSID, channel, band and signal percentage.
- Deduplicate repeated BSSID rows in one scan and retain the strongest signal.
- Merge repeated scans into a session-scoped inventory keyed by BSSID.
- Track first_seen, last_seen and scan_count.
- Expand the AP table and CSV export.
- Report WLAN AutoConfig and missing managed WLAN interface conditions explicitly.
- Keep managed WLAN scanning separate from AR9271 Monitor Mode / Npcap capture.

## Validation status
- The earlier local package test run reported 18/18 tests passing before this branch was rebased.
- This GitHub branch update adds parser regression coverage and inventory UI integration.
- CI must run against this exact commit before the phase is considered code-verified.
- Windows 10 WLAN hardware validation remains pending; this environment cannot verify the target WLAN driver or live scan output.

## Acceptance gates
1. CI passes on the rebased branch.
2. On Windows 10, WLAN AutoConfig and the AX200 managed interface are detected correctly.
3. A scan preserves multiple BSSIDs under one SSID and does not duplicate a BSSID.
4. Repeated scans update first_seen, last_seen and scan_count correctly.
5. AR9271 Monitor Mode remains isolated to the Npcap/TShark capture path.

## Scope boundary
The inventory is session-only. Persistent database/history work belongs to a later milestone. No packet injection, deauthentication, credential collection or password cracking is implemented.
