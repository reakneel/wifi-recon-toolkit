# Changelog

## Hardware-first rebuild — unreleased

This work is not a version release and is not yet hardware-accepted.

- Rebuild live Windows network-device inventory from Get-NetAdapter, Win32_NetworkAdapter, PnP and signed-driver records.
- Identify wireless adapters using Windows adapter metadata as well as device descriptions; preserve actual Windows names, GUIDs, MAC addresses, PnP IDs and driver details.
- Add exact physical-adapter selection and prevent virtual Wi-Fi adapters from being used as physical scan targets.
- Add Windows Native WLAN API scanning with scan-complete notification and fresh BSS-list retrieval.
- Add Npcap Monitor Mode passive 2.4 GHz scanning with Windows GUID ↔ NPF GUID matching and driver channel readback before capture.
- Keep the current AP table and CSV limited to the latest scan so old observations cannot masquerade as new results.
- Treat zero-frame and failed scans as explicit empty/failure outcomes, never as successful discovery.
- Rework the Windows test suite and CI. Hardware validation on the target Windows 10 machine remains pending.
- Extend 0.4 capture analysis to count every decoded 802.11 management-frame subtype separately from the Beacon/Probe Response AP inventory.
- Extend 0.5 defensive audit classification for WPA2/WPA3 transition mode and WPA3 Enterprise Suite-B / Suite-B-192 AKMs.
- Extend 0.6 BLE inventory and GeoJSON persistence with Manufacturer Data, Tx Power and scan mode.
- Add live USB/serial GPS NMEA RMC reading, COM-port enumeration, baud-rate selection and strict checksum/fix validation alongside NMEA file import.
- Add regression tests for the above paths. All target Windows hardware checks remain pending and must be recorded separately from CI.

## 0.4.0 — AR9271 passive capture implementation

- Add bounded-duration passive capture through TShark/Npcap with an explicit Monitor Mode request (`-I`).
- Add interface selection and capture-duration controls to the desktop UI.
- Save raw captures as PCAP/PCAPNG and summarize Beacon / Probe Response metadata (SSID, BSSID, channel, radiotap signal where available).
- Keep capture receive-only: no channel hopping, frame injection, deauthentication, or credential collection.
- Add parser and capture-input validation tests. Physical AR9271/Npcap capture remains subject to Windows driver validation.


## 0.3.0 — AR9271 monitor-mode workflow foundation

- Record the user's real-device confirmation that AR9271 supports Monitor Mode.
- Distinguish adapter inactive/disabled state from unsupported capability.
- Keep AX200 managed WLAN capability separate from AR9271 monitor-mode capability.
- Add TShark/Npcap capture-interface enumeration to identify the AR9271 capture interface after enabling it.
- Extend `doctor.bat` to print capture interfaces when TShark is installed.
- Add hardware-profile and capture-interface parser tests.

## 0.2.0

- Add adapter inventory, defensive hardware capability assessment, CSV export, and single-task UI guard.
