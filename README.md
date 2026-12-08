# WiFi Recon Toolkit — dev0.2.0 (based on main v0.4.0)

Windows-native desktop workstation for authorized wireless inventory, defensive configuration review, and passive/offline packet analysis.

## Development branch status

This branch is the dev0.2.0 development line, rebased onto the complete main v0.4.0 source baseline. The main branch remains the v0.4.0 baseline until this phase passes review and acceptance. The 0.2.0 label is the development milestone identifier, not a claim that the v0.4.0 baseline has been downgraded.

## dev0.2.0 changes
- Parse and normalize AP records by BSSID, preserving multiple BSSIDs for the same SSID.
- Deduplicate repeated BSSIDs within a scan and retain the strongest observed signal.
- Maintain a session-scoped AP inventory with first/last seen timestamps and scan counts.
- Show frequency-band and scan-count columns and include inventory metadata in CSV exports.
- Report WLAN AutoConfig and missing managed WLAN interface conditions explicitly.
- Keep managed WLAN discovery separate from AR9271 Monitor Mode / Npcap capture.

## 0.4 baseline capabilities
- Add bounded-duration passive Monitor Mode capture through TShark/Npcap.
- Select a capture interface, save PCAP/PCAPNG, and summarize Beacon / Probe Response metadata (SSID, BSSID, channel, signal where available).
- Capture is receive-only; no injection, deauthentication, channel hopping, or credential collection.

## 0.2 changes
- Hardware capability assessment distinguishes Windows WLAN discovery from 802.11 monitor-mode capture.
- Adapter inventory recognizes present and disconnected adapters; PnP diagnostics include non-present network devices.
- AR9271 readiness is explicitly reported instead of assuming its Linux driver capabilities apply to Windows.
- Scan results can be exported to UTF-8 CSV.
- A single background task is allowed at a time, preventing overlapping scans/diagnostics and reducing QThread lifetime hazards.
- Expanded automated tests for adapter inventory and monitor-mode interpretation.

## Included
- Wi-Fi discovery using `netsh wlan show networks mode=bssid`
- Adapter / WLAN capability / PnP diagnostics
- Defensive encryption-risk classification
- Offline PCAP / PCAPNG review through TShark
- Npcap/TShark capture-interface enumeration and bounded-duration passive Monitor Mode capture (requires a verified AR9271 interface and compatible Windows driver)
- PySide6 desktop UI
- Windows setup, launch and diagnostic scripts
- Unit tests for parsing, hardware assessment, and audit rules

## Security boundary
This project is for authorized wireless inventory and defensive auditing. It does not implement third-party Wi-Fi password cracking, deauthentication, packet injection, credential harvesting, or attacks against networks/devices. It does not retrieve or display saved Wi-Fi passwords.

## Windows 10 lifecycle warning
Windows 10 Home/Pro reached end of support on 2025-10-14. The app can still run, but ordinary Windows 10 installations no longer receive standard security updates unless covered by an applicable ESU or LTSC lifecycle. Prefer a supported Windows edition for a security workstation.

## Requirements
- Windows 10 x64 (Windows 11 compatibility should also be tested)
- Python 3.11 recommended
- Optional Npcap + Wireshark/TShark for packet-analysis diagnostics and PCAP review

## Run
```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
python -m wifi_recon.main
```

Or run `scripts\install.bat`, then `scripts\start.bat`.

## Hardware validation
Run `scripts\doctor.bat`. Record USB VID/PID, device status, driver provider/version, and `netsh wlan show wirelesscapabilities` output.

Important distinctions:
- `netsh wlan show networks mode=bssid` is a Windows-managed WLAN scan, not passive monitor-mode capture.
- `Network monitor mode: Not supported` in the supplied report refers to the active AX200 interface; it does not describe AR9271.
- The user has independently verified that their AR9271 supports Monitor Mode. This fact is stored in `config/hardware_profile.json`.
- The user has now enabled AR9271 and disabled AX200 for the dedicated passive-capture test. The next diagnostic run must confirm AR9271 appears as a present adapter and map it to the matching TShark interface.
- The app still needs to validate the enabled AR9271 Windows interface, Npcap raw 802.11 capture, and actual passive management-frame reception before declaring the live capture path operational.
- Npcap's raw 802.11 capture option cannot add monitor-mode support missing from the adapter/driver.

For raw 802.11 capture testing, install Npcap from its official source and select its raw 802.11 / monitor-mode option. Actual support still depends on the Windows driver and must be validated on the target hardware. The app now requests Monitor Mode using TShark `-I` and captures for a user-selected 5–300 seconds. This request does not guarantee the Windows driver supports raw 802.11 capture. Confirm success by checking that the saved file contains 802.11 Beacon / Probe Response frames and meaningful channel/signal metadata. A successful process exit with zero 802.11 management frames is not a successful Monitor Mode validation.

## Tests
```powershell
python -m unittest discover -s tests -v
python -m compileall -q wifi_recon
```

## Build
```powershell
pip install pyinstaller
pyinstaller --noconfirm --clean --windowed --name WiFiRecon --collect-all PySide6 -m wifi_recon.main
```
Package the resulting `dist` output with Inno Setup only after testing on a clean Windows machine.
