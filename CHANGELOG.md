# Changelog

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
