# Hardware validation record — 2026-12-09 (updated)

## User-confirmed hardware facts

- Earlier diagnostics showed **Intel(R) Wi-Fi 6 AX200 160MHz** as the managed WLAN interface (SSID `CMCC-307`, channel 6, 802.11n, WPA2-Personal / CCMP). The user has since disabled AX200 for this capture test.
- The AX200's `netsh wlan show wirelesscapabilities` output reports `网络监视模式: 不支持`. This applies to the active AX200 WLAN driver and must not be generalized to the AR9271.
- The user has now confirmed that **Qualcomm Atheros AR9271 is enabled and Intel AX200 is disabled** for the dedicated passive-capture test. The latest Windows diagnostic output has not yet been collected in this turn.
- The user has independently tested the AR9271 and confirmed that it supports Monitor Mode. This is recorded as a user-verified hardware fact in `config/hardware_profile.json`.
- The previous `Not Present` state described the earlier disabled configuration; it is no longer the expected state after the user enabled AR9271. The new diagnostic run must confirm the adapter is present.

## Current device roles

| Adapter | Current state | Intended role |
|---|---|---|
| Intel AX200 | Disabled (user-reported) | Kept out of the capture path during this test |
| Qualcomm Atheros AR9271 | Enabled (user-reported; pending diagnostic confirmation) | Dedicated Monitor Mode adapter; user-confirmed support; validate Windows/Npcap raw 802.11 capture |

## Validation after AR9271 enablement

1. AR9271 is now enabled per the user; run `scripts\doctor.bat` and confirm that the AR9271 interface is enumerated and its driver is loaded.
2. Confirm the Npcap installation includes **Support raw 802.11 traffic (and monitor mode)**.
4. Enumerate capture interfaces and identify the AR9271 interface explicitly; do not select the AX200 by default.
5. Validate passive capture on an authorized test network. Confirm that the capture contains 802.11 management frames (for example beacon/probe response) rather than only Ethernet-decapsulated traffic.
6. Record driver version, Npcap version, selected interface, channel, and capture result in the next hardware validation report.

## Implementation rule

The app treats AR9271 Monitor Mode support as user-confirmed, while keeping **adapter enabled state**, **Npcap availability**, and **successful live raw 802.11 capture** as separate runtime checks. A known capability is not the same as a currently active capture session.


## 0.4 AR9271 live passive-capture validation

The user has now enabled AR9271 and disabled AX200. Follow the validation steps above, then use the app's **数据包分析** tab to enumerate interfaces, explicitly select the AR9271 interface, and capture for 30–60 seconds. Inspect the saved PCAPNG for Beacon / Probe Response frames, channel, and radiotap signal fields. If capture fails, preserve the exact TShark error, `tshark -D` output, `Get-NetAdapter` output, PnP device status, and Npcap/driver versions.

The capture implementation is receive-only and does not change channels or transmit frames. A zero-frame capture is inconclusive, not proof that the adapter lacks Monitor Mode.
