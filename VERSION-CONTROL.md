# Version control and milestone gates

## Branch model

- `main`: stable, reviewed integration branch. Only merge a pull request after CI passes and its scope is reviewed.
- `develop`: active integration branch for the next milestone. It was created from the hardware-first merge commit.
- `feature/<milestone>-<scope>`: short-lived implementation branches created from `develop`; merge them back through pull requests.
- `release/<version>`: create only when a milestone has passed its acceptance gate. Update package metadata and changelog together, then tag the exact release commit.
- `hotfix/<scope>`: urgent fixes branched from `main`, merged to `main` and then backported to `develop`.

Do not force-push shared branches. Do not delete historical branches until their commits are accounted for and the user approves cleanup.

## Legacy branch disposition

- `dev0.2.0` and `dev0.6.0` are preserved as historical snapshots. They diverged from the hardware-first rebuild and must not be independently merged into the new integration line.
- `rebuild-hardware-first` was merged into `main` through PR #3. Keep the branch as provenance until the user explicitly approves cleanup.
- `develop` is the only active development integration branch from this point forward.

## Version and release rules

- Do not bump `pyproject.toml` or create a release tag merely because code exists.
- Keep the current package version unchanged until the user accepts the corresponding release gate.
- A passing CI run is software verification, not Windows hardware acceptance.
- Every release must include a changelog entry, reproducible build artifacts, test results, and the acceptance status. Hardware-dependent items must be labelled pending if they have not been exercised on the target Windows 10 machine.

## Ordered roadmap and current evidence

The milestone order is fixed; later milestones do not bypass earlier acceptance gates.

| Milestone | Scope | Current evidence | Gate |
|---|---|---|---|
| 0.1 | Windows app foundation, real adapter inventory, diagnostics | Hardware-first inventory implementation and automated tests are in the repository | Verify live AR9271/AX200 identity and driver metadata on target Windows 10 |
| 0.2 | Windows WLAN API and real nearby AP discovery | Native WLAN scan path, Npcap passive path, GUID matching, freshness handling, automated tests | Observe known nearby BSSIDs on the actual selected adapter; no stale/fabricated rows |
| 0.3 | Npcap compatibility and passive capture | Npcap preflight, Monitor Mode checks, channel readback, capture validation | Verify AR9271 raw 802.11 Beacon/Probe Response reception and PCAPNG on target machine |
| 0.4 | 802.11 parsing and channel/signal analysis | Parser and radio-analysis modules/tests present | Compare real captures with Wireshark; validate fields and measurements |
| 0.5 | Defensive audit rules and historical database | Audit and SQLite modules/tests present | Verify migrations, repeat-scan history, and security classifications against real observations |
| 0.6 | BLE, GPS and wireless-environment mapping | Passive BLE, NMEA RMC and GeoJSON modules/tests present | Verify live BLE advertisements, supplied GPS logs, explicit location association and exported GeoJSON |

The hardware-first rebuild's latest Windows CI run passed (106 unit tests, compile, package and source-ZIP checks). This does not close any hardware gate. The local acceptance record remains authoritative for target-device results.

## Pull request checklist

1. State the milestone and acceptance criteria in the PR.
2. Include focused automated tests for changed behavior.
3. Run Windows CI: compile, unit tests, wheel/source build, and source ZIP integrity check.
4. Review hardware API calls, resource ownership, timeouts, and error paths.
5. Update the hardware/local acceptance document without claiming untested results.
6. Merge only after review and passing checks; preserve the merge commit and branch history.
