# Version control and milestone gates

## Only two persistent branches

- `main`: stable, reviewed integration branch and release source.
- `develop`: the only active development and integration branch.
- No persistent version, milestone, release, or feature branches. All development commits are made directly to `develop`; completed, tested milestones are promoted from `develop` to `main` through a pull request.
- Historical branches are not part of the workflow and should be removed after the repository's branch-protection/default-branch constraints allow it. Never force-push or rewrite `main` history.

## Historical branch disposition

The following refs are legacy snapshots and are not to receive new commits:
- `dev0.2.0`
- `dev0.6.0`
- `rebuild-hardware-first`

The hardware-first rebuild was merged into `main` through PR #3. `develop` was created from that merge and is the sole active development line. These historical refs may be deleted once the repository owner permissions and branch protections permit it; their history is already reachable from the merged baseline or retained for provenance.

## Version and release rules

- Do not bump `pyproject.toml` or create a release tag merely because code exists.
- Keep the current package version unchanged until the corresponding milestone passes its release gate.
- A passing CI run is software verification, not Windows hardware acceptance.
- Every release must include a changelog entry, reproducible build artifacts, test results, and the acceptance status. Hardware-dependent items must be labelled pending if they have not been exercised on the target Windows 10 machine.

## Ordered roadmap and current evidence

Milestone order is fixed. Later milestones do not bypass earlier acceptance gates.

| Milestone | Scope | Current evidence | Gate |
|---|---|---|---|
| 0.1 | Windows app foundation, real adapter inventory, diagnostics | Hardware-first inventory implementation and automated tests are in the repository | Verify live AR9271/AX200 identity and driver metadata on target Windows 10 |
| 0.2 | Windows WLAN API and real nearby AP discovery | Native WLAN scan path, Npcap passive path, GUID matching, freshness handling, automated tests are present | Observe known nearby BSSIDs on the actual selected adapter; no stale/fabricated rows |
| 0.3 | Npcap compatibility and passive capture | Npcap preflight, Monitor Mode checks, channel readback, capture validation are present | Verify AR9271 raw 802.11 Beacon/Probe Response reception and PCAPNG on target machine |
| 0.4 | 802.11 parsing and channel/signal analysis | Parser and radio-analysis modules/tests are present | Compare real captures with Wireshark; validate fields and measurements |
| 0.5 | Defensive audit rules and historical database | Audit and SQLite modules/tests are present | Verify migrations, repeat-scan history, and security classifications against real observations |
| 0.6 | BLE, GPS and wireless-environment mapping | Passive BLE, NMEA RMC and GeoJSON modules/tests are present | Verify live BLE advertisements, supplied GPS logs, explicit location association and exported GeoJSON |
| 1.0 | Complete Windows desktop app, EXE, installer, docs and acceptance | Not released | All preceding gates, clean-machine installation, packaging and user acceptance |

The hardware-first rebuild's earlier Windows CI passed 106 tests. The next CI run exposed a timestamp-order assumption in a geotagging test; that test has been corrected to identify records by feature type instead of relying on row order. The correction must pass a fresh CI run before PR #4 is merged.

No target-machine hardware gate is closed by CI. The local acceptance record remains authoritative for target-device results.

## Pull request and commit checklist

1. State the milestone and acceptance criteria in the PR.
2. Include focused automated tests for changed behavior.
3. Run Windows CI: compile, unit tests, wheel/source build, and source ZIP integrity check.
4. Review hardware API calls, resource ownership, timeouts, and error paths.
5. Update the hardware/local acceptance document without claiming untested results.
6. Merge only after review and passing checks; preserve commit history.
