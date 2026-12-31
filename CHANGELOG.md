# Changelog

All notable changes to this pack are documented here. Versions follow
[Semantic Versioning](https://semver.org/).

## [1.2.1] — 2026-12-31

Final release: this pack is no longer maintained.

### Fixed
- `100388` only matches successful token requests; a failed one stays at `100371` (L10).
- README and rules header list the rule IDs added in 1.2.0 (`100386`-`100388`), and the README
  collision check covers them.

## [1.2.0] — 2026-12-11

Tested on TrueNAS SCALE 25.10.8 and Wazuh 4.14.11, delivered both straight to
wazuh-remoted and through an rsyslog front end that writes per-host files read with
`log_format syslog`.

### Fixed
- Decoders accept the line with or without the RFC 6587 octet count and `<PRI>`
  (`^(?:\d+ )?(?:\x3c\d+\x3e)?1 <ts> true <app>`), so they also work when a syslog
  server in front of Wazuh (rsyslog, syslog-ng) writes the messages to a file. The
  anchors are pcre2 prematches; `\x3c`/`\x3e` stand for the angle brackets because a
  literal `<` breaks the XML file itself.
- TrueNAS 25.10 middlewared errors end in `@cee:{"TNLOG": {...}}`, so the `@cee:` JSON
  decoder claims them and `truenas_app` is never set: `100361` (data-protection job
  failed) and `100369` (middlewared error) could not fire. Added `100387` and `100386`,
  the same rules keyed on `TNLOG.type`.

### Added
- `100388` (L3): on 25.10 the web UI calls `auth.generate_token` with no parameters for
  every browser session, which raised `100371` at L10. Parameterised token requests, API
  keys and the other credential methods stay at L10.
- `tests/sample_logs.txt` (13 sanitized real lines from 25.10.8, including remoted's raw
  form) and `tests/run-samples.sh`, which checks each line against its expected rule with
  `wazuh-logtest`.

### Notes
- On 25.10 `TNAUDIT.addr` carries the real client address for API and web-UI actions
  (only internal checks show `127.0.0.1`), so `100359` fires for each audited change made
  from a browser or script. That's "a configuration change was made remotely", which is
  worth seeing on a storage system; it is unchanged.

## [1.1.0] — 2026-10-26

### Added
- `truenas-zed` decoder for ZFS event-daemon lines: extracts `truenas.zed_class`, `truenas.zed_eid`,
  `truenas.pool`, `truenas.vdev_path`, `truenas.vdev_state` (optional keys via sibling decoders).
- Storage rules on the new zed fields: `100344` routine zed classes (L3), `100349` vdev
  checksum/io/data/deadman error (L10), `100354` ZFS error storm (L12), `101443` pool/vdev
  FAULTED or UNAVAIL (L12).
- `100361` middlewared replication / snapshot / cloud-sync job failure (L8) and `100369` other
  middlewared errors (L4). Both chain off stock `1002`, which previously swallowed these lines at L2.
- `100395` failed destructive API call (dataset/snapshot/pool delete that did not succeed, L8).
- TrueNAS alert-system poller (`poller/truenas_alerts.py`, stdlib only): read-only API key from the
  environment or a mode-600 config file (never argv), TLS verification on by default with an
  optional CA file or explicit opt-out, configurable output/state paths and alert-class filter.
  Includes unit tests and a config template.
- Rules `101454–101461` for the poller feed: alert level mapping INFO/NOTICE L3, WARNING L6,
  ERROR L8, CRITICAL L10, ALERT/EMERGENCY L12; cleared L3; poller error L7; poller failing
  30+ minutes L10.
- `101466` de-rates the poller's own API-key login to L3, pinned to a user **and** source IP
  (ships with a documentation placeholder; edit before use).
- Dashboard: data-protection panel (job failures, destruction, failed destruction, replication
  changes, audit-config changes) and TrueNAS alert-system panel; storage panel includes the new
  zed rules; attack KPI includes `100352`.
- README: poller setup (read-only account, cron, `<localfile>` JSON snippet), ID ranges and a
  collision-check command.

### Changed
- `100374` DATA DESTRUCTION now requires `success=true`; a failed attempt fires `100395` instead.
- Storage failures reach the L10 triage gate: `100384` and `100385` L9 → L10.
- `100353` logout L3 → L2 (high volume, no standalone security value).
- `100383` / `100385` descriptions no longer embed `$(full_log)` (it is already in the alert).

### Versioning note
- Version 1.1.0 of this pack corresponds to the 1.2.0 release of the companion packs
  (wazuh-unifi, wazuh-proxmox); this pack had no previous 1.1.0.

## [1.0.0] — 2026-10-26

- Initial public release: TrueNAS SCALE syslog decoders (TNAUDIT/sudo `@cee` JSON, sshd-session,
  general syslog), classification rules (IDs 100340–100359, 100363–100385), and the
  "TrueNAS Audit & Threats" dashboard.
