# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[semantic versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - 2026-12-18

### Added

- BMCA master-role validation on domain 0: selects the master from Announce
  dataset fields (`priority1`, `clockClass`, `clockAccuracy`,
  `offsetScaledLogVariance`, `priority2`, GM identity, `stepsRemoved`) and
  fails when a non-selected clock transmits Sync/Follow_Up.
- One-step Sync offset support: when a one-step Sync carries a non-zero
  `originTimestamp`, compute slave-master offset (and origin-interval checks)
  without requiring a Follow_Up.
- End-of-run results checklist (default) with `PASS` / `FAIL` / `SKIP` rows
  grouped by criterion, a verdict and failed-check summary, and a
  machine-readable `results` block in JSON.
- `--debug` diagnostics: all errors (no truncation), per-scope counters and
  raw timestamp components for every Pdelay exchange and Sync offset.
- Announce validation: RX/TX counts, interval from `logMessageInterval`,
  version/message-length checks, and grandmaster/stepsRemoved/timeSource
  stability per `(domain, clockIdentity, port)`.
- Pdelay per-exchange propagation-delay and neighbor-rate-ratio estimates,
  printed at runtime with `--show-pdelay`, shown in the table and JSON, and
  included in pulse-free diagnostics.
- Sync/Follow_Up slave-master offset estimates, printed at runtime with
  `--show-offset`, path-delay corrected when a Pdelay measurement is
  available.
- Strict IEEE 1588 messageLength validation per message type (fixed lengths
  and TLV-bearing minimums) and `correctionField` sanity limits
  (`--max-correction`).
- Warning-only checks (`WARN`, counted but not failing): unmatched
  Follow_Ups/Pdelay responses/Pdelay follow-ups/unparsed bodies, one/two-step
  Sync flag vs originTimestamp consistency, Announce sequence gaps and missing
  Announce coverage, zero source identity/reserved message types, and
  measurement sanity (negative/absurd path delay, implausible rate ratio,
  consecutive Sync-offset jumps).
- Backwards-timestamp detection (`*_negative` errors) that no longer confuses
  a small negative delta with a 48-bit timestamp wrap; Pdelay body ordering
  (`pdelay_origin_before_receipt`) is checked too.
- Live capture requests NIC/adapter timestamps and nanosecond precision via
  `pcap_create()`/`pcap_activate()`, with `--tstamp-type` control and
  automatic fallback to hi-res host timestamps.
- GitHub Actions CI (tests on Python 3.9-3.13, lint, type checks, build) and a
  tag-driven release workflow that publishes wheels/sdists to PyPI through
  trusted publishing and creates a GitHub release.
- Repository documentation: CHANGELOG, CONTRIBUTING, RELEASING, SECURITY and
  a GitHub wiki with usage, validation, measurements, JSON and troubleshooting
  guides.

### Changed

- Implausible/causally impossible pdelay estimates (negative, over
  `max_path_delay_ns`, or turnaround > round trip / negative) are suppressed
  so they are not reported as usable path delay or applied to Sync offset
  correction; they are reported as warnings with the suppressed value.
- Global result checks are derived from per-clock `ClockReport`/`CheckResult`
  data, avoiding duplicate aggregate recomputation.
- Nominal Sync/Pdelay/Announce intervals are auto-detected from the
  `logMessageInterval` field (`2^logMessageInterval`) instead of assuming the
  hard-coded defaults. The detected interval and its source are reported in
  the table, results checklist, diagnostics and JSON (`interval_targets`);
  `--sync-interval`/`--pdelay-interval` are now fallbacks for unusable fields
  such as `0x7F`, and `--no-auto-interval` forces the configured values.
- Per-clock table status lines and per-clock JSON now share the same
  `ClockReport`/`CheckResult` model, removing duplicated formatting logic in
  `render.py`.
- The one-line capture summary is replaced by the results checklist by default;
  use `--no-results` (or `--quiet`) for the old summary behaviour.
- Announce `messageLength < 64` is now reported by the central message
  structure check instead of the Announce analyzer.

### Fixed

- Integer-nanosecond capture timestamps avoid ~238 ns float rounding at
  epoch-scale seconds, making sub-microsecond delay/offset estimates possible.
- Duplicate Follow_Ups for the same Sync sequence no longer emit a second
  offset estimate, and backwards Pdelay timestamps no longer emit bogus delay
  values.

## [0.1.0] - 2026-12-16

### Added

- Initial release: libpcap-based layer-2 PTPv2/gPTP inspection with per-clock
  TX/RX counters, sequence checks, two-step follow-up timing, interval checks,
  header-field consistency, domain filtering, JSON output, strict mode and
  sample captures.

[Unreleased]: https://github.com/verbreda/pyptpchecker/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/verbreda/pyptpchecker/releases/tag/v0.1.0
