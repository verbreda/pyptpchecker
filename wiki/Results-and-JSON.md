# Results and JSON

## End-of-run checklist (default)

At the end of a file replay or live capture, the tool prints a grouped
checklist:

```
Results: PASS (24 passed, 0 failed, 1 warnings)

Capture
  PASS  frame parsing              69 frames, 68 PTP messages, 2 clock identities (1 non-PTP)

Message structure
  PASS  lengths                    68 messages checked against IEEE 1588 lengths
  PASS  correctionField            68 messages within +/-1 s

Header fields
  PASS  consistency                2 clock identities consistent

Sync / Follow_Up
  PASS  sequence                   20 Sync, 20 Follow_Up
  ...
```

- **Verdict** and counts first, plus one-line lists of failed criteria and
  warnings.
- **PASS / FAIL / WARN / SKIP** rows per criterion; **INFO** rows for
  measurements.
- Failures/warnings show the first five entries; `--debug` shows all of them.
- Warnings are counted but do not change the verdict or `--strict` exit status.
- `--no-results` restores the one-line summary; `--quiet` suppresses the
  banner/source/checklist (table still prints).

The verdict matches the JSON `result` field, so `--strict` provides the CI exit
status.

## BMCA / master role

The checklist includes a `BMCA / master role` group when domain-0 Sync/Announce
traffic is present. It reports the BMCA-selected domain-0 master (from Announce
dataset fields) and fails if a non-selected clock transmits Sync/Follow_Up on
domain 0.

## `--debug`

Adds a `Diagnostics` section after the checklist:

```
Diagnostics
  capture: 69 frames, 68 PTP, 1 non-PTP, 0 malformed, 0 non-v2, 0 filtered, span 3.000000 s
  counters: unmatched Pdelay responses 0, unmatched Pdelay follow-ups 0, unparsed Pdelay bodies 0, unmatched Sync follow-ups 0

Per-scope state
  domain 0 00:1b:21:ff:fe:aa:bb:cc ports 1 (56 TX)
    sync: 20 Sync, 20 Follow_Up, 19 intervals, 20 two-step, ...
    pdelay requester: 3 requests, 3 responses, 3 follow-ups, 2 intervals; ...
    structure: 68 messages; length errors 0, correctionField errors 0

Pdelay exchanges (6)
  seq 0 dom 0 ... two-step: delay 400.0 ns, rate ratio n/a, t1=... t2=... t3=... t4=..., rtt=1000 ns, turnaround=200 ns

Sync offsets (20)
  seq 0 dom 0 master ...: raw 900.0 ns - correction 0.0 ns - path 400.0 = offset 500.0 ns
```

Capture errors print a Python traceback in `--debug` mode.

## JSON output

`--json` writes one document. Top-level keys include:

| Key | Content |
| --- | --- |
| `result`, `error_count` | overall verdict (`pass`/`fail`) and number of failed checks |
| `scope` | profile, transport, validated areas |
| `source` | file/interface, linktype, filter; live timestamps (`timestamp_type`, `timestamp_precision`, `timestamp_fallback`) |
| `capture` | frames, PTP messages, non-PTP, malformed, non-v2, filtered, span |
| `results` | verdict, passed/failed/skipped/warnings and a `checks` array (group, name, status, detail, errors) |
| `message_sanity` | messages checked, length errors, correctionField errors |
| `announce` | message/interval counts and error counts |
| `pdelay_sequence`, `pdelay_timing`, `pdelay_protocol` | peer-delay checks; `interval_targets` as above |
| `pdelay_measurements` | count, mean/last path delay, mean/last rate ratio |
| `sync_sequence`, `sync_timing`, `sync_protocol`, `sync_follow_up_time` | Sync checks; `interval_targets` shows the detected interval, source and `log_message_interval` |
| `sync_offset` | count, mean/last slave-master offset, path-delay corrected count |
| `header_fields` | inconsistent clocks and mismatch count |
| `clocks[]` | per clock identity: domains, ports, TX/RX, last sequence, per-check details |
| `diagnostics` | only with `--debug`: capture counters, per-scope state, raw exchanges/offsets |

Example top level:

```json
{
  "tool": "pyptpchecker",
  "version": "0.1.0",
  "result": "pass",
  "error_count": 0,
  "scope": {"profile": "ieee1588-v2-l2-pdelay", "transport": "ethernet-layer2"},
  "results": {"verdict": "pass", "passed": 24, "failed": 0, "skipped": 0,
              "warnings": 0,
              "checks": [{"group": "Capture", "name": "frame parsing",
                          "status": "pass", "detail": "...", "errors": []}]},
  "clocks": [{"clock_identity": "00:1b:21:ff:fe:aa:bb:cc", "domains": [0]}]
}
```

## CI usage

```sh
pyptpchecker -r capture.pcap --strict --json > report.json
```

`--strict` exits 1 on any failed check (warnings do not change the exit
status); the JSON `results.checks` array is stable enough for scripts
(`group`, `name`, `status`, `detail`, `errors`). Per-clock JSON also exposes
warning lists in `sync_protocol.warnings`, `announce.sequence_warnings` and
`message_sanity.identity_warnings`.
