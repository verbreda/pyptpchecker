# Measurements

Measurements are informational: they appear in the results checklist under
**Measurements (informational)** and never decide the PASS/FAIL verdict.

## Pdelay propagation delay and rate ratio

For each completed `Pdelay_Req` / `Pdelay_Resp` /
`Pdelay_Resp_Follow_Up` exchange (same requester clock/port and sequence,
same domain):

```
meanPathDelay = [(t4 - t1) - (t3 - t2) * rateRatio - correctionField] / 2
rateRatio     = (t2[n] - t2[n-1]) / (t1[n] - t1[n-1])
```

- `t1` — capture timestamp of Pdelay_Req
- `t2` — `requestReceiptTimestamp` from Pdelay_Resp (responder clock)
- `t3` — `responseOriginTimestamp` from Pdelay_Resp_Follow_Up (responder clock)
- `t4` — capture timestamp of Pdelay_Resp

One-step Pdelay_Resp has no `t3` on the wire; its `correctionField` carries the
responder turnaround and is used instead. The rate ratio is the ratio of the
responder's clock delta to the requester's over consecutive exchanges.

Print each exchange while capturing:

```sh
pyptpchecker -i eth0 --show-pdelay
```

JSON exposes `pdelay_measurements` at capture and clock level with `t1_ns` …
`t4_ns`, `round_trip_ns`, `turnaround_ns`, `propagation_delay_ns` and
`neighbor_rate_ratio`.

## Sync/Follow_Up slave-master offset

For each matched two-step Sync/Follow_Up pair, or a one-step Sync carrying a
non-zero `originTimestamp`:

```
offset = t2 - t1 - correctionField - pathDelay
```

- `t1` — `preciseOriginTimestamp`/`originTimestamp` from Follow_Up or
  one-step Sync (master clock)
- `t2` — capture timestamp of the Sync (capturing/slave clock)
- `correctionField` — Follow_Up/Sync correction (TC residence)
- `pathDelay` — the most recent Pdelay estimate for the same link measured
  before the Sync arrived; if none is available the raw offset is reported as
  `path delay unknown`

```sh
pyptpchecker -r capture.pcap --show-offset
```

JSON exposes `sync_offset` with raw offset, correction, path delay, final
offset and the integer timestamps.

## Accuracy: why estimates can look too large

The requester never transmits its own `t1`/`t4`; `Pdelay_Req`'s
`originTimestamp` is zeroed by IEEE 1588/802.1AS. A passive capture therefore
uses **libpcap capture timestamps**, which include kernel, qdisc, mirror/SPAN
and scheduling latency — commonly tens to hundreds of microseconds, and
asymmetrically so.

- Live capture requests **adapter/NIC timestamps** with nanosecond precision
  by default (`--tstamp-type auto`). Check the source line or JSON
  (`timestamp_type`, `timestamp_precision`, `timestamp_fallback`).
- Savefiles written with nanosecond precision are read at full resolution.
- Both Pdelay and offset estimates are only meaningful when the capture is
  taken at the relevant clock and that clock shares the PTP timescale. A
  capture on a third host reports only the offset between that host's clock
  and the master.
- `--debug` shows `t1`…`t4`, `round_trip_ns`, `turnaround_ns`, correction values
  and per-scope counters so you can tell timestamp quality from link quality.
- Backwards Pdelay timestamps are reported as errors and suppress the bogus
  delay estimate.
- Measurement sanity is checked as warnings: negative or absurd path delay,
  implausible rate ratio (retained as `rate_ratio_raw` but ignored for the
  delay), and sudden consecutive Sync-offset jumps. Implausible/causally
  impossible pdelay estimates (negative, over `max_path_delay_ns`, or
  turnaround > round trip) are **suppressed** (not used for Sync offset
  correction) and reported as warnings. Thresholds live in `AnalysisConfig`
  (`max_path_delay_ns`, `max_offset_step_ns`, `rate_ratio_min/max`).
