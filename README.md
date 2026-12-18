# pyptpchecker

[![CI](https://github.com/verbreda/pyptpchecker/actions/workflows/ci.yml/badge.svg)](https://github.com/verbreda/pyptpchecker/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/pyptpchecker.svg)](https://pypi.org/project/pyptpchecker/)
[![Python versions](https://img.shields.io/pypi/pyversions/pyptpchecker.svg)](https://pypi.org/project/pyptpchecker/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

`pyptpchecker` is a small Python command-line tool that inspects **layer-2
PTP** traffic using **libpcap**. It reads a capture file or captures live on
an interface, parses every gPTP / IEEE 1588-2008 message, and prints each
`clockIdentity` it sees together with TX/RX counts and the last sequence
number for every PTP message type.  Sync/Follow_Up and Pdelay
request/response sequences, two-step follow-up timing and transmission
intervals are validated as well.

**Documentation:** [Wiki](https://github.com/verbreda/pyptpchecker/wiki) ·
[Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) ·
[Releasing](RELEASING.md) · [Security](SECURITY.md)

```
Clock identity: 00:1b:21:ff:fe:aa:bb:cc
  Message type             TX    RX  Last TX seq
  ----------------------------------------------
  Sync                     20     0           19
  Follow_Up                20     0           19
  Delay_Req                 0     3            -
  Delay_Resp                3     0            2
  Pdelay_Req                3     3            2
  Pdelay_Resp               3     3            2
  Pdelay_Resp_Follow_Up     3     3            2
  Announce                  4     0            3
  ----------------------------------------------
  Total                    56    12
  Header fields: OK (majorSdoId 0, versionPTP 2, minorVersionPtp 0, domainNumber 0)
  Sync sequence: OK (20 Sync, 20 Follow_Up)
  Sync timing: OK (19 intervals at ~0.125 s, 20 two-step Sync, 20 Follow_Up)
  Sync Follow_Up time: OK (19 intervals at ~0.125 s)
  Pdelay sequence: OK (3 requests, 3 responses, 3 follow-ups)
  Pdelay timing: OK (2 intervals at ~1.000 s, 3 two-step Pdelay_Resp, 3 Follow_Up)
  Pdelay_Resp requestReceipt: OK (2 intervals at ~1.000 s)
  Pdelay_Resp_Follow_Up responseOrigin: OK (2 intervals at ~1.000 s)

Clock identity: 00:1b:21:ff:fe:dd:ee:ff
  Message type             TX    RX  Last TX seq
  ----------------------------------------------
  Sync                      0     4            -
  ...
```

## Features

- Live capture on any libpcap interface (`-i eth0`) or offline reading of
  `.pcap` / `.pcapng` files (`-r capture.pcapng`).
- Pure Python `ctypes` binding to libpcap — no `scapy`, `dpkt`, or
  `python-libpcap` dependency.
- Parses the PTP common header and reports all ten standard message types:
  Sync, Follow_Up, Delay_Req, Delay_Resp, Pdelay_Req, Pdelay_Resp,
  Pdelay_Resp_Follow_Up, Announce, Signaling and Management (plus reserved
  types).
- Handles Ethernet, Linux cooked captures (`SLL` and `SLL2`, as produced by
  `tcpdump -i any`) and up to three 802.1Q / 802.1ad VLAN tags.
- Per-clock TX/RX counters, last sequence numbers, common-header field
  consistency, Sync/Follow_Up and Pdelay sequence validation, two-step
  follow-up timing checks, transmission interval checks, Sync Follow_Up and
  Pdelay response timestamp progression checks, PTP domain filtering, live
  table refresh, a JSON output mode, and a sample capture for a quick test
  drive.
- Sequence, interval and timestamp checks are evaluated per port while results
  are displayed per clock identity.
- Announce RX/TX counts, interval checks (from `logMessageInterval`),
  message-length/version checks and stability of grandmaster identity,
  `stepsRemoved` and `timeSource` per `(domain, clockIdentity, port)`.
- End-of-run results checklist by default (PASS/FAIL/SKIP per criterion, with a
  verdict and failed-check summary), plus `--debug` diagnostics with raw
  timestamps and per-scope counters.
- Estimates of Pdelay propagation delay and neighbor rate ratio per exchange
  (`--show-pdelay`) and slave-master offset per Sync/Follow_Up pair
  (`--show-offset`), path-delay corrected when possible.
- Strict IEEE 1588 messageLength enforcement per message type, `correctionField`
  sanity limits (`--max-correction`) and backwards-timestamp detection on top
  of 48-bit wrap handling.
- Interval checks auto-detect the nominal cadence from `logMessageInterval`
  (Sync/Follow_Up, Pdelay_Req, Announce) and report the detected value and
  source; `--sync-interval`/`--pdelay-interval` are fallbacks and
  `--no-auto-interval` forces them. Follow-up timeout and tolerance are also
  configurable, with `--strict` for CI/automation.
- Installs a PTP-only BPF kernel filter for live capture so unrelated
  traffic is discarded early.

## Supported scope

Only **PTPv2 over Ethernet layer 2** using the **peer-delay (Pdelay)**
mechanism is validated, including **802.1AS/gPTP**.  PTP over UDP and
end-to-end Delay_Req/Delay_Resp validation are outside the supported scope.

## Requirements

- Python 3.9 or newer
- libpcap

```sh
# Debian / Ubuntu
sudo apt install libpcap0.8

# Fedora / RHEL
sudo dnf install libpcap

# macOS
# libpcap ships with the OS
```

Live capture normally requires root or `CAP_NET_RAW`.  Reading capture files
does not.

## Installation

From PyPI:

```sh
python3 -m pip install pyptpchecker
```

From a checkout:

```sh
python3 -m pip install .
# or, for development:
python3 -m pip install -e ".[dev]"
```

This installs the `pyptpchecker` command. You can also run it without
installing anything:

```sh
python3 -m pyptpchecker --help
```

## Usage

List capture interfaces:

```sh
pyptpchecker -l
```

Capture live on an interface (Ctrl-C to stop and print the final table):

```sh
sudo pyptpchecker -i eth0
```

Read a capture file:

```sh
pyptpchecker -r capture.pcapng
```

Try the sample capture in this repository:

```sh
pyptpchecker -r samples/gptp-sample.pcap
```

Only count PTP domain 0 and emit JSON:

```sh
pyptpchecker -r capture.pcap --domain 0 --json
```

Stop after 100 PTP messages:

```sh
pyptpchecker -i enp3s0 --count 100
```

Use a custom BPF filter (it replaces the default PTP-only live filter; the
parser still ignores non-PTP frames):

```sh
pyptpchecker -i eth0 --filter "ether proto 0x88f7"
```

### Options

```
-i, --interface IFACE   live capture on IFACE
-r, --read FILE         read a pcap/pcapng file
-l, --list-interfaces   list capture interfaces and exit
-c, --count N           stop after N counted PTP messages (0 = unlimited)
-d, --domain DOMAIN     only count this PTP domain (repeatable / comma separated)
-f, --filter EXPR       custom BPF capture filter
    --snaplen N         live capture snapshot length (default 65535)
    --no-promisc        do not enable promiscuous mode
    --tstamp-type TYPE  live timestamps: auto|adapter|host|host-hiprec|host-lowprec
    --timeout MS        live read timeout in milliseconds (default 500)
    --interval SECONDS  live display refresh interval (default 1.0; 0 = off)
    --sync-interval S   expected Sync interval in seconds (default 0.125)
    --pdelay-interval S expected Pdelay_Req interval in seconds (default 1.0)
    --follow-up-timeout MS  two-step Follow_Up timeout (default 10 ms)
    --tolerance PCT     timing deviation tolerance (default 25%)
    --max-correction S  correctionField sanity limit (default: 1.0 s)
    --strict            exit with status 1 if any check fails
    --results           end with a pass/fail checklist (default: on)
    --no-results        show the one-line capture summary instead
    --debug             full errors plus raw counters and timestamp diagnostics
    --show-pdelay       print per-exchange propagation delay / rate ratio
    --show-offset       print per-pair slave-master clock offset
-j, --json              machine readable JSON output
    --no-color          disable ANSI colors
-q, --quiet             omit banner, source and summary lines
-V, --version           show version
```

For live captures, `pyptpchecker` opens the interface with
`pcap_create()`/`pcap_activate()` and requests **adapter (NIC) timestamps**
with **nanosecond precision** (`--tstamp-type auto`).  If the adapter does not
support hardware timestamps it falls back to hi-res host timestamps and then
to the libpcap default; `--tstamp-type adapter|host|host-hiprec|host-lowprec`
forces a specific source.  The chosen source is shown in the source line and
in JSON (`timestamp_type`, `timestamp_precision`, `timestamp_fallback`), which
matters for the sub-microsecond Pdelay/offset estimates.  Older libpcap
versions without `pcap_create()` use `pcap_open_live()` with host timestamps.

The table refreshes every second when stdout is a
terminal.  When output is redirected, the table is printed once when the
capture stops.  The default kernel filter covers untagged and VLAN-tagged
PTP on Ethernet, SLL and SLL2 link types; if it cannot be installed,
`pyptpchecker` warns and captures all traffic instead.

## How TX and RX are counted

- **TX** for a clock identity is exact: it counts messages whose PTP
  `sourcePortIdentity.clockIdentity` equals that clock.
- **RX** is inferred: a clock receives every message of a given type that
  was sent by *another* clock identity seen in the same capture.  On a
  shared PTP segment or a mirror port this is the expected behavior and
  needs no knowledge of which clock is local.  On a multi-hop capture with
  more than two clocks, RX counts may include messages that a particular
  clock did not actually receive.

Only PTPv2 (gPTP / IEEE 1588-2008) frames are counted.  PTPv1 or other
versions are tallied separately and shown as `non-v2` in the summary.
PTP over UDP (ports 319/320) is intentionally not parsed: this tool focuses
on PTP frames carried directly in Ethernet frames with EtherType `0x88F7`.
Only message types observed at least once are listed in the table; message
types with no traffic are omitted.

## Header field consistency

For each clock identity, all parsed PTP messages in the analyzed domain(s)
must use the same common-header values:

- `majorSdoId` (high nibble of the first header octet)
- `versionPTP` (low nibble of the second header octet)
- `minorVersionPtp` (high nibble of the second header octet)
- `domainNumber`

The first message from the clock sets the baseline.  A mismatch is reported
once per field, with the baseline and the first differing value:

```
  Header fields: FAILED (2 inconsistencies; majorSdoId 1, versionPTP 2, minorVersionPtp 0, domainNumber 0)
    majorSdoId: expected 1, got 0
    domainNumber: expected 0, got 1
```

Non-PTPv2 messages are still used for this consistency check even though they
are otherwise excluded from the message counts.  If a clock legitimately
participates in several PTP domains, use `--domain` to select one domain, or
the differing `domainNumber` values will be reported as inconsistent.

## Sequence validation

The `Last TX seq` column shows the most recent `sequenceId` sent by that
clock identity for each message type (also available as `last_sequence` in
JSON). Sequence numbers are 16-bit and wrap from 65535 to 0.

### Sync and Follow_Up

For every clock identity that transmits Sync messages:

- Each `Sync` sequence number must be the previous `Sync` sequence number
  plus one (modulo 65536).
- Each `Follow_Up` sent by that same clock identity must carry the sequence
  number of an outstanding `Sync`.  Syncs are matched against a recent
  request queue, so batched or slightly reordered exchanges are handled
  correctly.

Results appear below the clock's table:

```
  Sync sequence: OK (55 Sync, 55 Follow_Up)
```

or, when a check fails:

```
  Sync sequence: FAILED (2 errors; 2 Sync, 2 Follow_Up)
    Sync: expected 11, got 12
    Follow_Up: expected 12, got 11
```

A one-step Sync with no Follow_Up is not considered an error.  If a one-step
Sync carries a non-zero `originTimestamp`, pyptpchecker also computes a
Sync offset measurement from the Sync itself (no Follow_Up required).  A
Follow_Up whose Sync was not seen in the capture is counted as an
*unmatched* Follow_Up rather than a sequence error, since a partial capture
cannot be checked.

### Pdelay

For every clock identity that transmits Pdelay requests:

- Each `Pdelay_Req` sequence number must be the previous `Pdelay_Req`
  sequence number plus one (modulo 65536).
- `Pdelay_Resp` and `Pdelay_Resp_Follow_Up` bodies carry the requester in
  `requestingPortIdentity`.  Each response observed for that requester must
  have the sequence number of an outstanding `Pdelay_Req` from that clock.
  Responses are matched against the recent request queue, so batched or
  slightly reordered exchanges are handled correctly.

Results appear below the clock's table:

```
  Pdelay sequence: OK (6 requests, 6 responses, 6 follow-ups)
```

or, when a check fails:

```
  Pdelay sequence: FAILED (2 errors; 6 requests, 6 responses, 6 follow-ups)
    Pdelay_Req: expected 17531, got 17533
    Pdelay_Resp: expected 17533, got 17532
```

A response whose requester has no observed `Pdelay_Req` in the capture is
counted as an *unmatched* response rather than a sequence error, since a
partial capture cannot be checked.  A response or follow-up with a truncated
Pdelay body is counted as *unparsed*.  Both counters are included in the JSON
output.

Checks are evaluated per `(clockIdentity, portNumber)` and displayed per
clock identity.  Use `--domain` to isolate a multi-domain clock; otherwise
differing `domainNumber` values are reported as a header inconsistency.

## Timing checks

`pyptpchecker` also validates the timing of two-step messages and the nominal
transmission cadence:

- If the **two-step flag** (bit 1 of `flagField[0]`, `0x0200` in the
  16-bit flag field) is set in a `Sync`, a `Follow_Up` from the same clock
  identity and port with the same sequence number must be transmitted within
  the **follow-up timeout** (10 ms by default).
- If the two-step flag is set in a `Pdelay_Resp`, a
  `Pdelay_Resp_Follow_Up` from the same clock identity and port with the same
  sequence number must be transmitted within the follow-up timeout.
- `Sync` messages from a port are expected approximately every interval
  advertised by their `logMessageInterval` (fallback `--sync-interval`,
  default 0.125 s).
- `Pdelay_Req` messages from a port are expected approximately every interval
  advertised by their `logMessageInterval` (fallback `--pdelay-interval`,
  default 1.0 s).
- For each clock identity and port, the `preciseOriginTimestamp` field in
  subsequent Sync `Follow_Up` messages must increase by the Sync interval.  (In Sync Follow_Ups this field is `preciseOriginTimestamp`;
  the Pdelay equivalent is `responseOriginTimestamp`.)
- For each clock identity and port, the `requestReceiptTimestamp` field in
  subsequent `Pdelay_Resp` messages must increase by the Pdelay interval.
- For each clock identity and port, the `responseOriginTimestamp` field in
  subsequent `Pdelay_Resp_Follow_Up` messages must increase by the Pdelay
  interval.  (This is the field referred to as `requestOriginTimestamp` in
  some descriptions.)

Nominal intervals are **auto-detected from `logMessageInterval`** on the
messages themselves (`2^logMessageInterval` seconds): Sync for the Sync and
Follow_Up origin checks, Pdelay_Req for the Pdelay checks, and Announce for
Announce. A field such as `0x7F` (127, used by 1588 profiles/unicast to mean
"not used") or an out-of-range value falls back to `--sync-interval` /
`--pdelay-interval`; the fallback source is reported too. Use
`--no-auto-interval` to force the configured values everywhere.

The interval checks and timestamp progression checks use a tolerance of
**±25%** by default (configurable with `--tolerance`).  Intervals outside the
tolerance are reported, as are two-step responses whose follow-up arrives late
or not at all.  A missing follow-up is reported once at least the configured
follow-up timeout has elapsed after the response; a capture that ends too soon
leaves it unverified.

Example timing output:

```
  Sync timing: OK (19 intervals at ~0.125 s (logMessageInterval -3), 20 two-step Sync, 20 Follow_Up)
  Sync Follow_Up time: OK (19 intervals at ~0.125 s (logMessageInterval -3))
  Pdelay timing: OK (2 intervals at ~1 s (logMessageInterval 0), 3 two-step Pdelay_Resp, 3 Follow_Up)
  Pdelay_Resp requestReceipt: OK (2 intervals at ~1 s (logMessageInterval 0))
  Pdelay_Resp_Follow_Up responseOrigin: OK (2 intervals at ~1 s (logMessageInterval 0))
```

or, on failure:

```
  Sync timing: FAILED (3 errors; 1 interval at ~0.125 s, 2 two-step Sync, 1 Follow_Up)
    Sync two-step Follow_Up seq 0: arrived after 20.0 ms (limit 10 ms)
    Sync interval: expected ~0.125 s +/-25%, got 0.250 s
    Sync two-step Follow_Up seq 1: missing within 10 ms
  Sync Follow_Up time: FAILED (1 error; 1 interval at ~0.125 s)
    Sync Follow_Up preciseOriginTimestamp seq 1: expected ~0.125 s +/-25%, got 0.250 s
  Pdelay_Resp requestReceipt: FAILED (1 error; 1 interval at ~1.000 s)
    Pdelay_Resp requestReceiptTimestamp seq 1: expected ~1.000 s +/-25%, got 1.500 s
```

These results are also available in JSON as `sync_timing`,
`sync_follow_up_time`, `pdelay_timing`, `pdelay_request_receipt_time` and
`pdelay_response_origin_time` at both the capture and clock level. Each block
contains `interval_targets` entries (`port`, `seconds`, `source`,
`log_message_interval`) showing the detected nominal interval and whether it
came from `logMessageInterval` or the configured fallback; `interval_target`
remains the configured fallback for compatibility.

The fallback intervals, follow-up timeout and tolerance can be overridden with
`--sync-interval`, `--pdelay-interval`, `--follow-up-timeout` and
`--tolerance`.

## Pdelay propagation-delay estimates

For every completed `Pdelay_Req` / `Pdelay_Resp` /
`Pdelay_Resp_Follow_Up` exchange (same clock identity, port and sequence
id), `pyptpchecker` estimates the link propagation delay and the neighbor
rate ratio:

```
meanPathDelay = [(t4 - t1) - (t3 - t2) * rateRatio - correction] / 2
rateRatio     = (t2[n] - t2[n-1]) / (t1[n] - t1[n-1])
```

`t1`/`t4` are the capture timestamps of the request and response, `t2` is the
`requestReceiptTimestamp` from the response and `t3` is the
`responseOriginTimestamp` from the follow-up (two-step).  One-step
`Pdelay_Resp` messages carry the turnaround in `correctionField`, which is
used instead of `t3 - t2`.

### Accuracy: why the estimate can look far too large

The requester never transmits its own `t1`/`t4` on the wire: the
`originTimestamp` of `Pdelay_Req` is zeroed by IEEE 1588/802.1AS, and the
responder only reports `t2` and `t3`.  A passive capture therefore has to use
the **libpcap capture timestamps** for `t1` and `t4`.  Those timestamps come
from the capturing host's network stack (or a mirror/SPAN port), not from the
PTP hardware clock, so they include kernel, qdisc, mirror and scheduling
latency - commonly tens to hundreds of microseconds, and asymmetrically so.

For example, a capture whose response timestamp is 1.028 ms after the request
while the responder reports an 806 us turnaround yields
`(1.028 ms - 806 us) / 2 = 111 us`, even on a link whose real propagation
delay is a few hundred nanoseconds.  The same applies to the synthetic
`gptp-sample.pcap` in early versions, which used a 1 ms capture gap with a
50 us turnaround and therefore reported 475 us.

To measure sub-microsecond propagation delay you need `t1`/`t4` from the
requester's hardware clock, e.g. a capture taken on the requester with
hardware/NIC timestamps (`tcpdump -j adapter`, `SO_TIMESTAMPING`, or
`pyptpchecker -i ...`, which requests adapter/ns timestamps by default) and
nanosecond timestamp resolution.  Savefiles written with nanosecond
precision are read at full resolution (libpcap timestamp precision is
negotiated automatically).  With ordinary software capture timestamps,
treat the value as an upper bound dominated by timestamping latency.  The
JSON exchange records expose `round_trip_ns`, `turnaround_ns` and
`t1_ns`..`t4_ns` so the timestamp quality can be verified directly.

`--show-pdelay` prints one line per completed exchange while the capture is
being processed:

```
Pdelay 00:1b:21:ff:fe:aa:bb:cc port 1 -> 00:1b:21:ff:fe:dd:ee:ff port 1 seq 1 (domain 0, two-step): propagation delay 400.0 ns, rate ratio 1.000000000
```

The per-clock table also shows a `Pdelay measurements` line, and JSON includes
`pdelay_measurements` at both capture and clock level with the estimated
nanosecond delay, rate ratio and the `t1`..`t4` values.  Likewise,
`sync_offset` carries the slave-master offset estimates for matched
Sync/Follow_Up pairs.

## Sync/Follow_Up slave-master offset

For every matched two-step `Sync`/`Sync Follow_Up` pair (same clock identity,
port and sequence id, same domain), `pyptpchecker` estimates the slave-master
clock offset:

```
offset = t2 - t1 - correctionField - pathDelay
```

- `t1` is the `preciseOriginTimestamp` carried by the Follow_Up (master clock)
- `t2` is the capture timestamp of the Sync frame (capture/slave clock)
- `correctionField` is the Follow_Up correction field (transparent-clock
  residence time), when present
- `pathDelay` is the most recent peer-delay estimate for the same link, taken
  from a completed Pdelay exchange **before** the Sync arrived (the same
  value printed by `--show-pdelay`)

`--show-offset` prints one line per pair while the capture is processed:

```
Offset sync 00:1b:21:ff:fe:aa:bb:cc port 1 seq 0 (domain 0): slave-master offset 500.0 ns (path delay 400.0 ns)
```

If no Pdelay measurement is available yet, the line reports the raw offset and
`path delay unknown`.  The per-clock table shows a `Sync offset: measured`
summary, and JSON contains `sync_offset` at capture and clock level with the
raw offset, correction, path delay and final offset, plus `t1`/`t2` in
nanoseconds.

As with the Pdelay estimate, `t2` is a capture timestamp: the result is the
offset between the **capturing host's clock** and the master.  It is only a
true slave-master offset when the capture is taken on the slave with
hardware timestamps and the slave's clock is PTP-disciplined to that master;
otherwise it is simply the offset between the capturing clock and the master
(which may be days or years if the master uses a free-running timescale).
Nanosecond pcap precision is preserved, so sub-microsecond offsets can be
resolved when the capture provides them.

## Message structure and correctionField

Every in-scope PTPv2 message is checked against the IEEE 1588-2008 message
lengths:

- Fixed lengths: Sync/Delay_Req/Follow_Up/Delay_Resp/one-step variants 44
  bytes, Pdelay_Req/Pdelay_Resp/Pdelay_Resp_Follow_Up 54 bytes, Announce 64
  bytes.
- Minimum lengths (optional TLVs allowed): Follow_Up 44 bytes, Signaling 44
  bytes, Management 48 bytes.
- Unknown/reserved message types are not length-checked.

`correctionField` is interpreted as signed 64-bit fixed-point nanoseconds.
Values whose magnitude exceeds `--max-correction` (default 1.0 s) are reported
as `correction_range` violations, which catches uninitialised/overflowed
correction fields. These checks are reported as the `Message structure` group
in the results checklist and counted by `--strict`.

Timestamp deltas also distinguish a real 48-bit timestamp wrap from a
backwards jump: the wrap is only applied when the previous value is within an
hour of the epoch end and the new value is within an hour of the epoch start.
Smaller negative deltas are reported as `*_negative` errors (for
`preciseOriginTimestamp`, `requestReceiptTimestamp` and
`responseOriginTimestamp`), and a `responseOriginTimestamp` that precedes its
`requestReceiptTimestamp` is reported as `pdelay_origin_before_receipt`.
Backwards Pdelay timestamps suppress the corresponding delay estimate instead
of emitting a bogus value.

### Warning-only checks

These are reported as `WARN` and deliberately do not fail the run (a later
release may make them configurable as errors):

- Messages that do not match an exchange: Follow_Ups with no outstanding Sync,
  Pdelay responses/follow-ups with no request, unparsed Pdelay bodies.
- One-step Sync without an `originTimestamp`, two-step Sync carrying one, or a
  Follow_Up with a zero `preciseOriginTimestamp`.
- Announce sequence gaps and clocks that transmit Sync but no Announce.
- Zero source `clockIdentity`/`portNumber` and reserved message types
  (4-7, 14-15).
- Measurement sanity: negative or absurd path delay, implausible rate ratio
  (ignored for the delay estimate), and sudden jumps between consecutive
  Sync offsets (thresholds live in `AnalysisConfig`).

## Per-port validation and protocol checks

Sequence, interval, two-step and timestamp-progression checks are evaluated
per `(clockIdentity, portNumber)`.  Results are still displayed per clock
identity, and error messages include the relevant port number.

- `Pdelay_Resp` and `Pdelay_Resp_Follow_Up` are matched using the full
  `requestingPortIdentity` (clock identity **and** port number), not only the
  requester clock identity.
- The first responder seen for a requester port is remembered as its expected
  Pdelay peer.  Responses from a different clock/port are reported as a peer
  mismatch.
- A follow-up must be transmitted by the same clock and port as its
  corresponding response.
- A follow-up for a one-step Sync or one-step Pdelay response is reported as
  unexpected.
- For two-step Pdelay exchanges, `responseOriginTimestamp` must not be later
  than `requestReceiptTimestamp` by more than the follow-up timeout.

These semantic failures are shown as `Sync protocol` / `Pdelay protocol` lines
and exposed as `sync_protocol` / `pdelay_protocol` in JSON.

## Strict mode

Use `--strict` to make the process exit with status 1 when any check fails.
The JSON output always contains an overall `"result": "pass" | "fail"` field
and an `error_count`.  Without `--strict`, the exit status remains 0 so that
capture statistics can still be collected by scripts.

## End-of-capture results checklist

The per-clock table is useful while a capture runs, but it repeats a lot of
`OK` lines and does not make the overall outcome obvious.  By default the run
now ends with a checklist that groups the criteria (capture, message
structure, header fields, Sync/Follow_Up, peer delay, Announce, message
matching, measurements), states **PASS** / **FAIL** / **WARN** / **SKIP** for
each, lists the failures and warnings under the affected check, and separates
informational measurements from pass/fail criteria.  `--no-results` restores
the previous one-line summary (also suppressed by `--quiet`).

A clean capture:

```
Results: PASS (24 passed, 0 failed)

Capture
  PASS  frame parsing              69 frames, 68 PTP messages, 2 clock identities (1 non-PTP)

Message structure
  PASS  lengths                    68 messages checked against IEEE 1588 lengths
  PASS  correctionField            68 messages within +/-1 s
  PASS  source identity/types      non-zero source identities, no reserved message types

Header fields
  PASS  consistency                2 clock identities consistent

Sync / Follow_Up
  PASS  sequence                   20 Sync, 20 Follow_Up
  PASS  interval                   19 intervals at ~0.125 s (logMessageInterval -3)
  PASS  two-step Follow_Up         20 two-step Sync, 20 Follow_Up
  PASS  Follow_Up origin interval  19 intervals at ~0.125 s (logMessageInterval -3)
  PASS  protocol                   no protocol violations
  PASS  flag/timestamp             one/two-step flags and origin timestamps consistent

Peer delay
  PASS  sequence                   6 requests, 6 responses, 6 follow-ups
  PASS  interval                   4 intervals at ~1 s (logMessageInterval 0)
  PASS  two-step Follow_Up         6 two-step responses, 6 follow-ups
  PASS  requestReceipt interval    4 intervals at ~1 s (logMessageInterval 0)
  PASS  responseOrigin interval    4 intervals at ~1 s (logMessageInterval 0)
  PASS  protocol                   no protocol violations

Announce
  PASS  interval                   4 messages, 3 interval checks
  PASS  fields and version         grandmaster/stepsRemoved/timeSource stable
  PASS  sequence                   sequence increments by one per port
  PASS  coverage                   every Sync sender also sends Announce

Message matching
  PASS  unmatched messages         all parsed messages matched an exchange

Measurements
  PASS  path delay sanity          no negative or implausible path delays/rate ratios
  INFO  Pdelay path delay          6 exchanges, mean path delay 400.0 ns, last rate ratio 1.000000000
  PASS  offset stability           consecutive offsets change smoothly
  INFO  Sync offset                20 Sync/Follow_Up pairs, mean slave-master offset 500.0 ns, last 500.0 ns
```

A capture with problems:

```
Results: FAIL (9 passed, 9 failed, 1 warnings, 3 not applicable)
Failed: Header fields / consistency, Sync / Follow_Up / sequence, Sync / Follow_Up / interval, Sync / Follow_Up / two-step Follow_Up, Peer delay / sequence, Peer delay / interval, Peer delay / two-step Follow_Up, Announce / interval, Announce / fields and version
Warnings: Sync / Follow_Up / flag/timestamp

Message structure
  PASS  lengths                    9 messages checked against IEEE 1588 lengths
  PASS  correctionField            9 messages within +/-1 s

Header fields
  FAIL  consistency                1 inconsistency in 1 clock identity
        Sync seq 3: majorSdoId changed from 0 to 1 (majorSdoId: expected 0, got 1)

Sync / Follow_Up
  FAIL  sequence                   3 Sync, 1 Follow_Up
        Follow_Up seq 8 from 00:1b:21:ff:fe:aa:bb:cc port 1 does not match outstanding Sync seq 7 (Follow_Up: expected 7, got 8)
  FAIL  two-step Follow_Up         2 two-step Sync, 0 Follow_Up
        Sync Follow_Up seq 7 from 00:1b:21:ff:fe:aa:bb:cc port 1: missing within 10 ms
  ...
```

Checks that had no traffic to evaluate are shown as `SKIP` (for example peer
delay in a Sync-only capture), so it is clear what was and was not verified.
`WARN` marks suspicious-but-not-yet-fatal findings; warnings are counted and
listed but do not change the verdict or `--strict` exit status. By default only
the first five errors of a failing or warning check are shown; `--debug` shows
all of them.
`INFO` rows report measurements and never decide the verdict.  The verdict
matches the JSON `"result"` field, so `--strict` gives both a CI exit status
and a readable report.  JSON output always includes the same structure under
`"results"` (`verdict`, `passed`, `failed`, `skipped` and a `checks` array)
for pipelines.

### Debug diagnostics

`--debug` adds a `Diagnostics` section after the checklist with the raw data
needed to explain a failure:

```
Diagnostics
  capture: 69 frames, 68 PTP, 1 non-PTP, 0 malformed, 0 non-v2, 0 filtered, span 3.000000 s
  counters: unmatched Pdelay responses 0, unmatched Pdelay follow-ups 0, unparsed Pdelay bodies 0, unmatched Sync follow-ups 0

Per-scope state
  domain 0 00:1b:21:ff:fe:aa:bb:cc ports 1 (56 TX)
    sync: 20 Sync, 20 Follow_Up, 19 intervals, 20 two-step, 20 two-step Follow_Up, 19 origin intervals; errors seq 0, timing 0, protocol 0
    pdelay requester: 3 requests, 3 responses, 3 follow-ups, 2 intervals; errors seq 0, timing 0, protocol 0
    ...
Pdelay exchanges (6)
  seq 0 dom 0 00:1b:21:ff:fe:aa:bb:cc p1 -> 00:1b:21:ff:fe:dd:ee:ff p1 two-step: delay 400.0 ns, rate ratio n/a, t1=1700000000010000500 t2=1700000000010000000 t3=1700000000010000200 t4=1700000000010001500, rtt=1000 ns, turnaround=200 ns
Sync offsets (20)
  seq 0 dom 0 master 00:1b:21:ff:fe:aa:bb:cc p1: raw 900.0 ns - correction 0.0 ns - path 400.0 = offset 500.0 ns, t1=1700000000100000000 t2=1700000000100000900
```

It also prints full Python tracebacks for capture errors and includes the same
data under `"diagnostics"` in JSON.  This makes it straightforward to check
the exact timestamps/corrections behind a delay or offset estimate, or to see
which per-clock/domain state contributed to a failing check.

## JSON output

`--json` prints a single document with capture metadata and one entry per
clock identity:

```json
{
  "tool": "pyptpchecker",
  "version": "0.1.0",
  "libpcap": "libpcap version ...",
  "result": "pass",
  "error_count": 0,
  "results": {"verdict": "pass", "passed": 24, "failed": 0, "skipped": 0,
              "warnings": 0,
              "checks": [{"group": "Capture", "name": "frame parsing",
                          "status": "pass", "detail": "...", "errors": []}]},
  "source": {"kind": "file", "path": "capture.pcap", "linktype": 1,
             "datalink": "EN10MB", "filter": null},
  "capture": {"frames": 69, "ptp_messages": 68, "non_ptp_frames": 1,
              "malformed": 0, "clock_identities": 2, "...": "..."},
  "message_sanity": {"messages": 68, "length_errors": 0,
                     "correction_errors": 0},
  "announce": {"messages": 4, "intervals": 3, "timing_errors": 0,
               "protocol_errors": 0},
  "pdelay_measurements": {"count": 6, "mean_propagation_delay_ns": 400.0,
                          "last_rate_ratio": 1.0},
  "sync_offset": {"count": 20, "mean_offset_ns": 500.0,
                  "last_offset_ns": 500.0, "path_delay_used": 20},
  "pdelay_sequence": {"requests": 6, "responses": 6, "follow_ups": 6,
                      "errors": 0, "unmatched_responses": 0,
                      "unmatched_follow_ups": 0, "unparsed": 0},
  "sync_sequence": {"syncs": 20, "follow_ups": 20, "errors": 0,
                    "unmatched_follow_ups": 0},
  "sync_timing": {"intervals": 19, "interval_target": 0.125,
                  "interval_targets": [{"port": 1, "seconds": 0.125,
                                        "source": "logMessageInterval",
                                        "log_message_interval": -3}],
                  "two_step_syncs": 20, "two_step_follow_ups": 20,
                  "errors": 0},
  "sync_follow_up_time": {"intervals": 19, "interval_target": 0.125,
                          "errors": 0},
  "pdelay_timing": {"intervals": 4, "interval_target": 1.0,
                    "two_step_responses": 6, "two_step_follow_ups": 6,
                    "errors": 0},
  "pdelay_request_receipt_time": {"intervals": 4,
                                  "interval_target": 1.0, "errors": 0},
  "pdelay_response_origin_time": {"intervals": 4,
                                  "interval_target": 1.0, "errors": 0},
  "header_fields": {"inconsistent_clocks": 0, "mismatches": 0},
  "sync_protocol": {"errors": 0},
  "pdelay_protocol": {"errors": 0},
  "clocks": [
    {
      "clock_identity": "00:1b:21:ff:fe:aa:bb:cc",
      "domains": [0],
      "ports": [1],
      "last_sequence": {"Sync": 19, "Follow_Up": 19, "Pdelay_Resp": 2},
      "sync_sequence": {"syncs": 20, "follow_ups": 20, "errors": []},
      "sync_timing": {"intervals": 19, "interval_target": 0.125,
                      "two_step_syncs": 20, "two_step_follow_ups": 20,
                      "errors": []},
      "sync_follow_up_time": {"intervals": 19, "interval_target": 0.125,
                              "errors": []},
      "pdelay_sequence": {"requests": 3, "responses": 3,
                          "follow_ups": 3, "errors": []},
      "pdelay_timing": {"intervals": 2, "interval_target": 1.0,
                        "two_step_responses": 3,
                        "two_step_follow_ups": 3, "errors": []},
      "pdelay_request_receipt_time": {"intervals": 2,
                                      "interval_target": 1.0,
                                      "errors": []},
      "pdelay_response_origin_time": {"intervals": 2,
                                      "interval_target": 1.0,
                                      "errors": []},
      "header_fields": {"major_sdo_id": 0,
                        "minor_version_ptp": 0,
                        "domain_number": 0,
                        "version_ptp": 2,
                        "messages": 56,
                        "consistent": true,
                        "mismatches": []},
      "messages": [
        {"type": 0, "name": "Sync", "tx": 20, "rx": 0}
      ],
      "totals": {"tx": 56, "rx": 12}
    }
  ]
}
```

## Development

Install the development extras, then run the same checks as CI:

```sh
python3 -m pip install -e ".[dev]"
python3 -m unittest discover -s tests -t .
ruff check pyptpchecker tests tools
python3 -m pyflakes pyptpchecker tests tools
mypy pyptpchecker
```

Regenerate the sample capture:

```sh
python3 tools/make_sample_pcap.py
```

The code is organised as:

| File | Purpose |
| --- | --- |
| `pyptpchecker/pcap.py` | ctypes libpcap binding, live/savefile capture, timestamp source selection |
| `pyptpchecker/parse.py` | Ethernet/VLAN/SLL/SLL2 and PTP header/body parsing |
| `pyptpchecker/model.py` | message model, constants, error types, length rules |
| `pyptpchecker/config.py` | `AnalysisConfig` (intervals, tolerance, correction limit, domains) |
| `pyptpchecker/analysis/` | header, sync, pdelay, announce and message-sanity analyzers |
| `pyptpchecker/ptp.py` | `PtpStats` facade wiring analyzers and aggregate properties |
| `pyptpchecker/results.py` | shared `CheckResult`/`ClockReport`/`ResultReport` model used by the table, checklist and JSON |
| `pyptpchecker/render.py` | terminal table, results checklist, diagnostics and JSON |
| `pyptpchecker/cli.py` | argument parsing, live/offline capture loops |
| `tests/` | parser, pcap, filter, analyzer, CLI and JSON tests |
| `wiki/` | source pages for the GitHub wiki (`tools/publish_wiki.sh`) |

With `--debug`, the document also contains `"diagnostics"` (capture counters,
per-scope state and every raw Pdelay exchange/Sync offset).

## CI and releases

GitHub Actions runs the test matrix on Python 3.9-3.13 plus ruff, pyflakes,
mypy and a distribution build (`.github/workflows/ci.yml`).  Pushing a tag
`vX.Y.Z` builds the sdist/wheel, publishes to PyPI with trusted publishing and
creates a GitHub release (`.github/workflows/release.yml`).  See
[RELEASING.md](RELEASING.md) for the one-time PyPI and environment setup and
the release checklist.  Wiki pages are edited in `wiki/` and published with
`tools/publish_wiki.sh`.

## License

MIT
