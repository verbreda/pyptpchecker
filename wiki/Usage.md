# Usage

## Capturing and replaying

```sh
pyptpchecker -l                          # list interfaces
sudo pyptpchecker -i eth0                # live capture (Ctrl-C to stop)
pyptpchecker -r capture.pcap             # classic pcap
pyptpchecker -r capture.pcapng           # pcapng
pyptpchecker -i enp3s0 --count 100       # stop after 100 PTP messages
```

Live capture requests NIC/adapter timestamps with nanosecond precision. If the
adapter cannot provide them, it falls back to hi-res host timestamps and then
the libpcap default; the source line reports what was actually used.

```sh
pyptpchecker -i eth0 --tstamp-type adapter
pyptpchecker -i eth0 --tstamp-type host-hiprec
```

## Options

```
-i, --interface IFACE   live capture on IFACE
-r, --read FILE         read a pcap/pcapng file
-l, --list-interfaces   list capture interfaces and exit
-c, --count N           stop after N counted PTP messages (0 = unlimited)
-d, --domain DOMAIN     only count this PTP domain (repeatable / comma separated)
-f, --filter EXPR       custom BPF capture filter
    --snaplen N         live capture snapshot length (default 65535)
    --no-promisc        do not enable promiscuous mode
    --tstamp-type TYPE  auto|adapter|host|host-hiprec|host-lowprec
    --timeout MS        live read timeout in milliseconds (default 500)
    --interval SECONDS  live display refresh interval (default 1.0; 0 = off)
    --sync-interval S   fallback Sync interval (default 0.125 s)
    --pdelay-interval S fallback Pdelay_Req interval (default 1.0 s)
    --no-auto-interval  use fallback intervals instead of logMessageInterval
    --follow-up-timeout MS  two-step Follow_Up timeout (default 10 ms)
    --tolerance PCT     allowed timing deviation (default 25%)
    --max-correction S  correctionField sanity limit (default 1.0 s)
    --strict            exit with status 1 if any check fails
    --results           end with the pass/fail checklist (default: on)
    --no-results        show the one-line capture summary instead
    --debug             all errors plus raw counters/timestamps
    --show-pdelay       print each Pdelay delay/rate-ratio estimate
    --show-offset       print each Sync/Follow_Up slave-master offset
-j, --json              machine-readable JSON output
    --no-color          disable ANSI colours
-q, --quiet             omit banner, source and result summary
-V, --version           show version
```

## Common tasks

Only domain 0, machine-readable:

```sh
pyptpchecker -r capture.pcap --domain 0 --json
```

CI gate with a readable verdict:

```sh
pyptpchecker -r capture.pcap --strict --results
```

Diagnose a failure:

```sh
pyptpchecker -r capture.pcap --debug
```

Show live measurements as packets arrive:

```sh
pyptpchecker -i eth0 --show-pdelay --show-offset
```

Filter to a single clock/domain (domain filter is native; per-clock filtering
is not implemented yet):

```sh
pyptpchecker -r capture.pcap --domain 24
```

## Output modes

- **Per-clock table** — TX/RX and last sequence per PTP message type, plus a
  short status line per check.
- **Results checklist** (default at end) — PASS/FAIL/SKIP per criterion with a
  verdict and failure list.
- **`--debug`** — full error lists, per-scope counters and raw measurement
  timestamps.
- **`--json`** — everything machine-readable, including `results` and (with
  `--debug`) `diagnostics`.

Live interactive mode refreshes the table once per `--interval`; the final
results checklist is printed when the capture stops.
