# pyptpchecker wiki

`pyptpchecker` is a small Python command-line tool that inspects **layer-2
PTPv2 / gPTP (IEEE 1588-2008)** traffic using **libpcap**. It reads a capture
file or captures live, reports per-clock TX/RX counts and sequence numbers,
validates Sync/Follow_Up, peer-delay and Announce behaviour, and estimates
path delay, neighbor rate ratio and slave-master offset.

```
pyptpchecker -r capture.pcap          # replay a savefile
sudo pyptpchecker -i eth0             # live capture
pyptpchecker -r capture.pcap --debug  # full diagnosis
```

## Quick start

```sh
python3 -m pip install pyptpchecker    # or: pip install -e ".[dev]"
pyptpchecker -r samples/gptp-sample.pcap
```

## What it validates

| Area | Examples |
| --- | --- |
| Header consistency | `majorSdoId`, `versionPTP`, `minorVersionPtp`, `domainNumber` per clock |
| Sync / Follow_Up | sequence increments, 125 ms interval, two-step follow-up within 10 ms, `preciseOriginTimestamp` progression |
| Peer delay | Pdelay sequence, requester port identity matching, 1 s interval, two-step follow-up, `requestReceiptTimestamp`/`responseOriginTimestamp` progression |
| Announce | interval from `logMessageInterval`, version, message length, grandmaster/stepsRemoved/timeSource stability |
| Message structure | IEEE 1588 messageLength per type, correctionField sanity, backwards timestamp deltas |

## Documentation map

- [[Installation]] — requirements, pip/source install, capture permissions
- [[Usage]] — options, examples, output modes
- [[Validation-Checks]] — every criterion and what failure means
- [[Measurements]] — path delay, rate ratio and slave-master offset estimates
- [[Results-and-JSON]] — end-of-run checklist, `--debug`, JSON schema
- [[Troubleshooting]] — empty captures, permissions, timestamp accuracy
- [[Development]] — architecture, tests, lint/type checks, samples
- [[Release-Process]] — versioning, CI, PyPI trusted publishing

The repository `README.md` remains the canonical long-form reference.
Project documents:

- [README](https://github.com/verbreda/pyptpchecker/blob/main/README.md)
- [CHANGELOG](https://github.com/verbreda/pyptpchecker/blob/main/CHANGELOG.md)
- [CONTRIBUTING](https://github.com/verbreda/pyptpchecker/blob/main/CONTRIBUTING.md)
- [RELEASING](https://github.com/verbreda/pyptpchecker/blob/main/RELEASING.md)
- [SECURITY](https://github.com/verbreda/pyptpchecker/blob/main/SECURITY.md)
- [TODO](https://github.com/verbreda/pyptpchecker/blob/main/TODO.txt) (future work)
