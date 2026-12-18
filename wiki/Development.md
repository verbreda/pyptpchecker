# Development

## Setup

```sh
git clone https://github.com/verbreda/pyptpchecker.git
cd pyptpchecker
python3 -m pip install -e ".[dev]"
```

`libpcap` (including headers) is required; see [[Installation]].

## Checks

```sh
python -m unittest discover -s tests -t .
ruff check pyptpchecker tests tools
python -m pyflakes pyptpchecker tests tools
mypy pyptpchecker
```

CI runs the tests on Python 3.9–3.13 and separate lint/type/build jobs
(`.github/workflows/ci.yml`). Releases are built from tags by
`.github/workflows/release.yml`; see [[Release-Process]].

## Architecture

| Path | Purpose |
| --- | --- |
| `pyptpchecker/pcap.py` | ctypes libpcap binding, live/savefile capture, timestamp source selection |
| `pyptpchecker/parse.py` | Ethernet/VLAN/SLL/SLL2 + PTP header/body parsing |
| `pyptpchecker/model.py` | parsed message model, constants, error types, length rules |
| `pyptpchecker/config.py` | `AnalysisConfig` (intervals, tolerance, correction limit, domains) |
| `pyptpchecker/ptp.py` | `PtpStats` facade wiring analyzers and public properties |
| `pyptpchecker/analysis/` | header, sync, pdelay, announce, sanity analyzers |
| `pyptpchecker/results.py` | shared `CheckResult`/`ClockReport`/`ResultReport` model used by the table and JSON |
| `pyptpchecker/render.py` | terminal table, results checklist, diagnostics, JSON |
| `pyptpchecker/cli.py` | argument parsing, capture loops, output selection |
| `tools/make_sample_pcap.py` | regenerates `samples/gptp-sample.pcap` |
| `wiki/` | source for this GitHub wiki |

Checks are keyed by `(domain, clockIdentity)` and, where needed, port. The
analyzer state and `PtpStats` properties are the integration points; results
and JSON are derived from the same state.

## Adding a check

1. Add an analyzer under `pyptpchecker/analysis/` with per-scope state and
   `ProtocolError`/`TimingError`/`SequenceError` entries.
2. Wire it into `PtpStats` (`observe`, aggregate properties, total error count).
3. Add a row to `build_report()` in `results.py` and, if useful, an
   aggregated JSON/diagnostics field in `render.py`.
4. Add unit tests with synthetic frames from `tests/helpers.py`, plus a CLI/JSON
   test when output changes.
5. Update `README.md`, `CHANGELOG.md` (Unreleased) and the relevant `wiki/`
   page; publish with `tools/publish_wiki.sh`.

## Samples

```sh
python3 tools/make_sample_pcap.py
```

The sample uses nanosecond pcap timestamps, a 500 ns slave-clock offset and a
400 ns path delay, so `--show-pdelay` reports 400 ns and `--show-offset`
reports 500 ns. Keep sample data physically plausible when extending it.

## Code style

- Standard library only at runtime.
- Line length 88; `ruff` E/F/I.
- Type annotations are checked with `mypy` (`check_untyped_defs`).
- Error text should include clock identity, port and sequence id when known.
