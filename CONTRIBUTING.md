# Contributing

Thanks for improving `pyptpchecker`. This project is deliberately small and
standard-library-only at runtime; changes should keep it runnable with just
Python and libpcap.

## Scope

The tool validates **PTPv2 over Ethernet layer 2** (`EtherType 0x88F7`) using
the **peer-delay** mechanism, including 802.1AS/gPTP. PTP over UDP and
end-to-end `Delay_Req`/`Delay_Resp` validation are out of scope, though those
messages may be displayed.

## Development setup

```sh
git clone https://github.com/verbreda/pyptpchecker.git
cd pyptpchecker
python3 -m pip install -e ".[dev]"
```

`libpcap` must be installed (Debian/Ubuntu: `sudo apt install libpcap-dev`;
macOS ships it).

## Checks before sending a change

```sh
python -m unittest discover -s tests -t .
ruff check pyptpchecker tests tools
mypy pyptpchecker
```

CI runs the tests on Python 3.9-3.13 plus the lint/type/build jobs. Please keep
new code annotated enough for `mypy` and add tests for behaviour changes.

## Adding a check

1. Put per-criterion state in a small analyzer under `pyptpchecker/analysis/`.
   Key state by `(domain, clock_identity)` and, where it matters, by port.
2. Wire the analyzer into `PtpStats` and expose aggregate counts/properties.
3. Add a row to the results checklist in `pyptpchecker/results.py` and the
   JSON/diagnostics renderers in `pyptpchecker/render.py` when appropriate.
4. Add unit tests in `tests/` (synthetic frames are built with
   `tests/helpers.py`) and, for CLI-visible changes, a CLI/JSON test.
5. Update `README.md` and the relevant wiki page (sources live in `wiki/`).

## Style

- Standard library only at runtime.
- `ruff check` with the repository configuration (line length 88, E/F/I).
- Prefer small dataclasses and explicit units (`_ns`, `_seconds`) in names.
- Keep error text actionable: include clock identity, port and sequence id
  where available.

## Samples

`python3 tools/make_sample_pcap.py` regenerates
`samples/gptp-sample.pcap` (nanosecond timestamps, realistic sub-microsecond
path delay and offset). Keep it small but representative when adding checks.

## Commits and pull requests

- Keep commits focused; describe *why* in the message.
- Reference the check or issue being fixed.
- Make sure `CHANGELOG.md` has an entry under **Unreleased** for user-visible
  changes.
- Do not commit credentials, captures containing sensitive traffic, or large
  binary fixtures.
