# Security

`pyptpchecker` is an offline/live packet *analyzer*. It does not transmit PTP
traffic and does not require root for reading savefiles. Live capture normally
requires `CAP_NET_RAW`/`CAP_NET_ADMIN` (or root) and should be granted as
narrowly as possible, e.g. with `setcap` on the Python interpreter or by
running inside a dedicated namespace/container.

## Reporting a vulnerability

Please do **not** open a public issue for security problems. Report them
privately via GitHub Security Advisories:

https://github.com/verbreda/pyptpchecker/security/advisories/new

Include the version, how the tool was invoked, the capture file if it can be
shared safely, and the observed behaviour. You should get a response within a
few days.

## Scope notes

- Capture files are untrusted input: parsers are defensive, but denial of
  service through malformed/oversized captures is still a bug worth reporting.
- The tool never executes data from captures.
- BPF filters supplied with `--filter` are compiled by libpcap; treat them as
  trusted operator input.
