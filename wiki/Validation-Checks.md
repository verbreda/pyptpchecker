# Validation checks

The tool validates **PTPv2 over Ethernet layer 2** (`EtherType 0x88F7`) using
the **peer-delay** mechanism, including 802.1AS/gPTP. PTP over UDP and
end-to-end `Delay_Req`/`Delay_Resp` validation are out of scope (those messages
may still be displayed).

Checks are evaluated per `(domain, clockIdentity, portNumber)` where relevant
and aggregated per clock identity for display. Multiple master clocks and
multiple domains can be present in one capture.

## Header fields

For every clock identity (and per domain record), the tool checks that all
messages use consistent:

- `majorSdoId` (802.1AS uses the transportSpecific nibble)
- `versionPTP`
- `minorVersionPtp`
- `domainNumber`

A clock that appears in several domains intentionally has a different
`domainNumber`; that is reported as an inconsistency per clock unless you
filter with `--domain`.

## Sync / Follow_Up

- Sync `sequenceId` increments by 1 (mod 65536).
- Follow_Up matches the outstanding Sync's clock identity, port and sequence.
- Sync interval is approximately the interval advertised by
  `logMessageInterval` (`2^logMessageInterval` seconds), within `--tolerance`.
  If the field is unusable (e.g. `0x7F`), `--sync-interval` (default 125 ms)
  is used instead.
- Two-step Sync (flag set) requires a Follow_Up from the same clock/port and
  sequence within `--follow-up-timeout` (default 10 ms).
- One-step Sync must not have a Follow_Up.
- A one-step Sync may carry a non-zero `originTimestamp`; when present,
  pyptpchecker computes a Sync offset measurement from the Sync itself (no
  Follow_Up required) and checks originTimestamp interval continuity.
- `preciseOriginTimestamp` in successive Follow_Ups (or one-step Sync origins)
  advances by roughly the Sync interval detected from `logMessageInterval`,
  accounting for one 48-bit timestamp wrap.
- A Follow_Up/Sync origin whose timestamp moves backwards (not a legitimate
  wrap) is reported as `sync_follow_up_origin_negative`.

## Peer delay (Pdelay)

- Pdelay_Req `sequenceId` increments by 1 per requester port.
- Pdelay_Resp/Pdelay_Resp_Follow_Up use the full `requestingPortIdentity`
  (clock identity and port) and the requester's outstanding sequence.
- The first responder seen for a requester port becomes the expected peer;
  responses from another clock/port are reported as a peer mismatch.
- A follow-up must come from the same clock/port as its response.
- A follow-up for a one-step Pdelay_Resp is reported as unexpected.
- Pdelay_Req interval is approximately its `logMessageInterval`; unusable
  values fall back to `--pdelay-interval` (default 1 s).
- Two-step Pdelay_Resp requires its follow-up within the follow-up timeout.
- `requestReceiptTimestamp` and `responseOriginTimestamp` advance by roughly
  one Pdelay interval per exchange; backwards movement is reported
  (`*_negative`), and `responseOriginTimestamp` preceding its
  `requestReceiptTimestamp` is reported as `pdelay_origin_before_receipt`.

## Announce

- Announce interval is validated against `2^logMessageInterval` (with
  tolerance), and `logMessageInterval` must not change on a port.
- `versionPTP` must be 2.
- `grandmasterIdentity`, `stepsRemoved` and `timeSource` must stay stable for
  the same `(domain, clockIdentity, port)`.
- RX/TX counts are reported per clock in the table and JSON.

Announce header fields also participate in the per-clock header consistency
check.

## BMCA / master role (domain 0)

When Announce BMCA fields are present, pyptpchecker selects the domain-0 master
from Announce dataset fields (`priority1`, `clockClass`, `clockAccuracy`,
`offsetScaledLogVariance`, `priority2`, grandmaster identity, `stepsRemoved`).

- **FAIL** if a clock other than the selected master transmits Sync/Follow_Up
  on domain 0.
- **SKIP/WARN** when no BMCA dataset is available (warning if Sync/Follow_Up
  traffic is present but no master can be selected).

## Message structure

Every in-scope PTPv2 message is checked against IEEE 1588-2008 lengths:

| Type | Length rule |
| --- | --- |
| Sync, Delay_Req, Follow_Up, Delay_Resp | 44 bytes (Follow_Up minimum 44, TLVs allowed) |
| Pdelay_Req, Pdelay_Resp, Pdelay_Resp_Follow_Up | 54 bytes |
| Announce | 64 bytes |
| Signaling | minimum 44 bytes |
| Management | minimum 48 bytes |

`correctionField` is signed fixed-point nanoseconds; values with magnitude
above `--max-correction` (default 1 s) are reported as `correction_range`
violations.

## Timestamp wraps and backwards deltas

A negative timestamp difference is only treated as a 48-bit wrap when the
previous timestamp is within an hour of the epoch end and the new one within an
hour of the epoch start. Smaller negative deltas are reported as backwards
jumps instead of an ~8.9-million-year interval.

## Warning-only checks

The following are reported as **WARN**: visible and counted, but they do not
change the verdict or `--strict` exit status (warnings-as-errors may become a
future option).

- **Unmatched messages** — Follow_Ups with no outstanding Sync, Pdelay
  responses/follow-ups with no request, unparsed Pdelay bodies. A capture that
  starts mid-exchange can legitimately trigger this.
- **Flag/timestamp consistency** — one-step Sync without an `originTimestamp`,
  two-step Sync carrying one, Follow_Up with a zero `preciseOriginTimestamp`.
- **Announce sequence** — sequence does not increment by one per port; and
  **coverage** — a clock transmits Sync but no Announce (common 802.1AS
  misconfiguration, but a short/filtered capture can also cause it).
- **Source identity/types** — zero `clockIdentity` or `portNumber`, reserved
  message types 4-7/14-15.
- **Measurement sanity** — negative or absurd path delay, implausible rate
  ratio (ignored for the delay estimate), sudden consecutive Sync-offset jumps.

## Results statuses

- **PASS** — the criterion ran and found no problems.
- **FAIL** — at least one violation; details are listed under the check.
- **WARN** — suspicious finding that does not change the verdict.
- **SKIP** — no traffic exercised the criterion (for example peer delay in a
  Sync-only capture).
- **INFO** — measurements, never part of the verdict.

`--strict` exits 1 when any check fails. `--debug` prints every error and the
raw state behind each check.
