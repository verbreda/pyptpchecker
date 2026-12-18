# Troubleshooting

## "Operation not permitted" / no packets on live capture

Live capture needs raw socket access:

```sh
sudo pyptpchecker -i eth0
# or narrowly:
sudo setcap cap_net_raw,cap_net_admin=eip "$(command -v python3)"
```

Also confirm the interface name with `pyptpchecker -l` and that PTP traffic
actually reaches that interface.

## "No layer-2 PTPv2 packets found"

- The capture may contain PTP over UDP (ports 319/320); that is out of scope.
- Check the EtherType is `0x88F7` (`tcpdump -i eth0 ether proto 0x88f7`).
- On `-i any`, Linux uses SLL/SLL2 headers; the tool handles both.
- VLAN/QinQ tags (up to three) are handled; deeper stacks are not.
- Try without a domain filter first.

## Results are all SKIP

`SKIP` means there was no traffic for that criterion. For example a Sync-only
capture cannot exercise peer delay. Either capture traffic for the missing
mechanism or treat those rows as "not verified", not "passed".

## Many non-PTP or malformed frames

The summary counts non-PTP and malformed frames separately. Malformed frames
are EtherType `0x88F7` frames too short for a PTP header, or whose
`messageLength` exceeds the captured bytes (snaplen/truncation). Increase
`--snaplen` for live capture if frames are truncated.

## Domain filter drops everything

`--domain` filters after parsing. Check the actual domain numbers in the JSON
`clocks[].domains` field or in Wireshark, then repeat the filter (it accepts
multiple/comma-separated values).

## Propagation delay or offset looks far too large

This is usually timestamp quality, not the link:

- Check the source line/JSON `timestamp_type`. `host` timestamps include
  kernel/queue latency (tens to hundreds of microseconds). Live capture tries
  `adapter` timestamps first; ensure they are available:
  `pyptpchecker -i eth0 --tstamp-type adapter`.
- `timestamp_fallback: true` means adapter timestamps were unavailable.
- Savefile precision matters: microsecond pcaps cannot resolve sub-microsecond
  delay. Prefer nanosecond captures (`tcpdump --time-stamp-precision=nano -j
  adapter`).
- Capture at the clock that owns the measurements: Pdelay delay needs capture
  at the requester; Sync offset needs capture at the slave with a
  PTP-disciplined clock.
- Run with `--debug` to see `t1`…`t4`, `round_trip_ns`, `turnaround_ns`,
  correction values and per-scope counters.

See [[Measurements]] for the formulas and caveats.

## `correctionField` failures

Values above `--max-correction` (default 1 s) are flagged as
`correction_range`. Real residence/asymmetry corrections are normally
microseconds or less; a huge value usually means an uninitialised or corrupted
field. If your network legitimately accumulates more, raise the limit.

## `messageLength` failures

Check the IEEE 1588 length for the type. Follow_Up, Signaling and Management
may be longer than their minimum because of TLVs; other types have fixed
lengths. Ethernet padding is ignored. See [[Validation-Checks]].

## Wiki publishing says "Repository not found"

GitHub creates the wiki Git repository only after the first page exists. Open
`https://github.com/verbreda/pyptpchecker/wiki`, create a placeholder page once,
then rerun `tools/publish_wiki.sh`.

## Getting help

Open an issue with the command line, version (`pyptpchecker --version`), and
(if shareable) the JSON produced with `--debug`. Do not attach sensitive
captures.
