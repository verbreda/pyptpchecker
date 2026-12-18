"""Terminal and JSON rendering for pyptpchecker."""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from . import __version__
from .model import (
    ProtocolError,
    SequenceError,
    TimingError,
    format_clock_identity,
    message_type_name,
    ordered_message_types,
)
from .ptp import PtpStats
from .results import (
    FAIL,
    INFO,
    PASS,
    SKIP,
    WARN,
    _interval_text_from_targets,
    _pdelay_measurement_dict,
    _pdelay_measurement_stats,
    _pdelay_targets_for_state,
    _sync_offset_dict,
    _sync_offset_stats,
    _sync_targets_for_state,
    build_report,
)

RESET = "\x1b[0m"


def _counted(count: int, singular: str, plural: Optional[str] = None) -> str:
    noun = singular if count == 1 else (plural or singular + "s")
    return f"{count} {noun}"


def _dedupe_targets(targets):
    seen = set()
    result = []
    for target in targets:
        key = (
            target["port"],
            round(target["seconds"], 12),
            target["source"],
            target.get("log_message_interval"),
        )
        if key in seen:
            continue
        seen.add(key)
        result.append(target)
    return result


def _all_sync_targets(stats: PtpStats, origin: bool = False):
    targets = []
    for state in stats.sync_by_domain.values():
        targets.extend(_sync_targets_for_state(state, origin=origin))
    return _dedupe_targets(targets)


def _all_pdelay_targets(stats: PtpStats):
    targets = []
    for pdelay_state in stats.pdelay_by_domain.values():
        targets.extend(_pdelay_targets_for_state(pdelay_state))
    for timestamp_state in stats.pdelay_analyzer.timestamps.values():
        targets.extend(_pdelay_targets_for_state(timestamp_state))
    return _dedupe_targets(targets)


def _sequence_error_lines(
    errors: List[SequenceError], pal: "Palette"
) -> List[str]:
    lines = []
    for error in errors[:5]:
        lines.append(pal.dim("    " + error.describe()))
    if len(errors) > 5:
        lines.append(
            pal.dim(
                f"    ... and "
                f"{_counted(len(errors) - 5, 'more error')}"
            )
        )
    return lines


def _timing_error_lines(
    errors: List[TimingError], pal: "Palette"
) -> List[str]:
    lines = []
    for error in errors[:5]:
        lines.append(pal.dim("    " + error.describe()))
    if len(errors) > 5:
        lines.append(
            pal.dim(
                f"    ... and "
                f"{_counted(len(errors) - 5, 'more error')}"
            )
        )
    return lines


def _protocol_error_lines(
    errors: List[ProtocolError], pal: "Palette"
) -> List[str]:
    lines = []
    for error in errors[:5]:
        lines.append(pal.dim("    " + error.describe()))
    if len(errors) > 5:
        lines.append(
            pal.dim(
                f"    ... and "
                f"{_counted(len(errors) - 5, 'more error')}"
            )
        )
    return lines


class Palette:
    """Tiny ANSI helper; all methods are no-ops when disabled."""

    def __init__(self, enabled: bool = False) -> None:
        self.enabled = enabled

    def _wrap(self, code: str, text: str) -> str:
        if not self.enabled or not text:
            return text
        return f"\x1b[{code}m{text}{RESET}"

    def bold(self, text: str) -> str:
        return self._wrap("1", text)

    def dim(self, text: str) -> str:
        return self._wrap("2", text)

    def cyan(self, text: str) -> str:
        return self._wrap("36", text)

    def green(self, text: str) -> str:
        return self._wrap("32", text)

    def red(self, text: str) -> str:
        return self._wrap("31", text)

    def yellow(self, text: str) -> str:
        return self._wrap("33", text)


def format_table(stats: PtpStats, palette: Optional[Palette] = None) -> str:
    """Render the per-clock, per-message-type TX/RX table."""

    pal = palette or Palette(False)

    if not stats.clocks:
        return pal.dim("No layer-2 PTPv2 packets found.")

    message_types = stats.message_types()
    type_width = max(
        len("Message type"),
        max((len(message_type_name(mtype)) for mtype in message_types), default=0),
    )
    number_width = max(4, len(f"{stats.ptp_messages:,}"))
    sequence_width = 11

    header = (
        f"  {'Message type':<{type_width}}"
        f"  {'TX':>{number_width}}"
        f"  {'RX':>{number_width}}"
        f"  {'Last TX seq':>{sequence_width}}"
    )
    rule = "  " + "-" * (len(header) - 2)

    lines: List[str] = []
    report = build_report(stats)
    for clock in stats.clocks.values():
        label = f"Clock identity: {pal.cyan(clock.name)}"
        details = []
        if len(clock.domains) > 1:
            domains = ", ".join(str(d) for d in sorted(clock.domains))
            details.append("domains " + domains)
        if len(clock.ports) > 1:
            ports = ", ".join(str(p) for p in sorted(clock.ports))
            details.append("ports " + ports)
        if details:
            label += "  " + pal.dim("(" + "; ".join(details) + ")")

        lines.append(label)
        lines.append(header)
        lines.append(rule)

        for mtype in message_types:
            tx = clock.tx.get(mtype, 0)
            rx = stats.rx_count(clock, mtype)
            if tx == 0 and rx == 0:
                continue
            sequence = clock.last_sequence.get(mtype)
            sequence_text = str(sequence) if sequence is not None else "-"
            lines.append(
                f"  {message_type_name(mtype):<{type_width}}"
                f"  {tx:>{number_width},}"
                f"  {rx:>{number_width},}"
                f"  {sequence_text:>{sequence_width}}"
            )

        lines.append(rule)
        total = (
            f"  {'Total':<{type_width}}"
            f"  {clock.total_tx:>{number_width},}"
            f"  {stats.rx_total(clock):>{number_width},}"
            f"  {'':>{sequence_width}}"
        )
        lines.append(pal.bold(total.rstrip()))

        clock_report = report.clock_report(clock.clock_identity)
        if clock_report is not None:
            for check in clock_report.checks:
                if not check.table_visible:
                    continue
                status = check.table_status or check.status
                if status == SKIP and check.table_status is None:
                    continue
                if status == PASS:
                    status_text = "OK"
                    colour = pal.green
                elif status == FAIL:
                    status_text = "FAILED"
                    colour = pal.red
                elif status == WARN:
                    status_text = "WARNED"
                    colour = pal.yellow
                elif status == INFO:
                    status_text = "measured"
                    colour = pal.green
                else:
                    status_text = "unverified"
                    colour = pal.dim
                label = check.table_label or check.name
                line = f"  {label}: {status_text}"
                if check.detail:
                    line += f" ({check.detail})"
                lines.append(colour(line))
                for error in check.errors[:5]:
                    lines.append(pal.dim(f"    {error}"))
                if len(check.errors) > 5:
                    lines.append(
                        pal.dim(
                            f"    ... and {len(check.errors) - 5} more "
                            "(see --results)"
                        )
                    )
        lines.append("")

    return "\n".join(line.rstrip() for line in lines).rstrip()


def _result_error_lines(
    errors: List[str],
    pal: Palette,
    debug: bool,
    *,
    warn: bool = False,
) -> List[str]:
    limit = None if debug else 5
    shown = errors if limit is None else errors[:limit]
    colour = pal.yellow if warn else pal.red
    lines = [colour(f"        {error}") for error in shown]
    if limit is not None and len(errors) > limit:
        lines.append(
            pal.dim(f"        ... and {len(errors) - limit} more (use --debug)")
        )
    return lines


def format_results(
    stats: PtpStats,
    palette: Optional[Palette] = None,
    *,
    debug: bool = False,
) -> str:
    """Render the end-of-capture pass/fail checklist."""

    from .results import FAIL, INFO, PASS, SKIP, WARN, build_report

    pal = palette or Palette(False)
    report = build_report(stats)

    if report.verdict == PASS:
        verdict = pal.bold(pal.green("PASS"))
    else:
        verdict = pal.bold(pal.red("FAIL"))
    counts = [
        f"{report.passed} passed",
        f"{report.failed} failed",
    ]
    if report.warnings:
        counts.append(f"{report.warnings} warnings")
    if report.skipped:
        counts.append(f"{report.skipped} not applicable")
    lines = [f"Results: {verdict} ({', '.join(counts)})"]

    failed_checks = [
        f"{group.title} / {check.name}"
        for group in report.groups
        for check in group.checks
        if check.status == FAIL
    ]
    if failed_checks:
        lines.append(pal.red("Failed: " + ", ".join(failed_checks)))
    warning_checks = [
        f"{group.title} / {check.name}"
        for group in report.groups
        for check in group.checks
        if check.status == WARN
    ]
    if warning_checks:
        lines.append(pal.yellow("Warnings: " + ", ".join(warning_checks)))

    name_width = max(
        (
            len(check.name)
            for group in report.groups
            for check in group.checks
        ),
        default=10,
    )

    for group in report.groups:
        lines.append("")
        lines.append(pal.bold(group.title))
        for check in group.checks:
            if check.status == PASS:
                status = pal.green(PASS)
            elif check.status == FAIL:
                status = pal.red(FAIL)
            elif check.status == WARN:
                status = pal.yellow(WARN)
            elif check.status == INFO:
                status = pal.cyan(INFO)
            else:
                status = pal.dim(SKIP)
            line = (
                f"  {status}  {check.name:<{name_width}}"
                f"  {check.detail}"
            )
            lines.append(line.rstrip())
            if check.errors:
                if check.status in (FAIL, WARN):
                    lines.extend(
                        _result_error_lines(
                            check.errors,
                            pal,
                            debug,
                            warn=check.status == WARN,
                        )
                    )
                else:
                    for error in check.errors:
                        lines.append(pal.dim(f"        {error}"))

    return "\n".join(lines)


def _diagnostics_as_dict(stats: PtpStats) -> Dict[str, Any]:
    """Raw counters, per-scope state and measurement components for --debug."""

    scopes: List[Dict[str, Any]] = []
    for (domain, clock), record in stats.clock_records.items():
        entry: Dict[str, Any] = {
            "domain": domain,
            "clock_identity": format_clock_identity(clock),
            "clock_identity_hex": clock.hex(),
            "ports": sorted(record.ports),
            "tx_total": record.total_tx,
            "last_sequence": {
                message_type_name(mtype): record.last_sequence[mtype]
                for mtype in ordered_message_types(record.last_sequence)
            },
        }
        sync = stats.sync_by_domain.get((domain, clock))
        if sync is not None:
            entry["sync"] = {
                "syncs": sync.syncs,
                "follow_ups": sync.followups,
                "interval_checks": sync.interval_checks,
                "two_step_syncs": sync.two_step_syncs,
                "two_step_follow_ups": sync.two_step_followups,
                "origin_interval_checks": sync.origin_interval_checks,
                "sequence_errors": len(sync.errors),
                "timing_errors": len(sync.timing_errors),
                "protocol_errors": len(sync.protocol_errors),
                "warnings": len(sync.protocol_warnings),
                "interval_targets": _sync_targets_for_state(sync),
                "origin_interval_targets": _sync_targets_for_state(
                    sync, origin=True
                ),
            }
        pdelay = stats.pdelay_by_domain.get((domain, clock))
        if pdelay is not None:
            entry["pdelay_requester"] = {
                "requests": pdelay.requests,
                "responses": pdelay.responses,
                "follow_ups": pdelay.followups,
                "interval_checks": pdelay.interval_checks,
                "sequence_errors": len(pdelay.errors),
                "timing_errors": len(pdelay.timing_errors),
                "protocol_errors": len(pdelay.protocol_errors),
                "interval_targets": _pdelay_targets_for_state(pdelay),
            }
        two_step = stats.pdelay_analyzer.two_step.get((domain, clock))
        if two_step is not None:
            entry["pdelay_responder"] = {
                "responses": two_step.responses,
                "follow_ups": two_step.followups,
                "timing_errors": len(two_step.errors),
            }
        sanity = stats.sanity_analyzer.states.get((domain, clock))
        if sanity is not None:
            entry["sanity"] = {
                "messages": sanity.messages,
                "length_errors": len(sanity.length_errors),
                "correction_errors": len(sanity.correction_errors),
                "identity_warnings": len(sanity.identity_warnings),
            }
        timestamps = stats.pdelay_analyzer.timestamps.get((domain, clock))
        if timestamps is not None:
            entry["pdelay_timestamps"] = {
                "request_receipt_checks": timestamps.request_receipt_checks,
                "response_origin_checks": timestamps.response_origin_checks,
                "errors": len(timestamps.errors),
                "interval_targets": _pdelay_targets_for_state(timestamps),
            }
        announce = [
            {
                "domain": key[0],
                "port": key[2],
                "messages": state.count,
                "interval_checks": state.interval_checks,
                "timing_errors": len(state.timing_errors),
                "protocol_errors": len(state.protocol_errors),
                "sequence_warnings": len(state.sequence_warnings),
                "last_log_message_interval": state.last_log_interval,
                "expected_interval": state.expected_interval,
                "interval_source": state.interval_source,
                "last_grandmaster_identity": (
                    format_clock_identity(state.last_gm_identity)
                    if state.last_gm_identity is not None
                    else None
                ),
                "last_steps_removed": state.last_steps_removed,
                "last_time_source": state.last_time_source,
            }
            for key, state in stats.announce.items()
            if key[0] == domain and key[1] == clock
        ]
        if announce:
            entry["announce"] = announce
        scopes.append(entry)

    duration = stats.duration
    return {
        "capture": {
            "frames": stats.frames,
            "ptp_messages": stats.ptp_messages,
            "non_ptp": stats.non_ptp,
            "malformed": stats.malformed,
            "unsupported_version": stats.unsupported_version,
            "filtered_domain": stats.filtered_domain,
            "clock_identities": len(stats.clocks),
            "domain_records": len(stats.clock_records),
            "duration_seconds": (
                round(duration, 6) if duration is not None else None
            ),
        },
        "counters": {
            "pdelay_unmatched_responses": stats.pdelay_unmatched_responses,
            "pdelay_unmatched_follow_ups": stats.pdelay_unmatched_followups,
            "pdelay_unparsed": stats.pdelay_unparsed,
            "sync_unmatched_follow_ups": stats.sync_unmatched_followups,
        },
        "scopes": scopes,
        "pdelay_exchanges": [
            _pdelay_measurement_dict(m) for m in stats.pdelay_measurements
        ],
        "sync_offsets": [
            _sync_offset_dict(m) for m in stats.sync_offsets
        ],
    }


def format_diagnostics(
    stats: PtpStats, palette: Optional[Palette] = None
) -> str:
    """Verbose diagnostic dump used by --debug."""

    pal = palette or Palette(False)
    data = _diagnostics_as_dict(stats)
    lines = [pal.bold("Diagnostics")]

    capture = data["capture"]
    lines.append(
        f"  capture: {capture['frames']:,} frames, "
        f"{capture['ptp_messages']:,} PTP, {capture['non_ptp']:,} non-PTP, "
        f"{capture['malformed']:,} malformed, "
        f"{capture['unsupported_version']:,} non-v2, "
        f"{capture['filtered_domain']:,} filtered"
        + (
            f", span {capture['duration_seconds']:.6f} s"
            if capture["duration_seconds"] is not None
            else ""
        )
    )
    counters = data["counters"]
    lines.append(
        "  counters: "
        f"unmatched Pdelay responses {counters['pdelay_unmatched_responses']}, "
        f"unmatched Pdelay follow-ups {counters['pdelay_unmatched_follow_ups']}, "
        f"unparsed Pdelay bodies {counters['pdelay_unparsed']}, "
        f"unmatched Sync follow-ups {counters['sync_unmatched_follow_ups']}"
    )

    lines.append("")
    lines.append(pal.bold("Per-scope state"))
    for scope in data["scopes"]:
        ports = ", ".join(str(port) for port in scope["ports"]) or "-"
        lines.append(
            f"  domain {scope['domain']} "
            f"{pal.cyan(scope['clock_identity'])} ports {ports}"
            f" ({scope['tx_total']:,} TX)"
        )
        sync = scope.get("sync")
        if sync:
            lines.append(
                f"    sync: {sync['syncs']} Sync, "
                f"{sync['follow_ups']} Follow_Up, "
                f"{sync['interval_checks']} intervals, "
                f"{sync['two_step_syncs']} two-step, "
                f"{sync['two_step_follow_ups']} two-step Follow_Up, "
                f"{sync['origin_interval_checks']} origin intervals; "
                f"errors seq {sync['sequence_errors']}, "
                f"timing {sync['timing_errors']}, "
                f"protocol {sync['protocol_errors']}, "
                f"warnings {sync['warnings']}, "
                f"interval {_interval_text_from_targets(sync['interval_targets'])}"
            )
        pdelay = scope.get("pdelay_requester")
        if pdelay:
            lines.append(
                f"    pdelay requester: {pdelay['requests']} requests, "
                f"{pdelay['responses']} responses, "
                f"{pdelay['follow_ups']} follow-ups, "
                f"{pdelay['interval_checks']} intervals; "
                f"errors seq {pdelay['sequence_errors']}, "
                f"timing {pdelay['timing_errors']}, "
                f"protocol {pdelay['protocol_errors']}, "
                f"interval {_interval_text_from_targets(pdelay['interval_targets'])}"
            )
        responder = scope.get("pdelay_responder")
        if responder:
            lines.append(
                f"    pdelay responder: {responder['responses']} responses, "
                f"{responder['follow_ups']} follow-ups; "
                f"timing errors {responder['timing_errors']}"
            )
        timestamps = scope.get("pdelay_timestamps")
        if timestamps:
            lines.append(
                f"    pdelay timestamps: "
                f"{timestamps['request_receipt_checks']} requestReceipt, "
                f"{timestamps['response_origin_checks']} responseOrigin; "
                f"errors {timestamps['errors']}, "
                f"interval "
                f"{_interval_text_from_targets(timestamps['interval_targets'])}"
            )
        sanity = scope.get("sanity")
        if sanity:
            lines.append(
                f"    structure: "
                f"{_counted(sanity['messages'], 'message')}; "
                f"length errors {sanity['length_errors']}, "
                f"correctionField errors {sanity['correction_errors']}, "
                f"identity warnings {sanity['identity_warnings']}"
            )
        for announce in scope.get("announce", []):
            time_source = announce["last_time_source"]
            time_source_text = (
                f"{time_source:#04x}" if time_source is not None else "n/a"
            )
            lines.append(
                f"    announce port {announce['port']}: "
                f"{announce['messages']} messages, "
                f"{announce['interval_checks']} interval checks, "
                f"logMessageInterval {announce['last_log_message_interval']}, "
                f"gm {announce['last_grandmaster_identity']}, "
                f"stepsRemoved {announce['last_steps_removed']}, "
                f"timeSource {time_source_text}; "
                f"errors timing {announce['timing_errors']}, "
                f"protocol {announce['protocol_errors']}, "
                f"sequence warnings {announce['sequence_warnings']}"
            )
            if announce["expected_interval"] is not None:
                announce_text = _interval_text_from_targets(
                    [
                        {
                            "seconds": announce["expected_interval"],
                            "source": announce["interval_source"],
                            "log_message_interval": announce[
                                "last_log_message_interval"
                            ],
                        }
                    ]
                )
                lines[-1] += f"; interval {announce_text}"

    exchanges = data["pdelay_exchanges"]
    if exchanges:
        lines.append("")
        lines.append(pal.bold(f"Pdelay exchanges ({len(exchanges)})"))
        for m in exchanges[:50]:
            delay = (
                f"{m['propagation_delay_ns']:.1f} ns"
                if m["propagation_delay_ns"] is not None
                else "n/a"
            )
            ratio = (
                f"{m['neighbor_rate_ratio']:.9f}"
                if m["neighbor_rate_ratio"] is not None
                else "n/a"
            )
            lines.append(
                f"  seq {m['sequence_id']} dom {m['domain']} "
                f"{m['requester_clock_identity']} p{m['requester_port_number']}"
                f" -> {m['responder_clock_identity']} "
                f"p{m['responder_port_number']} "
                f"{'two-step' if m['two_step'] else 'one-step'}: "
                f"delay {delay}, rate ratio {ratio}, "
                f"t1={m['t1_ns']} t2={m['t2_ns']} t3={m['t3_ns']} "
                f"t4={m['t4_ns']}, rtt={m['round_trip_ns']} ns, "
                f"turnaround={m['turnaround_ns']} ns"
            )
        if len(exchanges) > 50:
            lines.append(
                pal.dim(f"  ... and {len(exchanges) - 50} more exchanges")
            )

    offsets = data["sync_offsets"]
    if offsets:
        lines.append("")
        lines.append(pal.bold(f"Sync offsets ({len(offsets)})"))
        for m in offsets[:50]:
            lines.append(
                f"  seq {m['sequence_id']} dom {m['domain']} "
                f"master {m['master_clock_identity']} "
                f"p{m['master_port_number']}: "
                f"raw {m['raw_offset_ns']:.1f} ns - correction "
                f"{m['correction_ns']:.1f} ns - path "
                f"{m['path_delay_ns'] if m['path_delay_ns'] is not None else 'n/a'} "
                f"= offset {m['offset_ns']:.1f} ns, "
                f"t1={m['origin_timestamp_ns']} t2={m['sync_timestamp_ns']}"
            )
        if len(offsets) > 50:
            lines.append(
                pal.dim(f"  ... and {len(offsets) - 50} more offsets")
            )

    return "\n".join(lines)


def format_pdelay_measurement(
    measurement, palette: Optional[Palette] = None
) -> str:
    """One line describing a completed Pdelay exchange estimate."""

    pal = palette or Palette(False)
    requester = format_clock_identity(measurement.requester_clock_identity)
    responder = format_clock_identity(measurement.responder_clock_identity)
    delay = measurement.propagation_delay_ns
    ratio = measurement.neighbor_rate_ratio
    delay_text = f"{delay:.1f} ns" if delay is not None else "n/a"
    ratio_text = f"{ratio:.9f}" if ratio is not None else "n/a"
    mode = "two-step" if measurement.two_step else "one-step"
    return (
        f"Pdelay {pal.cyan(requester)} port {measurement.requester_port_number}"
        f" -> {pal.cyan(responder)} port {measurement.responder_port_number}"
        f" seq {measurement.sequence_id} (domain {measurement.domain}, {mode}):"
        f" propagation delay {delay_text}, rate ratio {ratio_text}"
    )


def format_sync_offset(measurement, palette: Optional[Palette] = None) -> str:
    """One line describing a Sync/Follow_Up slave-master offset estimate."""

    pal = palette or Palette(False)
    clock = format_clock_identity(measurement.clock_identity)
    offset = measurement.offset_ns
    offset_text = f"{offset:.1f} ns" if offset is not None else "n/a"
    if measurement.path_delay_used:
        detail = f"path delay {measurement.path_delay_ns:.1f} ns"
    else:
        detail = f"path delay unknown, raw offset {measurement.raw_offset_ns:.1f} ns"
    if measurement.correction_ns:
        detail += f", correction {measurement.correction_ns:.1f} ns"
    return (
        f"Offset sync {pal.cyan(clock)} port {measurement.port_number}"
        f" seq {measurement.sequence_id} (domain {measurement.domain}):"
        f" slave-master offset {offset_text} ({detail})"
    )


def format_summary(
    stats: PtpStats,
    elapsed: float,
    *,
    live: bool,
    palette: Optional[Palette] = None,
) -> str:
    """One-line capture summary used below the table."""

    pal = palette or Palette(False)

    if live:
        head = f"Captured for {elapsed:.1f} s"
    else:
        read_time = f"{elapsed:.3f}" if elapsed >= 0.001 else "<0.001"
        head = f"Read {stats.frames:,} frames in {read_time} s"

    clock_count = len(stats.clocks)
    clocks = f"{clock_count:,} clock identit{'y' if clock_count == 1 else 'ies'}"
    tail = f"{stats.ptp_messages:,} PTP messages from {clocks}"

    details = []
    if stats.non_ptp:
        details.append(f"{stats.non_ptp:,} non-PTP")
    if stats.malformed:
        details.append(f"{stats.malformed:,} malformed")
    if stats.unsupported_version:
        details.append(f"{stats.unsupported_version:,} non-v2")
    if stats.filtered_domain:
        details.append(f"{stats.filtered_domain:,} other domain")
    if stats.header_field_mismatch_count:
        details.append(
            _counted(
                stats.header_field_mismatch_count,
                "header field inconsistency",
                "header field inconsistencies",
            )
        )
    if stats.message_sanity_error_count:
        details.append(
            _counted(
                stats.message_sanity_error_count,
                "message structure error",
            )
        )
    sync_activity = (
        stats.sync_count
        or stats.sync_interval_count
        or stats.sync_two_step_count
    )
    if sync_activity:
        errors = (
            stats.sync_error_count
            + stats.sync_timing_error_count
            + stats.sync_origin_error_count
            + stats.sync_protocol_error_count
        )
        if errors:
            details.append(_counted(errors, "Sync check error"))
        else:
            details.append("Sync checks OK")
    if stats.sync_unmatched_followups:
        details.append(
            _counted(stats.sync_unmatched_followups, "unmatched Follow_Up")
        )
    pdelay_activity = (
        stats.pdelay_request_count
        or stats.pdelay_interval_count
        or stats.pdelay_two_step_count
        or stats.pdelay_request_receipt_interval_count
        or stats.pdelay_response_origin_interval_count
        or stats.pdelay_timestamp_error_count
        or stats.pdelay_protocol_error_count
    )
    if pdelay_activity:
        errors = (
            stats.pdelay_error_count
            + stats.pdelay_timing_error_count
            + stats.pdelay_timestamp_error_count
            + stats.pdelay_protocol_error_count
        )
        if errors:
            details.append(_counted(errors, "Pdelay check error"))
        elif stats.pdelay_request_count and stats.pdelay_checked_count == 0:
            details.append("Pdelay sequence unverified")
        else:
            details.append("Pdelay checks OK")
    if stats.announce_count:
        aerr = stats.announce_timing_error_count + stats.announce_protocol_error_count
        if aerr:
            details.append(_counted(aerr, "Announce check error"))
        else:
            details.append("Announce checks OK")
    if stats.pdelay_unmatched_responses:
        details.append(
            _counted(
                stats.pdelay_unmatched_responses,
                "unmatched Pdelay response",
            )
        )
    if stats.pdelay_unmatched_followups:
        details.append(
            _counted(
                stats.pdelay_unmatched_followups,
                "unmatched Pdelay follow-up",
            )
        )
    if stats.pdelay_unparsed:
        details.append(
            _counted(
                stats.pdelay_unparsed,
                "unparsed Pdelay body",
                "unparsed Pdelay bodies",
            )
        )
    if not live and stats.duration is not None:
        details.append(f"packet span {stats.duration:.3f} s")

    text = f"{head}: {tail}"
    if details:
        text += " (" + ", ".join(details) + ")"
    return pal.dim(text)


def stats_as_dict(
    stats: PtpStats,
    *,
    source: Dict[str, Any],
    libpcap: str,
    domains_filter: Optional[List[int]] = None,
    elapsed: Optional[float] = None,
    debug: bool = False,
) -> Dict[str, Any]:
    """Build the machine readable representation used by ``--json``."""

    message_types = stats.message_types()
    report = build_report(stats)
    clocks: List[Dict[str, Any]] = []

    for clock in stats.clocks.values():
        messages = []
        for mtype in message_types:
            tx = clock.tx.get(mtype, 0)
            rx = stats.rx_count(clock, mtype)
            if tx == 0 and rx == 0:
                continue
            messages.append(
                {
                    "type": mtype,
                    "name": message_type_name(mtype),
                    "tx": tx,
                    "rx": rx,
                }
            )

        last_sequence = {
            message_type_name(mtype): clock.last_sequence[mtype]
            for mtype in ordered_message_types(clock.last_sequence)
        }

        entry: Dict[str, Any] = {
            "clock_identity": clock.name,
            "clock_identity_hex": clock.clock_identity.hex(),
            "domains": sorted(clock.domains),
            "ports": sorted(clock.ports),
            "versions": sorted(clock.versions),
            "first_seen": round(clock.first_seen, 6),
            "last_seen": round(clock.last_seen, 6),
            "last_sequence": last_sequence,
            "messages": messages,
            "totals": {
                "tx": clock.total_tx,
                "rx": stats.rx_total(clock),
            },
        }

        clock_report = report.clock_report(clock.clock_identity)
        if clock_report is not None:
            for check in clock_report.checks:
                if check.json_key is not None:
                    entry[check.json_key] = check.json_data

        clocks.append(entry)

    duration = stats.duration
    return {
        "tool": "pyptpchecker",
        "version": __version__,
        "libpcap": libpcap,
        "result": "pass" if stats.passed else "fail",
        "error_count": stats.total_check_errors,
        "scope": {
            "profile": stats.config.profile,
            "transport": "ethernet-layer2",
            "ptp_version": 2,
            "validation": [
                "peer_delay",
                "sync_follow_up",
                "header_consistency",
                "announce",
            ],
            "notes": "E2E Delay_Req/Delay_Resp are displayed but not validated.",
        },
        "source": source,
        "domains_filter": domains_filter,
        "capture": {
            "frames": stats.frames,
            "ptp_messages": stats.ptp_messages,
            "non_ptp_frames": stats.non_ptp,
            "malformed": stats.malformed,
            "unsupported_version": stats.unsupported_version,
            "filtered_domain": stats.filtered_domain,
            "clock_identities": len(stats.clocks),
            "duration_seconds": round(duration, 6) if duration is not None else None,
            "elapsed_seconds": round(elapsed, 6) if elapsed is not None else None,
        },
        "pdelay_sequence": {
            "requests": stats.pdelay_request_count,
            "responses": stats.pdelay_response_count,
            "follow_ups": stats.pdelay_followup_count,
            "errors": stats.pdelay_error_count,
            "unmatched_responses": stats.pdelay_unmatched_responses,
            "unmatched_follow_ups": stats.pdelay_unmatched_followups,
            "unparsed": stats.pdelay_unparsed,
        },
        "pdelay_protocol": {
            "errors": stats.pdelay_protocol_error_count,
        },
        "sync_sequence": {
            "syncs": stats.sync_count,
            "follow_ups": stats.sync_followup_count,
            "errors": stats.sync_error_count,
            "unmatched_follow_ups": stats.sync_unmatched_followups,
        },
        "sync_protocol": {
            "errors": stats.sync_protocol_error_count,
        },
        "sync_timing": {
            "intervals": stats.sync_interval_count,
            "interval_target": stats.sync_interval,
            "interval_targets": _all_sync_targets(stats),
            "two_step_syncs": stats.sync_two_step_count,
            "two_step_follow_ups": stats.sync_two_step_followup_count,
            "errors": stats.sync_timing_error_count,
        },
        "sync_follow_up_time": {
            "intervals": stats.sync_origin_interval_count,
            "interval_target": stats.sync_interval,
            "interval_targets": _all_sync_targets(stats, origin=True),
            "errors": stats.sync_origin_error_count,
        },
        "message_sanity": {
            "messages": stats.message_sanity_message_count,
            "length_errors": stats.message_length_error_count,
            "correction_errors": stats.correction_error_count,
        },
        "announce": {
            "messages": stats.announce_count,
            "intervals": stats.announce_interval_count,
            "timing_errors": stats.announce_timing_error_count,
            "protocol_errors": stats.announce_protocol_error_count,
        },
        "pdelay_measurements": _pdelay_measurement_stats(
            stats.pdelay_measurements
        ),
        "sync_offset": _sync_offset_stats(stats.sync_offsets),
        "results": report.as_dict(),
        **(
            {"diagnostics": _diagnostics_as_dict(stats)}
            if debug
            else {}
        ),
        "pdelay_timing": {
            "intervals": stats.pdelay_interval_count,
            "interval_target": stats.pdelay_interval,
            "interval_targets": _all_pdelay_targets(stats),
            "two_step_responses": stats.pdelay_two_step_count,
            "two_step_follow_ups": stats.pdelay_two_step_followup_count,
            "errors": stats.pdelay_timing_error_count,
        },
        "pdelay_request_receipt_time": {
            "intervals": stats.pdelay_request_receipt_interval_count,
            "interval_target": stats.pdelay_interval,
            "interval_targets": _all_pdelay_targets(stats),
            "errors": stats.pdelay_request_receipt_error_count,
        },
        "pdelay_response_origin_time": {
            "intervals": stats.pdelay_response_origin_interval_count,
            "interval_target": stats.pdelay_interval,
            "interval_targets": _all_pdelay_targets(stats),
            "errors": stats.pdelay_response_origin_error_count,
        },
        "header_fields": {
            "inconsistent_clocks": stats.header_inconsistent_clock_count,
            "mismatches": stats.header_field_mismatch_count,
        },
        "clocks": clocks,
    }


def dumps(data: Dict[str, Any]) -> str:
    return json.dumps(data, indent=2, sort_keys=False) + "\n"
