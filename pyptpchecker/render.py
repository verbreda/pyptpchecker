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

RESET = "\x1b[0m"


def _counted(count: int, singular: str, plural: Optional[str] = None) -> str:
    noun = singular if count == 1 else (plural or singular + "s")
    return f"{count} {noun}"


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

        header_state = stats.header_fields.get(
            clock.clock_identity
        )
        if header_state is not None:
            baseline = (
                f"majorSdoId {header_state.major_sdo_id}, "
                f"versionPTP {header_state.version_ptp}, "
                f"minorVersionPtp {header_state.minor_version_ptp}, "
                f"domainNumber {header_state.domain_number}"
            )
            if header_state.mismatches:
                count = _counted(
                    len(header_state.mismatches),
                    "inconsistency",
                    "inconsistencies",
                )
                lines.append(
                    pal.red(
                        f"  Header fields: FAILED "
                        f"({count}; {baseline})"
                    )
                )
                for mismatch in header_state.mismatches:
                    lines.append(
                        pal.dim("    " + mismatch.describe())
                    )
            else:
                lines.append(
                    pal.green(f"  Header fields: OK ({baseline})")
                )

        sync_state = stats.sync.get(clock.clock_identity)
        if sync_state is not None and sync_state.syncs:
            counts = (
                f"{sync_state.syncs} Sync, "
                f"{sync_state.followups} Follow_Up"
            )
            if sync_state.errors:
                lines.append(
                    pal.red(
                        f"  Sync sequence: FAILED "
                        f"({_counted(len(sync_state.errors), 'error')}; "
                        f"{counts})"
                    )
                )
                lines.extend(
                    _sequence_error_lines(sync_state.errors, pal)
                )
            elif sync_state.followups == 0:
                lines.append(
                    pal.green(
                        f"  Sync sequence: OK ({counts}; no Follow_Up seen)"
                    )
                )
            else:
                lines.append(
                    pal.green(f"  Sync sequence: OK ({counts})")
                )

        if sync_state is not None and (
            sync_state.interval_checks
            or sync_state.two_step_syncs
            or sync_state.origin_interval_checks
            or sync_state.timing_errors
        ):
            sync_wire_errors = [
                error
                for error in sync_state.timing_errors
                if error.kind != "sync_follow_up_origin"
            ]
            sync_origin_errors = [
                error
                for error in sync_state.timing_errors
                if error.kind == "sync_follow_up_origin"
            ]
            parts = []
            if sync_state.interval_checks:
                parts.append(
                    f"{_counted(sync_state.interval_checks, 'interval')} "
                    f"at ~{stats.sync_interval:.3f} s"
                )
            if sync_state.two_step_syncs:
                parts.append(
                    f"{sync_state.two_step_syncs} two-step Sync, "
                    f"{sync_state.two_step_followups} Follow_Up"
                )
            details = ", ".join(parts)
            if sync_wire_errors:
                lines.append(
                    pal.red(
                        f"  Sync timing: FAILED "
                        f"({_counted(len(sync_wire_errors), 'error')}"
                        f"{'; ' + details if details else ''})"
                    )
                )
                lines.extend(
                    _timing_error_lines(sync_wire_errors, pal)
                )
            elif details:
                lines.append(
                    pal.green(f"  Sync timing: OK ({details})")
                )

            if (
                sync_state.origin_interval_checks
                or sync_origin_errors
            ):
                origin_details = (
                    f"{_counted(sync_state.origin_interval_checks, 'interval')} "
                    f"at ~{stats.sync_interval:.3f} s"
                )
                if sync_origin_errors:
                    lines.append(
                        pal.red(
                            f"  Sync Follow_Up time: FAILED "
                            f"({_counted(len(sync_origin_errors), 'error')}; "
                            f"{origin_details})"
                        )
                    )
                    lines.extend(
                        _timing_error_lines(sync_origin_errors, pal)
                    )
                else:
                    lines.append(
                        pal.green(
                            f"  Sync Follow_Up time: OK ({origin_details})"
                        )
                    )

        if sync_state is not None and sync_state.protocol_errors:
            lines.append(
                pal.red(
                    f"  Sync protocol: FAILED "
                    f"({_counted(len(sync_state.protocol_errors), 'error')})"
                )
            )
            lines.extend(
                _protocol_error_lines(
                    sync_state.protocol_errors, pal
                )
            )

        pdelay = stats.pdelay.get(clock.clock_identity)
        pdelay_two_step = stats.pdelay_two_step.get(
            clock.clock_identity
        )
        pdelay_timestamps = stats.pdelay_timestamps.get(
            clock.clock_identity
        )
        if pdelay is not None and pdelay.requests:
            counts = (
                f"{_counted(pdelay.requests, 'request')}, "
                f"{_counted(pdelay.responses, 'response')}, "
                f"{_counted(pdelay.followups, 'follow-up')}"
            )
            if pdelay.errors:
                lines.append(
                    pal.red(
                        f"  Pdelay sequence: FAILED "
                        f"({_counted(len(pdelay.errors), 'error')}; {counts})"
                    )
                )
                lines.extend(_sequence_error_lines(pdelay.errors, pal))
            elif pdelay.responses + pdelay.followups == 0:
                lines.append(
                    pal.dim(f"  Pdelay sequence: unverified ({counts})")
                )
            else:
                lines.append(
                    pal.green(f"  Pdelay sequence: OK ({counts})")
                )

        pdelay_interval_checks = (
            pdelay.interval_checks if pdelay is not None else 0
        )
        pdelay_two_step_responses = (
            pdelay_two_step.responses
            if pdelay_two_step is not None
            else 0
        )
        pdelay_two_step_followups = (
            pdelay_two_step.followups
            if pdelay_two_step is not None
            else 0
        )
        pdelay_timing_errors: List[TimingError] = []
        if pdelay is not None:
            pdelay_timing_errors.extend(pdelay.timing_errors)
        if pdelay_two_step is not None:
            pdelay_timing_errors.extend(pdelay_two_step.errors)

        if (
            pdelay_interval_checks
            or pdelay_two_step_responses
            or pdelay_timing_errors
        ):
            parts = []
            if pdelay_interval_checks:
                parts.append(
                    f"{_counted(pdelay_interval_checks, 'interval')} "
                    f"at ~{stats.pdelay_interval:.3f} s"
                )
            if pdelay_two_step_responses:
                parts.append(
                    f"{pdelay_two_step_responses} two-step Pdelay_Resp, "
                    f"{pdelay_two_step_followups} Follow_Up"
                )
            details = ", ".join(parts)
            if pdelay_timing_errors:
                lines.append(
                    pal.red(
                        f"  Pdelay timing: FAILED "
                        f"({_counted(len(pdelay_timing_errors), 'error')}"
                        f"{'; ' + details if details else ''})"
                    )
                )
                lines.extend(
                    _timing_error_lines(pdelay_timing_errors, pal)
                )
            else:
                lines.append(
                    pal.green(f"  Pdelay timing: OK ({details})")
                )

        if pdelay_timestamps is not None:
            receipt_errors = [
                error
                for error in pdelay_timestamps.errors
                if error.kind == "pdelay_request_receipt"
            ]
            origin_errors = [
                error
                for error in pdelay_timestamps.errors
                if error.kind == "pdelay_response_origin"
            ]

            if (
                pdelay_timestamps.request_receipt_checks
                or receipt_errors
            ):
                receipt_details = (
                    f"{_counted(pdelay_timestamps.request_receipt_checks, 'interval')} "
                    f"at ~{stats.pdelay_interval:.3f} s"
                )
                if receipt_errors:
                    lines.append(
                        pal.red(
                            f"  Pdelay_Resp requestReceipt: FAILED "
                            f"({_counted(len(receipt_errors), 'error')}; "
                            f"{receipt_details})"
                        )
                    )
                    lines.extend(
                        _timing_error_lines(receipt_errors, pal)
                    )
                else:
                    lines.append(
                        pal.green(
                            f"  Pdelay_Resp requestReceipt: OK "
                            f"({receipt_details})"
                        )
                    )

            if (
                pdelay_timestamps.response_origin_checks
                or origin_errors
            ):
                origin_details = (
                    f"{_counted(pdelay_timestamps.response_origin_checks, 'interval')} "
                    f"at ~{stats.pdelay_interval:.3f} s"
                )
                if origin_errors:
                    lines.append(
                        pal.red(
                            f"  Pdelay_Resp_Follow_Up responseOrigin: FAILED "
                            f"({_counted(len(origin_errors), 'error')}; "
                            f"{origin_details})"
                        )
                    )
                    lines.extend(
                        _timing_error_lines(origin_errors, pal)
                    )
                else:
                    lines.append(
                        pal.green(
                            f"  Pdelay_Resp_Follow_Up responseOrigin: OK "
                            f"({origin_details})"
                        )
                    )

        if pdelay is not None and pdelay.protocol_errors:
            lines.append(
                pal.red(
                    f"  Pdelay protocol: FAILED "
                    f"({_counted(len(pdelay.protocol_errors), 'error')})"
                )
            )
            lines.extend(
                _protocol_error_lines(pdelay.protocol_errors, pal)
            )

        measurements = stats.pdelay_measurements_for(clock.clock_identity)
        if measurements:
            summary = _pdelay_measurement_stats(measurements)
            parts = [_counted(summary["count"], "exchange")]
            if summary["last_propagation_delay_ns"] is not None:
                parts.append(
                    f"last delay {summary['last_propagation_delay_ns']:.1f} ns"
                )
            if summary["mean_propagation_delay_ns"] is not None:
                parts.append(
                    f"mean delay {summary['mean_propagation_delay_ns']:.1f} ns"
                )
            if summary["last_rate_ratio"] is not None:
                parts.append(
                    f"rate ratio {summary['last_rate_ratio']:.9f}"
                )
            lines.append(
                pal.green(f"  Pdelay measurements: OK ({', '.join(parts)})")
            )

        offsets = stats.sync_offsets_for(clock.clock_identity)
        if offsets:
            summary = _sync_offset_stats(offsets)
            parts = [_counted(summary["count"], "exchange")]
            if summary["last_offset_ns"] is not None:
                parts.append(
                    f"last {summary['last_offset_ns']:.1f} ns"
                )
            if summary["mean_offset_ns"] is not None:
                parts.append(
                    f"mean {summary['mean_offset_ns']:.1f} ns"
                )
            if summary["path_delay_used"]:
                parts.append(
                    f"{summary['path_delay_used']} path-delay corrected"
                )
            else:
                parts.append("path delay unknown")
            lines.append(
                pal.green(
                    f"  Sync offset: measured ({', '.join(parts)})"
                )
            )

        # Announce checks (per domain+clock+port states for this clock).
        announce_states = [
            (key, state)
            for key, state in stats.announce.items()
            if key[1] == clock.clock_identity
        ]
        if announce_states:
            announce_count = sum(s.count for _, s in announce_states)
            interval_checks = sum(s.interval_checks for _, s in announce_states)
            timing_errors = [e for _, s in announce_states for e in s.timing_errors]
            proto_errors = [e for _, s in announce_states for e in s.protocol_errors]
            detail = f"{_counted(announce_count, 'message')}"
            if interval_checks:
                detail += f", {_counted(interval_checks, 'interval check')}"
            if proto_errors or timing_errors:
                err_count = len(proto_errors) + len(timing_errors)
                lines.append(
                    pal.red(
                        f"  Announce: FAILED "
                        f"({_counted(err_count, 'error')}; {detail})"
                    )
                )
                for err in proto_errors[:5]:
                    lines.append(pal.dim("    " + err))
                lines.extend(_timing_error_lines(timing_errors, pal))
            else:
                lines.append(pal.green(f"  Announce: OK ({detail})"))

        lines.append("")

    return "\n".join(line.rstrip() for line in lines).rstrip()


def format_results(stats: PtpStats, palette: Optional[Palette] = None) -> str:
    """Render the end-of-capture pass/fail checklist."""

    from .results import FAIL, INFO, PASS, SKIP, build_report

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
            elif check.status == INFO:
                status = pal.cyan(INFO)
            else:
                status = pal.dim(SKIP)
            line = (
                f"  {status}  {check.name:<{name_width}}"
                f"  {check.detail}"
            )
            lines.append(line.rstrip())
            for error in check.errors:
                if check.status == FAIL:
                    lines.append(pal.red(f"        {error}"))
                else:
                    lines.append(pal.dim(f"        {error}"))

    return "\n".join(lines)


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


def _sync_offset_stats(offsets: List[object]) -> Dict[str, Any]:
    values = [m.offset_ns for m in offsets if m.offset_ns is not None]
    return {
        "count": len(offsets),
        "mean_offset_ns": round(sum(values) / len(values), 3) if values else None,
        "last_offset_ns": round(values[-1], 3) if values else None,
        "path_delay_used": sum(1 for m in offsets if m.path_delay_used),
    }


def _sync_offset_dict(measurement) -> Dict[str, Any]:
    return {
        "domain": measurement.domain,
        "master_clock_identity": format_clock_identity(
            measurement.clock_identity
        ),
        "master_port_number": measurement.port_number,
        "sequence_id": measurement.sequence_id,
        "sync_timestamp_ns": measurement.sync_timestamp_ns,
        "origin_timestamp_ns": measurement.origin_timestamp_ns,
        "correction_ns": round(measurement.correction_ns, 3),
        "raw_offset_ns": round(measurement.raw_offset_ns, 3),
        "path_delay_ns": (
            round(measurement.path_delay_ns, 3)
            if measurement.path_delay_ns is not None
            else None
        ),
        "offset_ns": (
            round(measurement.offset_ns, 3)
            if measurement.offset_ns is not None
            else None
        ),
    }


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


def _pdelay_measurement_stats(measurements: List[object]) -> Dict[str, Any]:
    delays = [
        m.propagation_delay_ns
        for m in measurements
        if m.propagation_delay_ns is not None
    ]
    ratios = [
        m.neighbor_rate_ratio
        for m in measurements
        if m.neighbor_rate_ratio is not None
    ]
    return {
        "count": len(measurements),
        "mean_propagation_delay_ns": (
            round(sum(delays) / len(delays), 3) if delays else None
        ),
        "last_propagation_delay_ns": round(delays[-1], 3) if delays else None,
        "mean_rate_ratio": (round(sum(ratios) / len(ratios), 12) if ratios else None),
        "last_rate_ratio": round(ratios[-1], 12) if ratios else None,
    }


def _pdelay_measurement_dict(measurement) -> Dict[str, Any]:
    return {
        "domain": measurement.domain,
        "requester_clock_identity": format_clock_identity(
            measurement.requester_clock_identity
        ),
        "requester_port_number": measurement.requester_port_number,
        "responder_clock_identity": format_clock_identity(
            measurement.responder_clock_identity
        ),
        "responder_port_number": measurement.responder_port_number,
        "sequence_id": measurement.sequence_id,
        "two_step": measurement.two_step,
        "propagation_delay_ns": (
            round(measurement.propagation_delay_ns, 3)
            if measurement.propagation_delay_ns is not None
            else None
        ),
        "neighbor_rate_ratio": (
            round(measurement.neighbor_rate_ratio, 12)
            if measurement.neighbor_rate_ratio is not None
            else None
        ),
        "t1_ns": measurement.t1_ns,
        "t2_ns": measurement.t2_ns,
        "t3_ns": measurement.t3_ns,
        "t4_ns": measurement.t4_ns,
        "round_trip_ns": measurement.round_trip_ns,
        "turnaround_ns": measurement.turnaround_ns,
        "one_step_turnaround_ns": (
            round(measurement.one_step_turnaround_ns, 3)
            if measurement.one_step_turnaround_ns is not None
            else None
        ),
    }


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


def _sequence_error_dict(error: SequenceError) -> Dict[str, Any]:
    return {
        "kind": error.kind,
        "message_type": error.message_type,
        "name": message_type_name(error.message_type),
        "expected": error.expected,
        "actual": error.actual,
        "timestamp": round(error.timestamp, 6),
        "source_clock_identity": (
            format_clock_identity(error.source_clock_identity)
            if error.source_clock_identity is not None
            else None
        ),
        "source_port_number": error.source_port_number,
    }


def _timing_error_dict(error: TimingError) -> Dict[str, Any]:
    return {
        "kind": error.kind,
        "message_type": error.message_type,
        "name": message_type_name(error.message_type),
        "sequence_id": error.sequence_id,
        "expected_seconds": error.expected,
        "actual_seconds": error.actual,
        "tolerance": error.tolerance,
        "timestamp": round(error.timestamp, 6),
        "source_clock_identity": (
            format_clock_identity(error.source_clock_identity)
            if error.source_clock_identity is not None
            else None
        ),
        "source_port_number": error.source_port_number,
    }


def _protocol_error_dict(error: ProtocolError) -> Dict[str, Any]:
    return {
        "kind": error.kind,
        "message_type": error.message_type,
        "name": message_type_name(error.message_type),
        "sequence_id": error.sequence_id,
        "detail": error.detail,
        "timestamp": round(error.timestamp, 6),
        "source_clock_identity": (
            format_clock_identity(error.source_clock_identity)
            if error.source_clock_identity is not None
            else None
        ),
        "source_port_number": error.source_port_number,
    }


def _results_as_dict(stats: PtpStats) -> Dict[str, Any]:
    from .results import build_report

    return build_report(stats).as_dict()


def stats_as_dict(
    stats: PtpStats,
    *,
    source: Dict[str, Any],
    libpcap: str,
    domains_filter: Optional[List[int]] = None,
    elapsed: Optional[float] = None,
) -> Dict[str, Any]:
    """Build the machine readable representation used by ``--json``."""

    message_types = stats.message_types()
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

        pdelay = stats.pdelay.get(clock.clock_identity)
        if pdelay is not None:
            entry["pdelay_sequence"] = {
                "requests": pdelay.requests,
                "responses": pdelay.responses,
                "follow_ups": pdelay.followups,
                "errors": [
                    _sequence_error_dict(error) for error in pdelay.errors
                ],
            }

        measurements = stats.pdelay_measurements_for(clock.clock_identity)
        if measurements:
            entry["pdelay_measurements"] = {
                **_pdelay_measurement_stats(measurements),
                "exchanges": [
                    _pdelay_measurement_dict(m) for m in measurements
                ],
            }

        sync_state = stats.sync.get(clock.clock_identity)
        if sync_state is not None:
            entry["sync_sequence"] = {
                "syncs": sync_state.syncs,
                "follow_ups": sync_state.followups,
                "errors": [
                    _sequence_error_dict(error)
                    for error in sync_state.errors
                ],
            }
            if (
                sync_state.interval_checks
                or sync_state.two_step_syncs
                or sync_state.timing_errors
            ):
                sync_wire_errors = [
                    error
                    for error in sync_state.timing_errors
                    if error.kind != "sync_follow_up_origin"
                ]
                entry["sync_timing"] = {
                    "intervals": sync_state.interval_checks,
                    "interval_target": stats.sync_interval,
                    "two_step_syncs": sync_state.two_step_syncs,
                    "two_step_follow_ups": sync_state.two_step_followups,
                    "errors": [
                        _timing_error_dict(error)
                        for error in sync_wire_errors
                    ],
                }

            sync_origin_errors = [
                error
                for error in sync_state.timing_errors
                if error.kind == "sync_follow_up_origin"
            ]
            if (
                sync_state.origin_interval_checks
                or sync_origin_errors
            ):
                entry["sync_follow_up_time"] = {
                    "intervals": sync_state.origin_interval_checks,
                    "interval_target": stats.sync_interval,
                    "errors": [
                        _timing_error_dict(error)
                        for error in sync_origin_errors
                    ],
                }

            if sync_state.protocol_errors:
                entry["sync_protocol"] = {
                    "errors": [
                        _protocol_error_dict(error)
                        for error in sync_state.protocol_errors
                    ],
                }

        offsets = stats.sync_offsets_for(clock.clock_identity)
        if offsets:
            entry["sync_offset"] = {
                **_sync_offset_stats(offsets),
                "exchanges": [_sync_offset_dict(m) for m in offsets],
            }

        pdelay_two_step = stats.pdelay_two_step.get(
            clock.clock_identity
        )
        pdelay_timestamps = stats.pdelay_timestamps.get(
            clock.clock_identity
        )
        pdelay_timing_errors: List[TimingError] = []
        if pdelay is not None:
            pdelay_timing_errors.extend(pdelay.timing_errors)
        if pdelay_two_step is not None:
            pdelay_timing_errors.extend(pdelay_two_step.errors)

        pdelay_interval_checks = (
            pdelay.interval_checks if pdelay is not None else 0
        )
        pdelay_two_step_responses = (
            pdelay_two_step.responses
            if pdelay_two_step is not None
            else 0
        )
        pdelay_two_step_followups = (
            pdelay_two_step.followups
            if pdelay_two_step is not None
            else 0
        )
        if (
            pdelay_interval_checks
            or pdelay_two_step_responses
            or pdelay_timing_errors
        ):
            entry["pdelay_timing"] = {
                "intervals": pdelay_interval_checks,
                "interval_target": stats.pdelay_interval,
                "two_step_responses": pdelay_two_step_responses,
                "two_step_follow_ups": pdelay_two_step_followups,
                "errors": [
                    _timing_error_dict(error)
                    for error in pdelay_timing_errors
                ],
            }

        if pdelay_timestamps is not None:
            receipt_errors = [
                error
                for error in pdelay_timestamps.errors
                if error.kind == "pdelay_request_receipt"
            ]
            origin_errors = [
                error
                for error in pdelay_timestamps.errors
                if error.kind == "pdelay_response_origin"
            ]
            if (
                pdelay_timestamps.request_receipt_checks
                or receipt_errors
            ):
                entry["pdelay_request_receipt_time"] = {
                    "intervals": pdelay_timestamps.request_receipt_checks,
                    "interval_target": stats.pdelay_interval,
                    "errors": [
                        _timing_error_dict(error)
                        for error in receipt_errors
                    ],
                }
            if (
                pdelay_timestamps.response_origin_checks
                or origin_errors
            ):
                entry["pdelay_response_origin_time"] = {
                    "intervals": pdelay_timestamps.response_origin_checks,
                    "interval_target": stats.pdelay_interval,
                    "errors": [
                        _timing_error_dict(error)
                        for error in origin_errors
                    ],
                }

        if pdelay is not None and pdelay.protocol_errors:
            entry["pdelay_protocol"] = {
                "errors": [
                    _protocol_error_dict(error)
                    for error in pdelay.protocol_errors
                ],
            }

        header_state = stats.header_fields.get(clock.clock_identity)
        if header_state is not None:
            entry["header_fields"] = {
                "major_sdo_id": header_state.major_sdo_id,
                "minor_version_ptp": header_state.minor_version_ptp,
                "domain_number": header_state.domain_number,
                "version_ptp": header_state.version_ptp,
                "messages": header_state.messages,
                "consistent": not header_state.mismatches,
                "mismatches": [
                    {
                        "field": mismatch.field,
                        "expected": mismatch.expected,
                        "actual": mismatch.actual,
                        "timestamp": round(mismatch.timestamp, 6),
                        "sequence_id": mismatch.sequence_id,
                        "message_type": mismatch.message_type,
                        "name": message_type_name(
                            mismatch.message_type
                        ),
                    }
                    for mismatch in header_state.mismatches
                ],
            }

        announce_states = [
            (key, state)
            for key, state in stats.announce.items()
            if key[1] == clock.clock_identity
        ]
        if announce_states:
            entry["announce"] = {
                "tx": clock.tx.get(11, 0),
                "rx": stats.rx_count(clock, 11),
                "messages": sum(s.count for _, s in announce_states),
                "interval_checks": sum(s.interval_checks for _, s in announce_states),
                "timing_errors": [
                    _timing_error_dict(e)
                    for _, s in announce_states
                    for e in s.timing_errors
                ],
                "protocol_errors": [
                    err for _, s in announce_states for err in s.protocol_errors
                ],
                "ports": [
                    {
                        "domain": key[0],
                        "port": key[2],
                        "messages": s.count,
                        "last_log_message_interval": s.last_log_interval,
                        "grandmaster_identity": (
                            format_clock_identity(s.last_gm_identity)
                            if s.last_gm_identity is not None
                            else None
                        ),
                        "steps_removed": s.last_steps_removed,
                        "time_source": s.last_time_source,
                    }
                    for key, s in sorted(announce_states)
                ],
            }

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
            "two_step_syncs": stats.sync_two_step_count,
            "two_step_follow_ups": stats.sync_two_step_followup_count,
            "errors": stats.sync_timing_error_count,
        },
        "sync_follow_up_time": {
            "intervals": stats.sync_origin_interval_count,
            "interval_target": stats.sync_interval,
            "errors": stats.sync_origin_error_count,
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
        "results": _results_as_dict(stats),
        "pdelay_timing": {
            "intervals": stats.pdelay_interval_count,
            "interval_target": stats.pdelay_interval,
            "two_step_responses": stats.pdelay_two_step_count,
            "two_step_follow_ups": stats.pdelay_two_step_followup_count,
            "errors": stats.pdelay_timing_error_count,
        },
        "pdelay_request_receipt_time": {
            "intervals": stats.pdelay_request_receipt_interval_count,
            "interval_target": stats.pdelay_interval,
            "errors": stats.pdelay_request_receipt_error_count,
        },
        "pdelay_response_origin_time": {
            "intervals": stats.pdelay_response_origin_interval_count,
            "interval_target": stats.pdelay_interval,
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
