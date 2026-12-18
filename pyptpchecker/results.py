"""Structured pass/fail report for a completed capture analysis.

The per-clock table renderer is optimised for live monitoring; this module
builds a compact checklist that answers one question at the end of a capture:
which criteria passed, which failed, and which were not exercised.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .model import (
    format_clock_identity,
    message_type_name,
)

PASS = "PASS"
FAIL = "FAIL"
WARN = "WARN"
SKIP = "SKIP"
INFO = "INFO"


@dataclass
class CheckResult:
    name: str
    status: str
    detail: str = ""
    errors: List[str] = field(default_factory=list)
    # Structured payload used by JSON and by the table renderer.
    json_key: Optional[str] = None
    json_data: Dict[str, object] = field(default_factory=dict)
    table_label: Optional[str] = None
    table_visible: bool = True
    table_status: Optional[str] = None


@dataclass
class ResultGroup:
    title: str
    checks: List[CheckResult] = field(default_factory=list)


@dataclass
class ClockReport:
    clock_identity: bytes
    checks: List[CheckResult] = field(default_factory=list)

    def check(self, name: str) -> Optional[CheckResult]:
        return next((c for c in self.checks if c.name == name), None)


@dataclass
class ResultReport:
    verdict: str
    passed: int
    failed: int
    skipped: int
    warnings: int = 0
    groups: List[ResultGroup] = field(default_factory=list)
    clocks: List[ClockReport] = field(default_factory=list)

    def clock_report(self, clock_identity: bytes) -> Optional[ClockReport]:
        return next(
            (
                report
                for report in self.clocks
                if report.clock_identity == clock_identity
            ),
            None,
        )

    def as_dict(self) -> dict:
        return {
            "verdict": self.verdict.lower(),
            "passed": self.passed,
            "failed": self.failed,
            "skipped": self.skipped,
            "warnings": self.warnings,
            "checks": [
                {
                    "group": group.title,
                    "name": check.name,
                    "status": check.status.lower(),
                    "detail": check.detail,
                    "errors": list(check.errors),
                }
                for group in self.groups
                for check in group.checks
            ],
        }


def _plural(count: int, singular: str, plural: str = "") -> str:
    noun = singular if count == 1 else (plural or singular + "s")
    return f"{count:,} {noun}"


def _status(activity: int, errors: int) -> str:
    if errors:
        return FAIL
    return PASS if activity else SKIP


def _warn_status(activity: int, warnings: int) -> str:
    if warnings:
        return WARN
    return PASS if activity else SKIP


def _header_detail(clocks: int, errors: int, bad_clocks: int) -> str:
    if not errors:
        return f"{_plural(clocks, 'clock identity', 'clock identities')} consistent"
    return (
        f"{_plural(errors, 'inconsistency', 'inconsistencies')} in "
        f"{_plural(bad_clocks, 'clock identity', 'clock identities')}"
    )


def _describe(errors: List[object]) -> List[str]:
    """All error descriptions; the text renderer decides how many to show."""

    lines = []
    for error in errors:
        describe = getattr(error, "describe", None)
        if callable(describe):
            lines.append(describe())
        else:
            lines.append(str(error))
    return lines


def _interval_text(
    targets: List[Tuple[float, str, Optional[int]]],
) -> str:
    parts: List[str] = []
    seen = set()
    for seconds, source, log_interval in sorted(targets):
        key = (round(seconds, 12), source, log_interval)
        if key in seen:
            continue
        seen.add(key)
        text = f"~{seconds:g} s"
        if source == "logMessageInterval" and log_interval is not None:
            text += f" (logMessageInterval {log_interval})"
        else:
            text += " (configured fallback)"
        parts.append(text)
    return ", ".join(parts) if parts else "unavailable"


def _interval_detail(
    checks: int, targets: List[Tuple[float, str, Optional[int]]]
) -> str:
    if not checks:
        return "no intervals seen"
    return f"{_plural(checks, 'interval')} at {_interval_text(targets)}"


def _sync_interval_targets(stats, origin: bool = False):
    targets = []
    for state in stats.sync_by_domain.values():
        mapping = (
            state.origin_interval_by_port
            if origin
            else state.interval_by_port
        )
        sources = (
            state.origin_interval_source_by_port
            if origin
            else state.interval_source_by_port
        )
        logs = (
            state.origin_interval_log_by_port
            if origin
            else state.interval_log_by_port
        )
        for port, seconds in mapping.items():
            targets.append(
                (seconds, sources.get(port, "config"), logs.get(port))
            )
    return targets


def _pdelay_interval_targets(stats):
    targets = []
    for state in stats.pdelay_by_domain.values():
        for port, seconds in state.interval_by_port.items():
            targets.append(
                (
                    seconds,
                    state.interval_source_by_port.get(port, "config"),
                    state.interval_log_by_port.get(port),
                )
            )
    return targets


def _pdelay_timestamp_targets(stats):
    targets = []
    for state in stats.pdelay_analyzer.timestamps.values():
        for port, seconds in state.interval_by_port.items():
            targets.append(
                (
                    seconds,
                    state.interval_source_by_port.get(port, "config"),
                    state.interval_log_by_port.get(port),
                )
            )
    return targets


def _pdelay_warnings(stats) -> List[str]:
    warnings: List[str] = []
    max_delay = stats.config.max_path_delay_ns
    ratio_min = stats.config.rate_ratio_min
    ratio_max = stats.config.rate_ratio_max
    for m in stats.pdelay_measurements:
        delay = m.propagation_delay_ns
        if delay is not None:
            if delay < 0:
                warnings.append(
                    f"Pdelay seq {m.sequence_id} dom {m.domain}: "
                    f"negative path delay {delay:.1f} ns"
                )
            elif delay > max_delay:
                warnings.append(
                    f"Pdelay seq {m.sequence_id} dom {m.domain}: "
                    f"path delay {delay:.1f} ns exceeds "
                    f"{max_delay / 1_000_000.0:g} ms"
                )
        raw_ratio = getattr(m, "rate_ratio_raw", None)
        if raw_ratio is not None and not (
            ratio_min <= raw_ratio <= ratio_max
        ):
            warnings.append(
                f"Pdelay seq {m.sequence_id} dom {m.domain}: "
                f"implausible rate ratio {raw_ratio:.6f} ignored"
            )
    return warnings


def _offset_warnings(stats) -> List[str]:
    warnings: List[str] = []
    limit = stats.config.max_offset_step_ns
    offsets = sorted(
        stats.sync_offsets, key=lambda m: m.sync_timestamp_ns
    )
    previous: Dict[Tuple[int, bytes, int], Optional[float]] = {}
    for m in offsets:
        key = (m.domain, m.clock_identity, m.port_number)
        value = m.offset_ns
        if value is not None and key in previous:
            earlier = previous[key]
            if earlier is not None and abs(value - earlier) > limit:
                warnings.append(
                    f"{format_clock_identity(m.clock_identity)} "
                    f"port {m.port_number} seq {m.sequence_id}: "
                    f"slave-master offset jumped by "
                    f"{value - earlier:.1f} ns"
                )
        previous[key] = value
    return warnings


def _sequence_error_dict(error) -> dict:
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


def _timing_error_dict(error) -> dict:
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


def _protocol_error_dict(error) -> dict:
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


def _pdelay_measurement_stats(measurements) -> dict:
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
        "mean_rate_ratio": (
            round(sum(ratios) / len(ratios), 12) if ratios else None
        ),
        "last_rate_ratio": round(ratios[-1], 12) if ratios else None,
    }


def _pdelay_measurement_dict(measurement) -> dict:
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
        "rate_ratio_raw": (
            round(measurement.rate_ratio_raw, 12)
            if measurement.rate_ratio_raw is not None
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


def _sync_offset_stats(offsets) -> dict:
    values = [m.offset_ns for m in offsets if m.offset_ns is not None]
    return {
        "count": len(offsets),
        "mean_offset_ns": round(sum(values) / len(values), 3) if values else None,
        "last_offset_ns": round(values[-1], 3) if values else None,
        "path_delay_used": sum(1 for m in offsets if m.path_delay_used),
    }


def _sync_offset_dict(measurement) -> dict:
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


def _pdelay_measurement_detail(measurements) -> str:
    summary = _pdelay_measurement_stats(measurements)
    parts = [_plural(summary["count"], "exchange")]
    if summary["last_propagation_delay_ns"] is not None:
        parts.append(
            f"last delay {summary['last_propagation_delay_ns']:.1f} ns"
        )
    if summary["mean_propagation_delay_ns"] is not None:
        parts.append(
            f"mean delay {summary['mean_propagation_delay_ns']:.1f} ns"
        )
    if summary["last_rate_ratio"] is not None:
        parts.append(f"rate ratio {summary['last_rate_ratio']:.9f}")
    return ", ".join(parts)


def _sync_offset_detail(offsets) -> str:
    summary = _sync_offset_stats(offsets)
    parts = [_plural(summary["count"], "exchange")]
    if summary["last_offset_ns"] is not None:
        parts.append(f"last {summary['last_offset_ns']:.1f} ns")
    if summary["mean_offset_ns"] is not None:
        parts.append(f"mean {summary['mean_offset_ns']:.1f} ns")
    if summary["path_delay_used"]:
        parts.append(f"{summary['path_delay_used']} path-delay corrected")
    else:
        parts.append("path delay unknown")
    return ", ".join(parts)


def _sync_targets_for_state(state, origin: bool = False):
    mapping = (
        state.origin_interval_by_port if origin else state.interval_by_port
    )
    sources = (
        state.origin_interval_source_by_port
        if origin
        else state.interval_source_by_port
    )
    logs = (
        state.origin_interval_log_by_port
        if origin
        else state.interval_log_by_port
    )
    return [
        {
            "port": port,
            "seconds": seconds,
            "source": sources.get(port, "config"),
            "log_message_interval": logs.get(port),
        }
        for port, seconds in mapping.items()
    ]


def _pdelay_targets_for_state(state):
    return [
        {
            "port": port,
            "seconds": seconds,
            "source": state.interval_source_by_port.get(port, "config"),
            "log_message_interval": state.interval_log_by_port.get(port),
        }
        for port, seconds in state.interval_by_port.items()
    ]


def _interval_text_from_targets(targets) -> str:
    return _interval_text(
        [
            (
                target["seconds"],
                target["source"],
                target.get("log_message_interval"),
            )
            for target in targets
        ]
    )


def build_clock_reports(stats) -> List[ClockReport]:
    """Build the per-clock CheckResults shared by the table and JSON."""

    reports: List[ClockReport] = []
    for clock in stats.clocks.values():
        identity = clock.clock_identity
        checks: List[CheckResult] = []

        header_state = stats.header_fields.get(identity)
        if header_state is not None:
            baseline = (
                f"majorSdoId {header_state.major_sdo_id}, "
                f"versionPTP {header_state.version_ptp}, "
                f"minorVersionPtp {header_state.minor_version_ptp}, "
                f"domainNumber {header_state.domain_number}"
            )
            checks.append(
                CheckResult(
                    name="header fields",
                    status=FAIL if header_state.mismatches else PASS,
                    detail=baseline,
                    errors=[
                        mismatch.describe()
                        for mismatch in header_state.mismatches
                    ],
                    json_key="header_fields",
                    json_data={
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
                    },
                    table_label="Header fields",
                )
            )

        sanity_states = [
            state
            for (domain, sanity_clock), state in stats.message_sanity.items()
            if sanity_clock == identity
        ]
        sanity_messages = sum(state.messages for state in sanity_states)
        length_errors = [
            error
            for state in sanity_states
            for error in state.length_errors
        ]
        correction_errors = [
            error
            for state in sanity_states
            for error in state.correction_errors
        ]
        identity_warnings = [
            warning
            for state in sanity_states
            for warning in state.identity_warnings
        ]
        if sanity_states:
            structure_errors = length_errors + correction_errors
            structure_status = (
                FAIL
                if structure_errors
                else (WARN if identity_warnings else PASS)
            )
            structure_detail = _plural(sanity_messages, "message")
            if structure_errors:
                structure_detail = (
                    f"{_plural(len(length_errors), 'length error')}, "
                    f"{_plural(len(correction_errors), 'correctionField error')}"
                )
            checks.append(
                CheckResult(
                    name="message structure",
                    status=structure_status,
                    detail=structure_detail,
                    errors=_describe(structure_errors)
                    + _describe(identity_warnings),
                    json_key="message_sanity",
                    json_data={
                        "messages": sanity_messages,
                        "length_errors": [
                            _protocol_error_dict(error)
                            for error in length_errors
                        ],
                        "correction_errors": [
                            _protocol_error_dict(error)
                            for error in correction_errors
                        ],
                        "identity_warnings": [
                            _protocol_error_dict(warning)
                            for warning in identity_warnings
                        ],
                    },
                    table_label="Message structure",
                    table_visible=bool(structure_errors or identity_warnings),
                )
            )

        sync_state = stats.sync.get(identity)
        if sync_state is not None:
            sync_errors = list(sync_state.errors)
            sync_detail = (
                f"{sync_state.syncs} Sync, "
                f"{sync_state.followups} Follow_Up"
            )
            if not sync_state.followups and not sync_errors:
                sync_detail += "; no Follow_Up seen"
            checks.append(
                CheckResult(
                    name="sync sequence",
                    status=FAIL if sync_errors else PASS,
                    detail=sync_detail,
                    errors=_describe(sync_errors),
                    json_key="sync_sequence",
                    json_data={
                        "syncs": sync_state.syncs,
                        "follow_ups": sync_state.followups,
                        "errors": [
                            _sequence_error_dict(error)
                            for error in sync_errors
                        ],
                    },
                    table_label="Sync sequence",
                )
            )

            wire_errors = [
                error
                for error in sync_state.timing_errors
                if error.kind != "sync_follow_up_origin"
            ]
            if (
                sync_state.interval_checks
                or sync_state.two_step_syncs
                or wire_errors
            ):
                timing_parts = []
                if sync_state.interval_checks:
                    sync_targets = _sync_targets_for_state(sync_state)
                    timing_parts.append(
                        f"{_plural(sync_state.interval_checks, 'interval')} "
                        f"at {_interval_text_from_targets(sync_targets)}"
                    )
                if sync_state.two_step_syncs:
                    timing_parts.append(
                        f"{sync_state.two_step_syncs} two-step Sync, "
                        f"{sync_state.two_step_followups} Follow_Up"
                    )
                checks.append(
                    CheckResult(
                        name="sync timing",
                        status=FAIL if wire_errors else PASS,
                        detail=", ".join(timing_parts),
                        errors=_describe(wire_errors),
                        json_key="sync_timing",
                        json_data={
                            "intervals": sync_state.interval_checks,
                            "interval_target": stats.sync_interval,
                            "interval_targets": _sync_targets_for_state(
                                sync_state
                            ),
                            "two_step_syncs": sync_state.two_step_syncs,
                            "two_step_follow_ups": (
                                sync_state.two_step_followups
                            ),
                            "errors": [
                                _timing_error_dict(error)
                                for error in wire_errors
                            ],
                        },
                        table_label="Sync timing",
                    )
                )

            origin_errors = [
                error
                for error in sync_state.timing_errors
                if error.kind == "sync_follow_up_origin"
            ]
            if sync_state.origin_interval_checks or origin_errors:
                origin_targets = _sync_targets_for_state(
                    sync_state, origin=True
                )
                checks.append(
                    CheckResult(
                        name="sync follow-up time",
                        status=FAIL if origin_errors else PASS,
                        detail=(
                            f"{_plural(sync_state.origin_interval_checks, 'interval')} "
                            f"at {_interval_text_from_targets(origin_targets)}"
                        ),
                        errors=_describe(origin_errors),
                        json_key="sync_follow_up_time",
                        json_data={
                            "intervals": sync_state.origin_interval_checks,
                            "interval_target": stats.sync_interval,
                            "interval_targets": _sync_targets_for_state(
                                sync_state, origin=True
                            ),
                            "errors": [
                                _timing_error_dict(error)
                                for error in origin_errors
                            ],
                        },
                        table_label="Sync Follow_Up time",
                    )
                )

            if sync_state.protocol_errors or sync_state.protocol_warnings:
                checks.append(
                    CheckResult(
                        name="sync protocol",
                        status=(
                            FAIL
                            if sync_state.protocol_errors
                            else WARN
                        ),
                        detail=(
                            _plural(
                                len(sync_state.protocol_errors), "violation"
                            )
                            if sync_state.protocol_errors
                            else _plural(
                                len(sync_state.protocol_warnings), "warning"
                            )
                        ),
                        errors=_describe(sync_state.protocol_errors),
                        json_key="sync_protocol",
                        json_data={
                            "errors": [
                                _protocol_error_dict(error)
                                for error in sync_state.protocol_errors
                            ],
                            **(
                                {
                                    "warnings": [
                                        _protocol_error_dict(warning)
                                        for warning in sync_state.protocol_warnings
                                    ]
                                }
                                if sync_state.protocol_warnings
                                else {}
                            ),
                        },
                        table_label="Sync protocol",
                        table_visible=bool(
                            sync_state.protocol_errors
                        ),
                    )
                )

        offsets = stats.sync_offsets_for(identity)
        if offsets:
            checks.append(
                CheckResult(
                    name="sync offset",
                    status=INFO,
                    detail=_sync_offset_detail(offsets),
                    json_key="sync_offset",
                    json_data={
                        **_sync_offset_stats(offsets),
                        "exchanges": [
                            _sync_offset_dict(m) for m in offsets
                        ],
                    },
                    table_label="Sync offset",
                )
            )

        pdelay = stats.pdelay.get(identity)
        if pdelay is not None:
            pdelay_errors = list(pdelay.errors)
            pdelay_detail = (
                f"{_plural(pdelay.requests, 'request')}, "
                f"{_plural(pdelay.responses, 'response')}, "
                f"{_plural(pdelay.followups, 'follow-up')}"
            )
            table_status = None
            if (
                pdelay.requests
                and not pdelay.responses
                and not pdelay.followups
                and not pdelay_errors
            ):
                table_status = SKIP
            checks.append(
                CheckResult(
                    name="pdelay sequence",
                    status=FAIL if pdelay_errors else PASS,
                    detail=pdelay_detail,
                    errors=_describe(pdelay_errors),
                    json_key="pdelay_sequence",
                    json_data={
                        "requests": pdelay.requests,
                        "responses": pdelay.responses,
                        "follow_ups": pdelay.followups,
                        "errors": [
                            _sequence_error_dict(error)
                            for error in pdelay_errors
                        ],
                    },
                    table_label="Pdelay sequence",
                    table_status=table_status,
                )
            )

        two_step = stats.pdelay_two_step.get(identity)
        timestamps = stats.pdelay_timestamps.get(identity)
        pdelay_timing_errors: List[object] = []
        if pdelay is not None:
            pdelay_timing_errors.extend(pdelay.timing_errors)
        if two_step is not None:
            pdelay_timing_errors.extend(two_step.errors)
        pdelay_interval_checks = (
            pdelay.interval_checks if pdelay is not None else 0
        )
        two_step_responses = two_step.responses if two_step else 0
        two_step_followups = two_step.followups if two_step else 0
        if (
            pdelay_interval_checks
            or two_step_responses
            or pdelay_timing_errors
        ):
            timing_parts = []
            if pdelay_interval_checks:
                targets = (
                    _pdelay_targets_for_state(pdelay)
                    if pdelay is not None
                    else []
                )
                timing_parts.append(
                    f"{_plural(pdelay_interval_checks, 'interval')} "
                    f"at {_interval_text_from_targets(targets)}"
                )
            if two_step_responses:
                timing_parts.append(
                    f"{two_step_responses} two-step Pdelay_Resp, "
                    f"{two_step_followups} Follow_Up"
                )
            checks.append(
                CheckResult(
                    name="pdelay timing",
                    status=FAIL if pdelay_timing_errors else PASS,
                    detail=", ".join(timing_parts),
                    errors=_describe(pdelay_timing_errors),
                    json_key="pdelay_timing",
                    json_data={
                        "intervals": pdelay_interval_checks,
                        "interval_target": stats.pdelay_interval,
                        "interval_targets": (
                            _pdelay_targets_for_state(pdelay)
                            if pdelay is not None
                            else []
                        ),
                        "two_step_responses": two_step_responses,
                        "two_step_follow_ups": two_step_followups,
                        "errors": [
                            _timing_error_dict(error)
                            for error in pdelay_timing_errors
                        ],
                    },
                    table_label="Pdelay timing",
                )
            )

        if timestamps is not None:
            receipt_errors = [
                error
                for error in timestamps.errors
                if error.kind == "pdelay_request_receipt"
            ]
            origin_errors = [
                error
                for error in timestamps.errors
                if error.kind == "pdelay_response_origin"
            ]
            timestamp_targets = _pdelay_targets_for_state(timestamps)
            if timestamps.request_receipt_checks or receipt_errors:
                checks.append(
                    CheckResult(
                        name="pdelay requestReceipt",
                        status=FAIL if receipt_errors else PASS,
                        detail=(
                            f"{_plural(timestamps.request_receipt_checks, 'interval')} "
                            f"at {_interval_text_from_targets(timestamp_targets)}"
                        ),
                        errors=_describe(receipt_errors),
                        json_key="pdelay_request_receipt_time",
                        json_data={
                            "intervals": timestamps.request_receipt_checks,
                            "interval_target": stats.pdelay_interval,
                            "interval_targets": _pdelay_targets_for_state(
                                timestamps
                            ),
                            "errors": [
                                _timing_error_dict(error)
                                for error in receipt_errors
                            ],
                        },
                        table_label="Pdelay_Resp requestReceipt",
                    )
                )
            if timestamps.response_origin_checks or origin_errors:
                checks.append(
                    CheckResult(
                        name="pdelay responseOrigin",
                        status=FAIL if origin_errors else PASS,
                        detail=(
                            f"{_plural(timestamps.response_origin_checks, 'interval')} "
                            f"at {_interval_text_from_targets(timestamp_targets)}"
                        ),
                        errors=_describe(origin_errors),
                        json_key="pdelay_response_origin_time",
                        json_data={
                            "intervals": timestamps.response_origin_checks,
                            "interval_target": stats.pdelay_interval,
                            "interval_targets": _pdelay_targets_for_state(
                                timestamps
                            ),
                            "errors": [
                                _timing_error_dict(error)
                                for error in origin_errors
                            ],
                        },
                        table_label="Pdelay_Resp_Follow_Up responseOrigin",
                    )
                )

        if pdelay is not None and pdelay.protocol_errors:
            checks.append(
                CheckResult(
                    name="pdelay protocol",
                    status=FAIL,
                    detail=_plural(len(pdelay.protocol_errors), "violation"),
                    errors=_describe(pdelay.protocol_errors),
                    json_key="pdelay_protocol",
                    json_data={
                        "errors": [
                            _protocol_error_dict(error)
                            for error in pdelay.protocol_errors
                        ],
                    },
                    table_label="Pdelay protocol",
                )
            )

        measurements = stats.pdelay_measurements_for(identity)
        if measurements:
            checks.append(
                CheckResult(
                    name="pdelay measurements",
                    status=INFO,
                    table_status=PASS,
                    detail=_pdelay_measurement_detail(measurements),
                    json_key="pdelay_measurements",
                    json_data={
                        **_pdelay_measurement_stats(measurements),
                        "exchanges": [
                            _pdelay_measurement_dict(m) for m in measurements
                        ],
                    },
                    table_label="Pdelay measurements",
                )
            )

        announce_states = [
            (key, state)
            for key, state in stats.announce.items()
            if key[1] == identity
        ]
        if announce_states:
            announce_interval_errors = [
                error
                for _, state in announce_states
                for error in state.timing_errors
            ]
            announce_protocol_errors = [
                error
                for _, state in announce_states
                for error in state.protocol_errors
            ]
            announce_sequence_warnings = [
                warning
                for _, state in announce_states
                for warning in state.sequence_warnings
            ]
            announce_status = (
                FAIL
                if announce_interval_errors or announce_protocol_errors
                else (WARN if announce_sequence_warnings else PASS)
            )
            announce_messages = sum(s.count for _, s in announce_states)
            announce_intervals = sum(
                s.interval_checks for _, s in announce_states
            )
            announce_detail = (
                f"{_plural(announce_messages, 'message')}, "
                f"{_plural(announce_intervals, 'interval check')}"
            )
            announce_targets = [
                {
                    "port": key[2],
                    "seconds": state.expected_interval,
                    "source": state.interval_source,
                    "log_message_interval": state.interval_log,
                }
                for key, state in announce_states
                if state.expected_interval is not None
            ]
            if announce_targets:
                announce_detail += (
                    f", interval {_interval_text_from_targets(announce_targets)}"
                )
            checks.append(
                CheckResult(
                    name="announce",
                    status=announce_status,
                    detail=announce_detail,
                    errors=_describe(
                        announce_interval_errors + announce_protocol_errors
                    ),
                    json_key="announce",
                    json_data={
                        "tx": clock.tx.get(11, 0),
                        "rx": stats.rx_count(clock, 11),
                        "messages": sum(s.count for _, s in announce_states),
                        "interval_checks": sum(
                            s.interval_checks for _, s in announce_states
                        ),
                        "interval_targets": announce_targets,
                        "timing_errors": [
                            _timing_error_dict(error)
                            for error in announce_interval_errors
                        ],
                        "protocol_errors": announce_protocol_errors,
                        "sequence_warnings": [
                            _protocol_error_dict(warning)
                            for warning in announce_sequence_warnings
                        ],
                        "ports": [
                            {
                                "domain": key[0],
                                "port": key[2],
                                "messages": state.count,
                                "last_log_message_interval": state.last_log_interval,
                                "grandmaster_identity": (
                                    format_clock_identity(state.last_gm_identity)
                                    if state.last_gm_identity is not None
                                    else None
                                ),
                                "steps_removed": state.last_steps_removed,
                                "time_source": state.last_time_source,
                            }
                            for key, state in sorted(announce_states)
                        ],
                    },
                    table_label="Announce",
                )
            )

            clock_warnings = (
                list(sync_state.protocol_warnings)
                if sync_state is not None
                else []
            )
            clock_warnings.extend(identity_warnings)
            clock_warnings.extend(announce_sequence_warnings)
            if clock_warnings:
                checks.append(
                    CheckResult(
                        name="warnings",
                        status=WARN,
                        detail=_plural(len(clock_warnings), "warning"),
                        errors=_describe(clock_warnings),
                        table_label="Warnings",
                    )
                )

        reports.append(ClockReport(clock_identity=identity, checks=checks))
    return reports


def build_report(stats) -> ResultReport:
    """Build the pass/fail report from a finalised :class:`PtpStats`."""

    groups: List[ResultGroup] = []

    # ---- capture --------------------------------------------------------
    capture = ResultGroup("Capture")
    parse_detail = (
        f"{stats.frames:,} frames, {stats.ptp_messages:,} PTP messages, "
        f"{_plural(len(stats.clocks), 'clock identity', 'clock identities')}"
    )
    extras = []
    if stats.non_ptp:
        extras.append(f"{stats.non_ptp:,} non-PTP")
    if stats.malformed:
        extras.append(f"{stats.malformed:,} malformed")
    if stats.unsupported_version:
        extras.append(f"{stats.unsupported_version:,} non-v2")
    if stats.filtered_domain:
        extras.append(f"{stats.filtered_domain:,} filtered by domain")
    if extras:
        parse_detail += " (" + ", ".join(extras) + ")"
    capture.checks.append(
        CheckResult(
            name="frame parsing",
            status=PASS if stats.ptp_messages else SKIP,
            detail=parse_detail,
        )
    )
    groups.append(capture)

    # ---- message structure ---------------------------------------------
    sanity_group = ResultGroup("Message structure")
    sanity_states = list(stats.message_sanity.values())
    sanity_messages = sum(state.messages for state in sanity_states)
    length_errors = [
        error for state in sanity_states for error in state.length_errors
    ]
    sanity_group.checks.append(
        CheckResult(
            name="lengths",
            status=_status(sanity_messages, len(length_errors)),
            detail=(
                f"{_plural(sanity_messages, 'message')} checked "
                f"against IEEE 1588 lengths"
            ),
            errors=_describe(length_errors),
        )
    )
    correction_errors = [
        error
        for state in sanity_states
        for error in state.correction_errors
    ]
    limit_seconds = stats.config.correction_limit_ns / 1_000_000_000.0
    sanity_group.checks.append(
        CheckResult(
            name="correctionField",
            status=_status(sanity_messages, len(correction_errors)),
            detail=(
                f"{_plural(sanity_messages, 'message')} within "
                f"+/-{limit_seconds:g} s"
            ),
            errors=_describe(correction_errors),
        )
    )
    identity_warnings = [
        warning
        for state in sanity_states
        for warning in state.identity_warnings
    ]
    sanity_group.checks.append(
        CheckResult(
            name="source identity/types",
            status=_warn_status(
                sanity_messages, len(identity_warnings)
            ),
            detail=(
                "non-zero source identities, no reserved message types"
                if not identity_warnings
                else _plural(len(identity_warnings), "warning")
            ),
            errors=_describe(identity_warnings),
        )
    )
    groups.append(sanity_group)

    # ---- header fields --------------------------------------------------
    header = ResultGroup("Header fields")
    header_errors = [
        mismatch
        for state in stats.header.states.values()
        for mismatch in state.mismatches
    ]
    header_clocks = len(stats.header.states)
    header.checks.append(
        CheckResult(
            name="consistency",
            status=_status(header_clocks, len(header_errors)),
            detail=_header_detail(
                header_clocks,
                len(header_errors),
                stats.header_inconsistent_clock_count,
            ),
            errors=_describe(header_errors),
        )
    )
    groups.append(header)

    # ---- sync -----------------------------------------------------------
    sync_states = list(stats.sync_by_domain.values())
    sync_group = ResultGroup("Sync / Follow_Up")

    syncs = sum(state.syncs for state in sync_states)
    followups = sum(state.followups for state in sync_states)
    sequence_errors = [
        error for state in sync_states for error in state.errors
    ]
    sync_group.checks.append(
        CheckResult(
            name="sequence",
            status=_status(syncs + followups, len(sequence_errors)),
            detail=f"{syncs:,} Sync, {followups:,} Follow_Up",
            errors=_describe(sequence_errors),
        )
    )

    interval_checks = sum(state.interval_checks for state in sync_states)
    interval_errors = [
        error
        for state in sync_states
        for error in state.timing_errors
        if error.kind == "sync_interval"
    ]
    sync_group.checks.append(
        CheckResult(
            name="interval",
            status=_status(interval_checks, len(interval_errors)),
            detail=_interval_detail(
                interval_checks, _sync_interval_targets(stats)
            ),
            errors=_describe(interval_errors),
        )
    )

    two_step_syncs = sum(state.two_step_syncs for state in sync_states)
    two_step_followups = sum(
        state.two_step_followups for state in sync_states
    )
    follow_up_errors = [
        error
        for state in sync_states
        for error in state.timing_errors
        if error.kind == "sync_follow_up"
    ]
    sync_group.checks.append(
        CheckResult(
            name="two-step Follow_Up",
            status=_status(two_step_syncs, len(follow_up_errors)),
            detail=(
                f"{two_step_syncs:,} two-step Sync, "
                f"{two_step_followups:,} Follow_Up"
            ),
            errors=_describe(follow_up_errors),
        )
    )

    origin_checks = sum(
        state.origin_interval_checks for state in sync_states
    )
    origin_errors = [
        error
        for state in sync_states
        for error in state.timing_errors
        if error.kind == "sync_follow_up_origin"
    ]
    sync_group.checks.append(
        CheckResult(
            name="Follow_Up origin interval",
            status=_status(origin_checks, len(origin_errors)),
            detail=_interval_detail(
                origin_checks,
                _sync_interval_targets(stats, origin=True),
            ),
            errors=_describe(origin_errors),
        )
    )

    sync_protocol_errors = [
        error for state in sync_states for error in state.protocol_errors
    ]
    sync_group.checks.append(
        CheckResult(
            name="protocol",
            status=_status(
                syncs + followups, len(sync_protocol_errors)
            ),
            detail=(
                "no protocol violations"
                if not sync_protocol_errors
                else _plural(len(sync_protocol_errors), "violation")
            ),
            errors=_describe(sync_protocol_errors),
        )
    )
    sync_warnings = [
        warning
        for state in sync_states
        for warning in state.protocol_warnings
    ]
    sync_group.checks.append(
        CheckResult(
            name="flag/timestamp",
            status=_warn_status(syncs + followups, len(sync_warnings)),
            detail=(
                "one/two-step flags and origin timestamps consistent"
                if not sync_warnings
                else _plural(len(sync_warnings), "warning")
            ),
            errors=_describe(sync_warnings),
        )
    )
    groups.append(sync_group)

    # ---- pdelay ---------------------------------------------------------
    pdelay_states = list(stats.pdelay_by_domain.values())
    two_step_states = list(stats.pdelay_analyzer.two_step.values())
    timestamp_states = list(stats.pdelay_analyzer.timestamps.values())
    pdelay_group = ResultGroup("Peer delay")

    requests = sum(state.requests for state in pdelay_states)
    responses = sum(state.responses for state in pdelay_states)
    pdelay_followups = sum(state.followups for state in pdelay_states)
    pdelay_sequence_errors = [
        error for state in pdelay_states for error in state.errors
    ]
    pdelay_group.checks.append(
        CheckResult(
            name="sequence",
            status=_status(
                requests + responses, len(pdelay_sequence_errors)
            ),
            detail=(
                f"{_plural(requests, 'request')}, "
                f"{_plural(responses, 'response')}, "
                f"{_plural(pdelay_followups, 'follow-up')}"
            ),
            errors=_describe(pdelay_sequence_errors),
        )
    )

    pdelay_interval_checks = sum(
        state.interval_checks for state in pdelay_states
    )
    pdelay_interval_errors = [
        error for state in pdelay_states for error in state.timing_errors
    ]
    pdelay_group.checks.append(
        CheckResult(
            name="interval",
            status=_status(
                pdelay_interval_checks, len(pdelay_interval_errors)
            ),
            detail=_interval_detail(
                pdelay_interval_checks,
                _pdelay_interval_targets(stats),
            ),
            errors=_describe(pdelay_interval_errors),
        )
    )

    two_step_responses = sum(state.responses for state in two_step_states)
    two_step_followups = sum(state.followups for state in two_step_states)
    pdelay_follow_up_errors = [
        error for state in two_step_states for error in state.errors
    ]
    pdelay_group.checks.append(
        CheckResult(
            name="two-step Follow_Up",
            status=_status(
                two_step_responses, len(pdelay_follow_up_errors)
            ),
            detail=(
                f"{two_step_responses:,} two-step responses, "
                f"{two_step_followups:,} follow-ups"
            ),
            errors=_describe(pdelay_follow_up_errors),
        )
    )

    receipt_checks = sum(
        state.request_receipt_checks for state in timestamp_states
    )
    receipt_errors = [
        error
        for state in timestamp_states
        for error in state.errors
        if error.kind == "pdelay_request_receipt"
    ]
    pdelay_group.checks.append(
        CheckResult(
            name="requestReceipt interval",
            status=_status(receipt_checks, len(receipt_errors)),
            detail=_interval_detail(
                receipt_checks, _pdelay_timestamp_targets(stats)
            ),
            errors=_describe(receipt_errors),
        )
    )

    response_checks = sum(
        state.response_origin_checks for state in timestamp_states
    )
    response_errors = [
        error
        for state in timestamp_states
        for error in state.errors
        if error.kind == "pdelay_response_origin"
    ]
    pdelay_group.checks.append(
        CheckResult(
            name="responseOrigin interval",
            status=_status(response_checks, len(response_errors)),
            detail=_interval_detail(
                response_checks, _pdelay_timestamp_targets(stats)
            ),
            errors=_describe(response_errors),
        )
    )

    pdelay_protocol_errors = [
        error for state in pdelay_states for error in state.protocol_errors
    ]
    pdelay_group.checks.append(
        CheckResult(
            name="protocol",
            status=_status(
                requests + responses, len(pdelay_protocol_errors)
            ),
            detail=(
                "no protocol violations"
                if not pdelay_protocol_errors
                else _plural(len(pdelay_protocol_errors), "violation")
            ),
            errors=_describe(pdelay_protocol_errors),
        )
    )
    groups.append(pdelay_group)

    # ---- announce -------------------------------------------------------
    announce_states = list(stats.announce.values())
    announce_group = ResultGroup("Announce")
    announce_messages = sum(state.count for state in announce_states)
    announce_intervals = sum(
        state.interval_checks for state in announce_states
    )
    announce_interval_errors = [
        error for state in announce_states for error in state.timing_errors
    ]
    announce_group.checks.append(
        CheckResult(
            name="interval",
            status=_status(
                announce_messages, len(announce_interval_errors)
            ),
            detail=(
                f"{_plural(announce_messages, 'message')}, "
                f"{_plural(announce_intervals, 'interval check')}"
            ),
            errors=_describe(announce_interval_errors),
        )
    )
    announce_protocol_errors = [
        error for state in announce_states for error in state.protocol_errors
    ]
    announce_group.checks.append(
        CheckResult(
            name="fields and version",
            status=_status(
                announce_messages, len(announce_protocol_errors)
            ),
            detail=(
                "grandmaster/stepsRemoved/timeSource stable"
                if not announce_protocol_errors
                else _plural(len(announce_protocol_errors), "violation")
            ),
            errors=_describe(announce_protocol_errors),
        )
    )
    announce_sequence_warnings = [
        warning
        for state in announce_states
        for warning in state.sequence_warnings
    ]
    announce_group.checks.append(
        CheckResult(
            name="sequence",
            status=_warn_status(
                announce_messages, len(announce_sequence_warnings)
            ),
            detail=(
                "sequence increments by one per port"
                if not announce_sequence_warnings
                else _plural(
                    len(announce_sequence_warnings), "warning"
                )
            ),
            errors=_describe(announce_sequence_warnings),
        )
    )

    sync_senders = [
        (domain, clock)
        for (domain, clock), state in stats.sync_by_domain.items()
        if state.syncs
    ]
    announce_senders = {(key[0], key[1]) for key in stats.announce}
    missing_announce = [
        f"no Announce from {format_clock_identity(clock)} "
        f"(domain {domain})"
        for domain, clock in sync_senders
        if (domain, clock) not in announce_senders
    ]
    announce_group.checks.append(
        CheckResult(
            name="coverage",
            status=_warn_status(len(sync_senders), len(missing_announce)),
            detail=(
                "every Sync sender also sends Announce"
                if not missing_announce
                else _plural(len(missing_announce), "warning")
            ),
            errors=missing_announce,
        )
    )
    groups.append(announce_group)

    # ---- message matching ----------------------------------------------
    matching = ResultGroup("Message matching")
    unmatched: List[str] = []
    if stats.sync_unmatched_followups:
        unmatched.append(
            f"{_plural(stats.sync_unmatched_followups, 'Follow_Up')} "
            "with no outstanding Sync"
        )
    if stats.pdelay_unmatched_responses:
        unmatched.append(
            f"{_plural(stats.pdelay_unmatched_responses, 'Pdelay_Resp')} "
            "with no outstanding request"
        )
    if stats.pdelay_unmatched_followups:
        unmatched.append(
            f"{_plural(stats.pdelay_unmatched_followups, 'Pdelay follow-up')} "
            "with no outstanding response"
        )
    if stats.pdelay_unparsed:
        unmatched.append(
            _plural(
                stats.pdelay_unparsed,
                "unparsed Pdelay body",
                "unparsed Pdelay bodies",
            )
        )
    matching.checks.append(
        CheckResult(
            name="unmatched messages",
            status=_warn_status(stats.ptp_messages, len(unmatched)),
            detail=(
                "all parsed messages matched an exchange"
                if not unmatched
                else _plural(len(unmatched), "warning")
            ),
            errors=unmatched,
        )
    )
    groups.append(matching)

    # ---- measurements ---------------------------------------------------
    measurements = ResultGroup("Measurements")
    pdelay_measurements = stats.pdelay_measurements
    pdelay_warnings = _pdelay_warnings(stats)
    if pdelay_measurements:
        measurements.checks.append(
            CheckResult(
                name="path delay sanity",
                status=_warn_status(
                    len(pdelay_measurements), len(pdelay_warnings)
                ),
                detail=(
                    "no negative or implausible path delays/rate ratios"
                    if not pdelay_warnings
                    else _plural(len(pdelay_warnings), "warning")
                ),
                errors=pdelay_warnings,
            )
        )
    if pdelay_measurements:
        delays = [
            m.propagation_delay_ns
            for m in pdelay_measurements
            if m.propagation_delay_ns is not None
        ]
        ratios = [
            m.neighbor_rate_ratio
            for m in pdelay_measurements
            if m.neighbor_rate_ratio is not None
        ]
        detail = _plural(len(pdelay_measurements), "exchange")
        if delays:
            detail += (
                f", mean path delay {sum(delays) / len(delays):.1f} ns"
            )
        if ratios:
            detail += f", last rate ratio {ratios[-1]:.9f}"
        measurements.checks.append(
            CheckResult(
                name="Pdelay path delay", status=INFO, detail=detail
            )
        )
    sync_offsets = stats.sync_offsets
    offset_warnings = _offset_warnings(stats) if sync_offsets else []
    if sync_offsets:
        measurements.checks.append(
            CheckResult(
                name="offset stability",
                status=_warn_status(
                    len(sync_offsets), len(offset_warnings)
                ),
                detail=(
                    "consecutive offsets change smoothly"
                    if not offset_warnings
                    else _plural(len(offset_warnings), "warning")
                ),
                errors=offset_warnings,
            )
        )
    if sync_offsets:
        values = [
            m.offset_ns for m in sync_offsets if m.offset_ns is not None
        ]
        detail = _plural(len(sync_offsets), "Sync/Follow_Up pair")
        if values:
            detail += (
                f", mean slave-master offset "
                f"{sum(values) / len(values):.1f} ns, "
                f"last {values[-1]:.1f} ns"
            )
        measurements.checks.append(
            CheckResult(
                name="Sync offset", status=INFO, detail=detail
            )
        )
    if measurements.checks:
        groups.append(measurements)

    passed = sum(
        1
        for group in groups
        for check in group.checks
        if check.status == PASS
    )
    failed = sum(
        1
        for group in groups
        for check in group.checks
        if check.status == FAIL
    )
    skipped = sum(
        1
        for group in groups
        for check in group.checks
        if check.status == SKIP
    )
    warnings = sum(
        1
        for group in groups
        for check in group.checks
        if check.status == WARN
    )
    return ResultReport(
        verdict="PASS" if failed == 0 else "FAIL",
        passed=passed,
        failed=failed,
        skipped=skipped,
        warnings=warnings,
        groups=groups,
        clocks=build_clock_reports(stats),
    )
