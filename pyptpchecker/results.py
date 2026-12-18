"""Structured pass/fail report for a completed capture analysis.

The per-clock table renderer is optimised for live monitoring; this module
builds a compact checklist that answers one question at the end of a capture:
which criteria passed, which failed, and which were not exercised.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List

PASS = "PASS"
FAIL = "FAIL"
SKIP = "SKIP"
INFO = "INFO"


@dataclass
class CheckResult:
    name: str
    status: str
    detail: str = ""
    errors: List[str] = field(default_factory=list)


@dataclass
class ResultGroup:
    title: str
    checks: List[CheckResult] = field(default_factory=list)


@dataclass
class ResultReport:
    verdict: str
    passed: int
    failed: int
    skipped: int
    groups: List[ResultGroup] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "verdict": self.verdict.lower(),
            "passed": self.passed,
            "failed": self.failed,
            "skipped": self.skipped,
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
            detail=(
                f"{_plural(interval_checks, 'interval')} at "
                f"~{stats.sync_interval:.3f} s"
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
            detail=(
                f"{_plural(origin_checks, 'interval')} at "
                f"~{stats.sync_interval:.3f} s"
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
            detail=(
                f"{_plural(pdelay_interval_checks, 'interval')} at "
                f"~{stats.pdelay_interval:.3f} s"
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
            detail=(
                f"{_plural(receipt_checks, 'interval')} at "
                f"~{stats.pdelay_interval:.3f} s"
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
            detail=(
                f"{_plural(response_checks, 'interval')} at "
                f"~{stats.pdelay_interval:.3f} s"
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
    groups.append(announce_group)

    # ---- measurements (informational) -----------------------------------
    measurements = ResultGroup("Measurements (informational)")
    pdelay_measurements = stats.pdelay_measurements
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
    return ResultReport(
        verdict="PASS" if failed == 0 else "FAIL",
        passed=passed,
        failed=failed,
        skipped=skipped,
        groups=groups,
    )
