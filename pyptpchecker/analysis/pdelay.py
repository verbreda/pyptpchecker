"""Peer-delay (Pdelay) validation (per port identity)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from ..config import AnalysisConfig
from ..model import (
    FOLLOW_UP_EPSILON,
    PDELAY_REQ,
    PDELAY_RESP,
    PDELAY_RESP_FOLLOW_UP,
    ProtocolError,
    PtpMessage,
    SequenceError,
    TimingError,
    format_clock_identity,
)
from .common import resolve_interval, timestamp_delta_ns


@dataclass
class PendingPdelay:
    sequence: int
    timestamp: float
    request_timestamp: float = 0.0
    request_timestamp_ns: int = 0
    request_ingress_ns: Optional[int] = None  # not available from wire; placeholder
    response_seen: bool = False
    followup_seen: bool = False
    responder_clock_identity: Optional[bytes] = None
    responder_port_number: Optional[int] = None
    response_two_step: Optional[bool] = None
    response_receipt_timestamp_ns: Optional[int] = None
    response_timestamp: Optional[float] = None
    response_timestamp_ns: Optional[int] = None
    response_correction_ns: float = 0.0
    followup_correction_ns: float = 0.0
    response_origin_timestamp_ns: Optional[int] = None
    emitted: bool = False


@dataclass
class PdelayMeasurement:
    domain: int
    requester_clock_identity: bytes
    requester_port_number: int
    responder_clock_identity: bytes
    responder_port_number: int
    sequence_id: int
    propagation_delay_ns: Optional[float] = None
    # Original computed delay when suppressed as implausible.
    suppressed_propagation_delay_ns: Optional[float] = None
    neighbor_rate_ratio: Optional[float] = None
    # Raw ratio before plausibility filtering (kept for diagnostics/warnings).
    rate_ratio_raw: Optional[float] = None
    t1_ns: Optional[int] = None
    t2_ns: Optional[int] = None
    t3_ns: Optional[int] = None
    t4_ns: Optional[int] = None
    two_step: bool = False
    one_step_turnaround_ns: Optional[float] = None
    round_trip_ns: Optional[int] = None
    turnaround_ns: Optional[int] = None


@dataclass
class PdelayState:
    """Pdelay request/response validation state for one requester clock."""

    requests: int = 0
    responses: int = 0
    followups: int = 0
    errors: List[SequenceError] = field(default_factory=list)
    pending_by_port: Dict[int, List[PendingPdelay]] = field(default_factory=dict)
    timing_errors: List[TimingError] = field(default_factory=list)
    interval_checks: int = 0
    interval_by_port: Dict[int, float] = field(default_factory=dict)
    interval_source_by_port: Dict[int, str] = field(default_factory=dict)
    interval_log_by_port: Dict[int, Optional[int]] = field(default_factory=dict)
    last_expected_by_port: Dict[int, float] = field(default_factory=dict)
    peer_by_port: Dict[int, Tuple[bytes, int]] = field(default_factory=dict)
    protocol_errors: List[ProtocolError] = field(default_factory=list)
    measurements: List[PdelayMeasurement] = field(default_factory=list)


@dataclass
class PendingFollowUp:
    sequence: int
    timestamp: float
    port_number: int = 1
    followup_seen: bool = False
    timeout_reported: bool = False


@dataclass
class PdelayTwoStepState:
    """Two-step Pdelay_Resp follow-up timing for one responder clock."""

    responses: int = 0
    followups: int = 0
    errors: List[TimingError] = field(default_factory=list)
    pending_by_port: Dict[int, List[PendingFollowUp]] = field(default_factory=dict)


@dataclass
class PdelayTimestampState:
    """Pdelay response body timestamp progression for one clock."""

    request_receipt_checks: int = 0
    response_origin_checks: int = 0
    interval_by_port: Dict[int, float] = field(default_factory=dict)
    interval_source_by_port: Dict[int, str] = field(default_factory=dict)
    interval_log_by_port: Dict[int, Optional[int]] = field(default_factory=dict)
    last_expected_by_port: Dict[int, float] = field(default_factory=dict)
    last_request_receipt_by_port: Dict[int, int] = field(default_factory=dict)
    last_request_receipt_sequence_by_port: Dict[int, int] = field(
        default_factory=dict
    )
    last_response_origin_by_port: Dict[int, int] = field(default_factory=dict)
    errors: List[TimingError] = field(default_factory=list)


class PdelayAnalyzer:
    def __init__(self, config: AnalysisConfig, on_measurement=None) -> None:
        self.config = config
        # Keyed by (domain, clock_identity) to support multi-domain captures.
        self.states: Dict[Tuple[int, bytes], PdelayState] = {}
        self.two_step: Dict[Tuple[int, bytes], PdelayTwoStepState] = {}
        self.timestamps: Dict[Tuple[int, bytes], PdelayTimestampState] = {}
        self.unmatched_responses = 0
        self.unmatched_followups = 0
        self.unparsed = 0
        # optional callback(measurement) for runtime printing
        self.on_measurement = on_measurement
        # Last completed exchange per (domain, requester, req port,
        # responder, responder port), used to derive the rate ratio.
        self._last_complete: Dict[
            Tuple[int, bytes, int, bytes, int], PdelayMeasurement
        ] = {}

    def observe(
        self,
        message: PtpMessage,
        timestamp: float,
        previous_sequence: Optional[int],
        previous_timestamp: Optional[float],
        timestamp_ns: Optional[int] = None,
    ) -> None:
        if timestamp_ns is None:
            timestamp_ns = round(timestamp * 1_000_000_000)
        self._check_sequence(message, timestamp, previous_sequence, timestamp_ns)
        self._check_two_step(message, timestamp)
        self._check_timestamp_progression(message, timestamp)
        self._check_interval(message, timestamp, previous_timestamp)

    def _check_sequence(
        self,
        message: PtpMessage,
        timestamp: float,
        previous_sequence: Optional[int],
        timestamp_ns: int,
    ) -> None:
        message_type = message.message_type

        if message_type == PDELAY_REQ:
            key = (message.domain, message.clock_identity)
            state = self.states.setdefault(key, PdelayState())
            state.requests += 1
            pending = state.pending_by_port.setdefault(message.port_number, [])
            pending.append(
                PendingPdelay(
                    sequence=message.sequence_id,
                    timestamp=timestamp,
                    request_timestamp=timestamp,
                    request_timestamp_ns=timestamp_ns,
                    request_ingress_ns=message.origin_timestamp_ns,
                )
            )
            if len(pending) > 32:
                del pending[:-32]

            if previous_sequence is not None:
                expected = (previous_sequence + 1) & 0xFFFF
                if message.sequence_id != expected:
                    state.errors.append(
                        SequenceError(
                            kind="request",
                            message_type=message_type,
                            expected=expected,
                            actual=message.sequence_id,
                            timestamp=timestamp,
                            source_clock_identity=message.clock_identity,
                            source_port_number=message.port_number,
                        )
                    )
            return

        if message_type not in (PDELAY_RESP, PDELAY_RESP_FOLLOW_UP):
            return

        requester = message.requesting_clock_identity
        requester_port = message.requesting_port_number
        if requester is None or requester_port is None:
            self.unparsed += 1
            return

        requester_state = self.states.get((message.domain, requester))
        if requester_state is None:
            if message_type == PDELAY_RESP:
                self.unmatched_responses += 1
            else:
                self.unmatched_followups += 1
            return

        requester_pending = requester_state.pending_by_port.get(requester_port)
        if not requester_pending:
            if message_type == PDELAY_RESP:
                self.unmatched_responses += 1
            else:
                self.unmatched_followups += 1
            return

        if message_type == PDELAY_RESP:
            requester_state.responses += 1
            kind = "response"
        else:
            requester_state.followups += 1
            kind = "follow_up"

        matched = next(
            (
                e
                for e in reversed(requester_pending)
                if e.sequence == message.sequence_id
            ),
            None,
        )
        if matched is None:
            if message_type == PDELAY_RESP:
                expected = next(
                    (
                        e.sequence
                        for e in requester_pending
                        if not e.response_seen
                    ),
                    requester_pending[0].sequence,
                )
            else:
                expected = next(
                    (
                        e.sequence
                        for e in requester_pending
                        if not e.followup_seen
                    ),
                    requester_pending[0].sequence,
                )
            requester_state.errors.append(
                SequenceError(
                    kind=kind,
                    message_type=message_type,
                    expected=expected,
                    actual=message.sequence_id,
                    timestamp=timestamp,
                    source_clock_identity=message.clock_identity,
                    source_port_number=message.port_number,
                )
            )
            return

        source = (message.clock_identity, message.port_number)
        requester_key = (requester, requester_port)

        if message_type == PDELAY_RESP:
            matched.response_seen = True
            matched.responder_clock_identity = message.clock_identity
            matched.responder_port_number = message.port_number
            matched.response_two_step = message.two_step
            matched.response_receipt_timestamp_ns = message.request_receipt_timestamp_ns
            matched.response_timestamp = timestamp
            matched.response_timestamp_ns = timestamp_ns
            matched.response_correction_ns = message.correction_field_ns
            # One-step responses can be evaluated immediately; two-step
            # responses wait for the follow-up that carries responseOrigin.
            if not message.two_step:
                self._maybe_emit_measurement(
                    message.domain,
                    requester,
                    requester_port,
                    matched,
                    requester_state,
                )

            if source == requester_key:
                requester_state.protocol_errors.append(
                    ProtocolError(
                        kind="self_response",
                        message_type=PDELAY_RESP,
                        timestamp=timestamp,
                        sequence_id=message.sequence_id,
                        detail=(
                            f"Pdelay_Resp seq {message.sequence_id}: "
                            "responder has the requester port identity"
                        ),
                        source_clock_identity=message.clock_identity,
                        source_port_number=message.port_number,
                    )
                )

            expected_peer = requester_state.peer_by_port.get(requester_port)
            if expected_peer is None:
                requester_state.peer_by_port[requester_port] = source
            elif source != expected_peer:
                requester_state.protocol_errors.append(
                    ProtocolError(
                        kind="peer_mismatch",
                        message_type=PDELAY_RESP,
                        timestamp=timestamp,
                        sequence_id=message.sequence_id,
                        detail=(
                            f"Pdelay_Resp seq {message.sequence_id}: expected peer "
                            f"{format_clock_identity(expected_peer[0])} port "
                            f"{expected_peer[1]}, got "
                            f"{format_clock_identity(source[0])} port {source[1]}"
                        ),
                        source_clock_identity=message.clock_identity,
                        source_port_number=message.port_number,
                    )
                )
            return

        matched.followup_seen = True
        matched.response_origin_timestamp_ns = message.response_origin_timestamp_ns
        matched.followup_correction_ns = message.correction_field_ns
        self._maybe_emit_measurement(
            message.domain,
            requester,
            requester_port,
            matched,
            requester_state,
        )
        if matched.response_seen:
            responder = (
                matched.responder_clock_identity,
                matched.responder_port_number,
            )
            if responder != source:
                requester_state.protocol_errors.append(
                    ProtocolError(
                        kind="follow_up_source",
                        message_type=PDELAY_RESP_FOLLOW_UP,
                        timestamp=timestamp,
                        sequence_id=message.sequence_id,
                        detail=(
                            f"Pdelay_Resp_Follow_Up seq {message.sequence_id}: "
                            "source differs from Pdelay_Resp"
                        ),
                        source_clock_identity=message.clock_identity,
                        source_port_number=message.port_number,
                    )
                )
            if matched.response_two_step is False:
                requester_state.protocol_errors.append(
                    ProtocolError(
                        kind="unexpected_follow_up",
                        message_type=PDELAY_RESP_FOLLOW_UP,
                        timestamp=timestamp,
                        sequence_id=message.sequence_id,
                        detail=(
                            f"Pdelay_Resp_Follow_Up seq {message.sequence_id}: "
                            "unexpected for a one-step Pdelay_Resp"
                        ),
                        source_clock_identity=message.clock_identity,
                        source_port_number=message.port_number,
                    )
                )

            receipt_ns = matched.response_receipt_timestamp_ns
            origin_ns = message.response_origin_timestamp_ns
            if receipt_ns is not None and origin_ns is not None:
                delta = timestamp_delta_ns(origin_ns, receipt_ns)
                if (
                    delta
                    > (self.config.follow_up_timeout + FOLLOW_UP_EPSILON)
                    * 1_000_000_000
                ):
                    requester_state.protocol_errors.append(
                        ProtocolError(
                            kind="pdelay_timestamp_order",
                            message_type=PDELAY_RESP_FOLLOW_UP,
                            timestamp=timestamp,
                            sequence_id=message.sequence_id,
                            detail=(
                                f"Pdelay_Resp_Follow_Up seq {message.sequence_id}: "
                                "responseOriginTimestamp is "
                                f"{delta / 1_000_000.0:.1f} ms after "
                                "requestReceiptTimestamp "
                                f"(limit {self.config.follow_up_timeout * 1000:.0f} ms)"
                            ),
                            source_clock_identity=message.clock_identity,
                            source_port_number=message.port_number,
                        )
                    )

    def _check_two_step(self, message: PtpMessage, timestamp: float) -> None:
        message_type = message.message_type
        if message_type == PDELAY_RESP:
            if not message.two_step:
                return
            key = (message.domain, message.clock_identity)
            state = self.two_step.setdefault(key, PdelayTwoStepState())
            state.responses += 1
            pending = state.pending_by_port.setdefault(message.port_number, [])
            pending.append(
                PendingFollowUp(
                    sequence=message.sequence_id,
                    timestamp=timestamp,
                    port_number=message.port_number,
                )
            )
            if len(pending) > 32:
                del pending[:-32]
            return

        if message_type != PDELAY_RESP_FOLLOW_UP:
            return

        two_step_state = self.two_step.get(
            (message.domain, message.clock_identity)
        )
        if two_step_state is None:
            return
        two_step_pending = two_step_state.pending_by_port.get(
            message.port_number
        )
        if not two_step_pending:
            return
        matched = next(
            (
                e
                for e in reversed(two_step_pending)
                if e.sequence == message.sequence_id
            ),
            None,
        )
        if matched is None:
            return
        two_step_state.followups += 1
        matched.followup_seen = True
        latency = timestamp - matched.timestamp
        if not matched.timeout_reported and (
            latency < 0 or latency > self.config.follow_up_timeout + FOLLOW_UP_EPSILON
        ):
            two_step_state.errors.append(
                TimingError(
                    kind="pdelay_follow_up",
                    message_type=PDELAY_RESP,
                    timestamp=timestamp,
                    expected=self.config.follow_up_timeout,
                    actual=latency,
                    sequence_id=message.sequence_id,
                    source_clock_identity=message.clock_identity,
                    source_port_number=message.port_number,
                )
            )

    def latest_path_delay_ns(
        self,
        domain: int,
        clock_identity: bytes,
        before_ns: Optional[int] = None,
    ) -> Optional[float]:
        """Most recent path-delay estimate involving ``clock_identity``.

        Used to turn a Sync/Follow_Up raw offset into a path-delay corrected
        slave-master offset.  Measurements taken after ``before_ns`` (capture
        clock) are ignored so the estimate only uses delay measured before the
        Sync arrived.
        """

        best: Optional[PdelayMeasurement] = None
        for (state_domain, _requester), state in self.states.items():
            if state_domain != domain:
                continue
            for measurement in state.measurements:
                if measurement.propagation_delay_ns is None:
                    continue
                if clock_identity not in (
                    measurement.requester_clock_identity,
                    measurement.responder_clock_identity,
                ):
                    continue
                if (
                    before_ns is not None
                    and measurement.t4_ns is not None
                    and measurement.t4_ns > before_ns
                ):
                    continue
                if best is None or (
                    measurement.t4_ns or 0
                ) >= (best.t4_ns or 0):
                    best = measurement
        return best.propagation_delay_ns if best is not None else None

    def _maybe_emit_measurement(
        self,
        domain: int,
        requester: bytes,
        requester_port: int,
        matched: PendingPdelay,
        state: PdelayState,
    ) -> None:
        """Emit a propagation-delay / rate-ratio estimate for one exchange.

        Uses the four Pdelay timestamps:
          t1 = Pdelay_Req capture timestamp (requester side observer)
          t2 = Pdelay_Resp requestReceiptTimestamp (responder clock)
          t3 = Pdelay_Resp_Follow_Up responseOriginTimestamp (responder clock)
          t4 = Pdelay_Resp capture timestamp (requester side observer)

        meanPathDelay = [(t4 - t1) - (t3 - t2) * rateRatio - correction] / 2
        rateRatio     = (t2[n] - t2[n-1]) / (t1[n] - t1[n-1])

        For one-step Pdelay_Resp there is no t3 on the wire; the responder
        turnaround is carried in the correctionField and is used instead.
        t1/t4 come from capture timestamps, so the estimates include capture
        latency; they are indicative rather than calibrated measurements.
        """
        responder = matched.responder_clock_identity
        responder_port = matched.responder_port_number
        if responder is None or responder_port is None:
            return
        if not matched.response_seen or matched.emitted:
            return
        if matched.response_two_step and not matched.followup_seen:
            return

        t1_capture_ns = matched.request_timestamp_ns or round(
            matched.request_timestamp * 1_000_000_000
        )
        t4_capture_ns = matched.response_timestamp_ns or round(
            (matched.response_timestamp or matched.timestamp) * 1_000_000_000
        )
        t2 = matched.response_receipt_timestamp_ns
        t3 = matched.response_origin_timestamp_ns
        corr_ns = matched.response_correction_ns + matched.followup_correction_ns
        round_trip_ns = t4_capture_ns - t1_capture_ns
        turnaround_ns = (t3 - t2) if t2 is not None and t3 is not None else None

        key = (domain, requester, requester_port, responder, responder_port)
        previous = self._last_complete.get(key)

        rate_ratio: Optional[float] = None
        rate_ratio_raw: Optional[float] = None
        if (
            previous is not None
            and previous.t2_ns is not None
            and previous.t1_ns is not None
            and t2 is not None
        ):
            delta_t2 = t2 - previous.t2_ns
            delta_t1 = t1_capture_ns - previous.t1_ns
            if delta_t1:
                rate_ratio_raw = delta_t2 / delta_t1
                # Ignore implausible ratios (huge capture gaps, resets) but
                # retain the raw value so it can be reported as a warning.
                if (
                    self.config.rate_ratio_min
                    < rate_ratio_raw
                    < self.config.rate_ratio_max
                ):
                    rate_ratio = rate_ratio_raw

        ratio = rate_ratio if rate_ratio is not None else 1.0
        propagation_delay_ns: Optional[float] = None
        one_step_turnaround_ns: Optional[float] = None

        if t2 is not None and t3 is not None:
            turnaround_ns = t3 - t2
            if turnaround_ns < 0 or t4_capture_ns < t1_capture_ns:
                # Backwards timestamps were already reported by the sanity /
                # timestamp progression checks; do not emit a bogus delay.
                propagation_delay_ns = None
            else:
                propagation_delay_ns = (
                    (t4_capture_ns - t1_capture_ns)
                    - turnaround_ns * ratio
                    - corr_ns
                ) / 2.0
        elif t2 is not None and not matched.response_two_step:
            # One-step: correctionField carries the responder turnaround time.
            one_step_turnaround_ns = matched.response_correction_ns
            if t4_capture_ns < t1_capture_ns:
                propagation_delay_ns = None
            else:
                propagation_delay_ns = (
                    (t4_capture_ns - t1_capture_ns)
                    - one_step_turnaround_ns * ratio
                ) / 2.0

        # Suppress unrealistic/inflated estimates. They are usually caused by
        # capture gaps, timestamp jumps, or mismatched capture clocks; reporting
        # them as a numeric delay/offset input is more misleading than useful.
        suppressed_delay = None
        if propagation_delay_ns is not None:
            implausible = (
                propagation_delay_ns < 0
                or propagation_delay_ns > self.config.max_path_delay_ns
            )
            if turnaround_ns is not None and round_trip_ns is not None:
                # Responder turnaround cannot exceed observed round trip.
                if turnaround_ns < 0 or turnaround_ns > round_trip_ns:
                    implausible = True
            if (
                one_step_turnaround_ns is not None
                and round_trip_ns is not None
                and (
                    one_step_turnaround_ns < 0
                    or one_step_turnaround_ns > round_trip_ns
                )
            ):
                implausible = True
            if implausible:
                suppressed_delay = propagation_delay_ns
                propagation_delay_ns = None

        measurement = PdelayMeasurement(
            domain=domain,
            requester_clock_identity=requester,
            requester_port_number=requester_port,
            responder_clock_identity=responder,
            responder_port_number=responder_port,
            sequence_id=matched.sequence,
            propagation_delay_ns=propagation_delay_ns,
            suppressed_propagation_delay_ns=suppressed_delay,
            neighbor_rate_ratio=rate_ratio,
            rate_ratio_raw=rate_ratio_raw,
            t1_ns=t1_capture_ns,
            t2_ns=t2,
            t3_ns=t3,
            t4_ns=t4_capture_ns,
            two_step=bool(matched.response_two_step),
            one_step_turnaround_ns=one_step_turnaround_ns,
            round_trip_ns=round_trip_ns,
            turnaround_ns=turnaround_ns,
        )
        matched.emitted = True
        self._last_complete[key] = measurement
        state.measurements.append(measurement)
        if self.on_measurement is not None:
            self.on_measurement(measurement)

    def _check_timestamp_progression(
        self, message: PtpMessage, timestamp: float
    ) -> None:
        message_type = message.message_type
        if message_type == PDELAY_RESP:
            value = message.request_receipt_timestamp_ns
            kind = "pdelay_request_receipt"
        elif message_type == PDELAY_RESP_FOLLOW_UP:
            value = message.response_origin_timestamp_ns
            kind = "pdelay_response_origin"
        else:
            return
        if value is None:
            return

        key = (message.domain, message.clock_identity)
        state = self.timestamps.setdefault(key, PdelayTimestampState())
        if message_type == PDELAY_RESP:
            previous = state.last_request_receipt_by_port.get(message.port_number)
            state.last_request_receipt_by_port[message.port_number] = value
            state.last_request_receipt_sequence_by_port[
                message.port_number
            ] = message.sequence_id
        else:
            previous = state.last_response_origin_by_port.get(message.port_number)
            state.last_response_origin_by_port[message.port_number] = value
            self._check_origin_after_receipt(
                state, message, value, timestamp
            )
        expected, source, log_interval = self._requester_interval(
            message.domain, message
        )
        state.interval_by_port[message.port_number] = expected
        state.interval_source_by_port[message.port_number] = source
        state.interval_log_by_port[message.port_number] = log_interval
        previous_expected = state.last_expected_by_port.get(
            message.port_number
        )
        state.last_expected_by_port[message.port_number] = expected

        if previous is None:
            return
        if previous_expected is not None and previous_expected != expected:
            return

        if message_type == PDELAY_RESP:
            state.request_receipt_checks += 1
            kind_negative = "pdelay_request_receipt_negative"
        else:
            state.response_origin_checks += 1
            kind_negative = "pdelay_response_origin_negative"

        delta_ns = timestamp_delta_ns(value, previous)
        if delta_ns < 0:
            # Backwards jump, not a 48-bit wrap.
            state.errors.append(
                TimingError(
                    kind=kind_negative,
                    message_type=message_type,
                    timestamp=timestamp,
                    expected=expected,
                    actual=delta_ns / 1_000_000_000.0,
                    tolerance=self.config.tolerance,
                    sequence_id=message.sequence_id,
                    source_clock_identity=message.clock_identity,
                    source_port_number=message.port_number,
                )
            )
            return

        actual = delta_ns / 1_000_000_000.0
        lower = expected * (1.0 - self.config.tolerance)
        upper = expected * (1.0 + self.config.tolerance)
        if actual < lower or actual > upper:
            state.errors.append(
                TimingError(
                    kind=kind,
                    message_type=message_type,
                    timestamp=timestamp,
                    expected=expected,
                    actual=actual,
                    tolerance=self.config.tolerance,
                    sequence_id=message.sequence_id,
                    source_clock_identity=message.clock_identity,
                    source_port_number=message.port_number,
                )
            )

    def _check_origin_after_receipt(
        self,
        state: PdelayTimestampState,
        message: PtpMessage,
        origin_ns: int,
        timestamp: float,
    ) -> None:
        """responseOriginTimestamp must not precede its requestReceiptTimestamp."""

        port = message.port_number
        if state.last_request_receipt_sequence_by_port.get(port) != message.sequence_id:
            return
        receipt_ns = state.last_request_receipt_by_port.get(port)
        if receipt_ns is None:
            return
        delta_ns = timestamp_delta_ns(origin_ns, receipt_ns)
        if delta_ns < 0:
            state.errors.append(
                TimingError(
                    kind="pdelay_origin_before_receipt",
                    message_type=message.message_type,
                    timestamp=timestamp,
                    expected=0.0,
                    actual=delta_ns / 1_000_000_000.0,
                    tolerance=self.config.tolerance,
                    sequence_id=message.sequence_id,
                    source_clock_identity=message.clock_identity,
                    source_port_number=message.port_number,
                )
            )

    def _requester_interval(
        self, domain: int, message: PtpMessage
    ) -> Tuple[float, str, Optional[int]]:
        """Interval of the requesting port, used for responder timestamp checks."""

        requester = message.requesting_clock_identity
        requester_port = message.requesting_port_number
        if requester is not None and requester_port is not None:
            state = self.states.get((domain, requester))
            if state is not None and requester_port in state.interval_by_port:
                return (
                    state.interval_by_port[requester_port],
                    state.interval_source_by_port.get(
                        requester_port, "config"
                    ),
                    state.interval_log_by_port.get(requester_port),
                )
        return (
            float(self.config.pdelay_interval),
            "config",
            None,
        )

    def _check_interval(
        self, message: PtpMessage, timestamp: float, previous_timestamp: Optional[float]
    ) -> None:
        if message.message_type != PDELAY_REQ:
            return
        state = self.states.get((message.domain, message.clock_identity))
        if state is None:
            return
        expected, source = resolve_interval(
            message.log_message_interval,
            self.config.pdelay_interval,
            self.config.auto_interval,
        )
        port = message.port_number
        state.interval_by_port[port] = expected
        state.interval_source_by_port[port] = source
        state.interval_log_by_port[port] = message.log_message_interval
        previous_expected = state.last_expected_by_port.get(port)
        state.last_expected_by_port[port] = expected
        if previous_timestamp is None:
            return
        if previous_expected is not None and previous_expected != expected:
            return

        state.interval_checks += 1
        actual = timestamp - previous_timestamp
        lower = expected * (1.0 - self.config.tolerance)
        upper = expected * (1.0 + self.config.tolerance)
        if actual < lower or actual > upper:
            state.timing_errors.append(
                TimingError(
                    kind="pdelay_interval",
                    message_type=message.message_type,
                    timestamp=timestamp,
                    expected=expected,
                    actual=actual,
                    tolerance=self.config.tolerance,
                    source_clock_identity=message.clock_identity,
                    source_port_number=message.port_number,
                )
            )

    def finalize(self, now: float) -> None:
        for (domain, clock_identity), state in self.two_step.items():
            for pending_entries in state.pending_by_port.values():
                for pending in pending_entries:
                    if (
                        not pending.followup_seen
                        and not pending.timeout_reported
                        and now - pending.timestamp
                        > self.config.follow_up_timeout + FOLLOW_UP_EPSILON
                    ):
                        state.errors.append(
                            TimingError(
                                kind="pdelay_follow_up",
                                message_type=PDELAY_RESP,
                                timestamp=pending.timestamp,
                                expected=self.config.follow_up_timeout,
                                actual=None,
                                sequence_id=pending.sequence,
                                source_clock_identity=clock_identity,
                                source_port_number=pending.port_number,
                            )
                        )
                        pending.timeout_reported = True

    # Aggregates
    @property
    def request_count(self) -> int:
        return sum(s.requests for s in self.states.values())

    @property
    def response_count(self) -> int:
        return sum(s.responses for s in self.states.values())

    @property
    def followup_count(self) -> int:
        return sum(s.followups for s in self.states.values())

    @property
    def error_count(self) -> int:
        return sum(len(s.errors) for s in self.states.values())

    @property
    def protocol_error_count(self) -> int:
        return sum(len(s.protocol_errors) for s in self.states.values())

    @property
    def interval_count(self) -> int:
        return sum(s.interval_checks for s in self.states.values())

    @property
    def two_step_count(self) -> int:
        return sum(s.responses for s in self.two_step.values())

    @property
    def two_step_followup_count(self) -> int:
        return sum(s.followups for s in self.two_step.values())

    @property
    def timing_error_count(self) -> int:
        return sum(len(s.timing_errors) for s in self.states.values()) + sum(
            len(s.errors) for s in self.two_step.values()
        )

    @property
    def request_receipt_interval_count(self) -> int:
        return sum(s.request_receipt_checks for s in self.timestamps.values())

    @property
    def response_origin_interval_count(self) -> int:
        return sum(s.response_origin_checks for s in self.timestamps.values())

    @property
    def request_receipt_error_count(self) -> int:
        return sum(
            1
            for s in self.timestamps.values()
            for e in s.errors
            if e.kind == "pdelay_request_receipt"
        )

    @property
    def response_origin_error_count(self) -> int:
        return sum(
            1
            for s in self.timestamps.values()
            for e in s.errors
            if e.kind == "pdelay_response_origin"
        )

    @property
    def timestamp_error_count(self) -> int:
        return sum(len(s.errors) for s in self.timestamps.values())
