"""Sync / Follow_Up validation (per port identity)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from ..config import AnalysisConfig
from ..model import (
    FOLLOW_UP,
    FOLLOW_UP_EPSILON,
    SYNC,
    ProtocolError,
    PtpMessage,
    SequenceError,
    TimingError,
)
from .common import resolve_interval, timestamp_delta_ns


@dataclass
class PendingSync:
    sequence: int
    timestamp: float
    timestamp_ns: int = 0
    port_number: int = 1
    two_step: bool = False
    followup_seen: bool = False
    timeout_reported: bool = False


@dataclass
class SyncOffsetMeasurement:
    """Slave-minus-master clock offset estimate for one Sync/Follow_Up pair.

    offset = t2 - t1 - correction - pathDelay, where
      t1 = preciseOriginTimestamp of the Follow_Up (master clock)
      t2 = capture timestamp of the Sync (observer/slave clock)
    The path delay comes from the matching peer-delay measurement when one is
    available; otherwise the raw offset (including the path delay) is shown.
    """

    domain: int
    clock_identity: bytes
    port_number: int
    sequence_id: int
    sync_timestamp_ns: int
    origin_timestamp_ns: int
    correction_ns: float
    raw_offset_ns: float
    path_delay_ns: Optional[float] = None
    offset_ns: Optional[float] = None
    path_delay_used: bool = False


@dataclass
class SyncState:
    """Sync/Follow_Up validation state for one clock identity."""

    syncs: int = 0
    followups: int = 0
    errors: List[SequenceError] = field(default_factory=list)
    pending_by_port: Dict[int, List[PendingSync]] = field(default_factory=dict)
    timing_errors: List[TimingError] = field(default_factory=list)
    interval_checks: int = 0
    # Detected nominal intervals per port (seconds, source, log value).
    interval_by_port: Dict[int, float] = field(default_factory=dict)
    interval_source_by_port: Dict[int, str] = field(default_factory=dict)
    interval_log_by_port: Dict[int, Optional[int]] = field(default_factory=dict)
    last_expected_by_port: Dict[int, float] = field(default_factory=dict)
    origin_interval_by_port: Dict[int, float] = field(default_factory=dict)
    origin_interval_source_by_port: Dict[int, str] = field(default_factory=dict)
    origin_interval_log_by_port: Dict[int, Optional[int]] = field(
        default_factory=dict
    )
    origin_last_expected_by_port: Dict[int, float] = field(
        default_factory=dict
    )
    two_step_syncs: int = 0
    two_step_followups: int = 0
    origin_interval_checks: int = 0
    last_follow_up_origin_by_port: Dict[int, int] = field(default_factory=dict)
    protocol_errors: List[ProtocolError] = field(default_factory=list)
    protocol_warnings: List[ProtocolError] = field(default_factory=list)
    offsets: List[SyncOffsetMeasurement] = field(default_factory=list)


class SyncAnalyzer:
    def __init__(
        self,
        config: AnalysisConfig,
        path_delay_lookup=None,
        on_offset=None,
    ) -> None:
        self.config = config
        # Keyed by (domain, clock_identity) to support multi-domain captures.
        self.states: Dict[Tuple[int, bytes], SyncState] = {}
        self.unmatched_followups = 0
        # path_delay_lookup(domain, master_clock, before_ns) -> delay or None.
        self.path_delay_lookup = path_delay_lookup
        self.on_offset = on_offset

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
        message_type = message.message_type
        if message_type == SYNC:
            key = (message.domain, message.clock_identity)
            state = self.states.setdefault(key, SyncState())
            state.syncs += 1
            self._check_sync_timestamp(state, message, timestamp)
            pending = state.pending_by_port.setdefault(message.port_number, [])
            pending.append(
                PendingSync(
                    sequence=message.sequence_id,
                    timestamp=timestamp,
                    timestamp_ns=timestamp_ns,
                    port_number=message.port_number,
                    two_step=message.two_step,
                )
            )
            if message.two_step:
                state.two_step_syncs += 1
            else:
                self._measure_one_step_offset(
                    message, timestamp, timestamp_ns, state
                )
            if len(pending) > 32:
                del pending[:-32]

            if previous_sequence is not None:
                expected = (previous_sequence + 1) & 0xFFFF
                if message.sequence_id != expected:
                    state.errors.append(
                        SequenceError(
                            kind="sync",
                            message_type=message_type,
                            expected=expected,
                            actual=message.sequence_id,
                            timestamp=timestamp,
                            source_clock_identity=message.clock_identity,
                            source_port_number=message.port_number,
                        )
                    )

            expected_interval, source = resolve_interval(
                message.log_message_interval,
                self.config.sync_interval,
                self.config.auto_interval,
            )
            port = message.port_number
            state.interval_by_port[port] = expected_interval
            state.interval_source_by_port[port] = source
            state.interval_log_by_port[port] = message.log_message_interval
            previous_expected = state.last_expected_by_port.get(port)
            state.last_expected_by_port[port] = expected_interval

            if (
                previous_timestamp is not None
                and previous_expected == expected_interval
            ):
                state.interval_checks += 1
                actual = timestamp - previous_timestamp
                lower = expected_interval * (1.0 - self.config.tolerance)
                upper = expected_interval * (1.0 + self.config.tolerance)
                if actual < lower or actual > upper:
                    state.timing_errors.append(
                        TimingError(
                            kind="sync_interval",
                            message_type=message_type,
                            timestamp=timestamp,
                            expected=expected_interval,
                            actual=actual,
                            tolerance=self.config.tolerance,
                            source_clock_identity=message.clock_identity,
                            source_port_number=message.port_number,
                        )
                    )
            return

        if message_type != FOLLOW_UP:
            return

        follow_state = self.states.get((message.domain, message.clock_identity))
        if follow_state is None:
            self.unmatched_followups += 1
            return

        if not message.origin_timestamp_ns:
            follow_state.protocol_warnings.append(
                ProtocolError(
                    kind="follow_up_missing_origin",
                    message_type=FOLLOW_UP,
                    timestamp=timestamp,
                    sequence_id=message.sequence_id,
                    detail=(
                        f"Follow_Up seq {message.sequence_id} port "
                        f"{message.port_number}: zero preciseOriginTimestamp"
                    ),
                    source_clock_identity=message.clock_identity,
                    source_port_number=message.port_number,
                )
            )
        self._check_follow_up_origin(follow_state, message, timestamp)
        follow_state.followups += 1
        follow_pending = follow_state.pending_by_port.get(message.port_number)
        if not follow_pending:
            follow_state.errors.append(
                SequenceError(
                    kind="sync_follow_up",
                    message_type=message_type,
                    expected=None,
                    actual=message.sequence_id,
                    timestamp=timestamp,
                    source_clock_identity=message.clock_identity,
                    source_port_number=message.port_number,
                )
            )
            return

        matched = next(
            (
                e
                for e in reversed(follow_pending)
                if e.sequence == message.sequence_id
            ),
            None,
        )
        if matched is not None:
            duplicate = matched.followup_seen
            matched.followup_seen = True
            if matched.two_step:
                follow_state.two_step_followups += 1
                if not duplicate:
                    self._measure_offset(message, matched, follow_state)
                latency = timestamp - matched.timestamp
                if not matched.timeout_reported and (
                    latency < 0
                    or latency > self.config.follow_up_timeout + FOLLOW_UP_EPSILON
                ):
                    follow_state.timing_errors.append(
                        TimingError(
                            kind="sync_follow_up",
                            message_type=SYNC,
                            timestamp=timestamp,
                            expected=self.config.follow_up_timeout,
                            actual=latency,
                            sequence_id=message.sequence_id,
                            source_clock_identity=message.clock_identity,
                            source_port_number=message.port_number,
                        )
                    )
            else:
                follow_state.protocol_errors.append(
                    ProtocolError(
                        kind="unexpected_follow_up",
                        message_type=FOLLOW_UP,
                        timestamp=timestamp,
                        sequence_id=message.sequence_id,
                        detail=(
                            f"Follow_Up seq {message.sequence_id}: unexpected for a "
                            f"one-step Sync on port {message.port_number}"
                        ),
                        source_clock_identity=message.clock_identity,
                        source_port_number=message.port_number,
                    )
                )
            return

        expected_sequence: Optional[int] = next(
            (e.sequence for e in follow_pending if not e.followup_seen),
            follow_pending[0].sequence if follow_pending else None,
        )
        follow_state.errors.append(
            SequenceError(
                kind="sync_follow_up",
                message_type=message_type,
                expected=expected_sequence,
                actual=message.sequence_id,
                timestamp=timestamp,
                source_clock_identity=message.clock_identity,
                source_port_number=message.port_number,
            )
        )

    def _check_sync_timestamp(
        self,
        state: SyncState,
        message: PtpMessage,
        timestamp: float,
    ) -> None:
        origin = message.origin_timestamp_ns
        if message.two_step and origin:
            state.protocol_warnings.append(
                ProtocolError(
                    kind="two_step_sync_origin",
                    message_type=SYNC,
                    timestamp=timestamp,
                    sequence_id=message.sequence_id,
                    detail=(
                        f"two-step Sync seq {message.sequence_id} port "
                        f"{message.port_number} carries a non-zero "
                        f"originTimestamp"
                    ),
                    source_clock_identity=message.clock_identity,
                    source_port_number=message.port_number,
                )
            )
        elif not message.two_step and not origin:
            state.protocol_warnings.append(
                ProtocolError(
                    kind="one_step_sync_origin",
                    message_type=SYNC,
                    timestamp=timestamp,
                    sequence_id=message.sequence_id,
                    detail=(
                        f"one-step Sync seq {message.sequence_id} port "
                        f"{message.port_number} has no originTimestamp; "
                        "offset cannot be computed"
                    ),
                    source_clock_identity=message.clock_identity,
                    source_port_number=message.port_number,
                )
            )

    def _measure_offset(
        self,
        message: PtpMessage,
        matched: PendingSync,
        state: SyncState,
    ) -> None:
        origin_ns = message.origin_timestamp_ns
        # A zero preciseOriginTimestamp means the field was not populated.
        if not origin_ns:
            return
        sync_timestamp_ns = matched.timestamp_ns or round(
            matched.timestamp * 1_000_000_000
        )
        correction_ns = message.correction_field_ns
        self._record_offset(
            state=state,
            domain=message.domain,
            clock_identity=message.clock_identity,
            port_number=message.port_number,
            sequence_id=message.sequence_id,
            sync_timestamp_ns=sync_timestamp_ns,
            origin_timestamp_ns=origin_ns,
            correction_ns=correction_ns,
        )

    def _measure_one_step_offset(
        self,
        message: PtpMessage,
        timestamp: float,
        sync_timestamp_ns: int,
        state: SyncState,
    ) -> None:
        origin_ns = message.origin_timestamp_ns
        # A zero originTimestamp means the field was not populated.
        if not origin_ns:
            return
        correction_ns = message.correction_field_ns
        self._check_follow_up_origin(state, message, timestamp)
        self._record_offset(
            state=state,
            domain=message.domain,
            clock_identity=message.clock_identity,
            port_number=message.port_number,
            sequence_id=message.sequence_id,
            sync_timestamp_ns=sync_timestamp_ns,
            origin_timestamp_ns=origin_ns,
            correction_ns=correction_ns,
        )

    def _record_offset(
        self,
        *,
        state: SyncState,
        domain: int,
        clock_identity: bytes,
        port_number: int,
        sequence_id: int,
        sync_timestamp_ns: int,
        origin_timestamp_ns: int,
        correction_ns: float,
    ) -> None:
        correction_ns_int = int(round(correction_ns))
        raw_offset_ns = float(
            sync_timestamp_ns - origin_timestamp_ns - correction_ns_int
        )
        measurement = SyncOffsetMeasurement(
            domain=domain,
            clock_identity=clock_identity,
            port_number=port_number,
            sequence_id=sequence_id,
            sync_timestamp_ns=sync_timestamp_ns,
            origin_timestamp_ns=origin_timestamp_ns,
            correction_ns=correction_ns_int,
            raw_offset_ns=raw_offset_ns,
        )
        delay = None
        if self.path_delay_lookup is not None:
            delay = self.path_delay_lookup(
                domain, clock_identity, sync_timestamp_ns
            )
        if delay is not None and 0 <= delay <= self.config.max_path_delay_ns:
            measurement.path_delay_ns = delay
            measurement.path_delay_used = True
            measurement.offset_ns = raw_offset_ns - delay
        else:
            measurement.offset_ns = raw_offset_ns
        state.offsets.append(measurement)
        if self.on_offset is not None:
            self.on_offset(measurement)

    def _check_follow_up_origin(
        self, state: SyncState, message: PtpMessage, timestamp: float
    ) -> None:
        origin_ns = message.origin_timestamp_ns
        if origin_ns is None:
            return
        port_number = message.port_number
        expected, source = resolve_interval(
            message.log_message_interval,
            self.config.sync_interval,
            self.config.auto_interval,
        )
        state.origin_interval_by_port[port_number] = expected
        state.origin_interval_source_by_port[port_number] = source
        state.origin_interval_log_by_port[port_number] = (
            message.log_message_interval
        )
        previous_expected = state.origin_last_expected_by_port.get(
            port_number
        )
        state.origin_last_expected_by_port[port_number] = expected

        previous = state.last_follow_up_origin_by_port.get(port_number)
        state.last_follow_up_origin_by_port[port_number] = origin_ns
        if previous is None:
            return
        if previous_expected is not None and previous_expected != expected:
            return
        state.origin_interval_checks += 1
        delta_ns = timestamp_delta_ns(origin_ns, previous)
        if delta_ns < 0:
            # A small negative delta is a backwards jump, not a 48-bit wrap.
            state.timing_errors.append(
                TimingError(
                    kind="sync_follow_up_origin_negative",
                    message_type=message.message_type,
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
            state.timing_errors.append(
                TimingError(
                    kind="sync_follow_up_origin",
                    message_type=message.message_type,
                    timestamp=timestamp,
                    expected=expected,
                    actual=actual,
                    tolerance=self.config.tolerance,
                    sequence_id=message.sequence_id,
                    source_clock_identity=message.clock_identity,
                    source_port_number=message.port_number,
                )
            )

    def finalize(self, now: float) -> None:
        for (domain, clock_identity), state in self.states.items():
            for pending_entries in state.pending_by_port.values():
                for pending in pending_entries:
                    if (
                        pending.two_step
                        and not pending.followup_seen
                        and not pending.timeout_reported
                        and now - pending.timestamp
                        > self.config.follow_up_timeout + FOLLOW_UP_EPSILON
                    ):
                        state.timing_errors.append(
                            TimingError(
                                kind="sync_follow_up",
                                message_type=SYNC,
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
    def count(self) -> int:
        return sum(s.syncs for s in self.states.values())

    @property
    def followup_count(self) -> int:
        return sum(s.followups for s in self.states.values())

    @property
    def error_count(self) -> int:
        return sum(len(s.errors) for s in self.states.values())

    @property
    def interval_count(self) -> int:
        return sum(s.interval_checks for s in self.states.values())

    @property
    def two_step_count(self) -> int:
        return sum(s.two_step_syncs for s in self.states.values())

    @property
    def two_step_followup_count(self) -> int:
        return sum(s.two_step_followups for s in self.states.values())

    @property
    def timing_error_count(self) -> int:
        return sum(
            len([e for e in s.timing_errors if e.kind != "sync_follow_up_origin"])
            for s in self.states.values()
        )

    @property
    def origin_interval_count(self) -> int:
        return sum(s.origin_interval_checks for s in self.states.values())

    @property
    def origin_error_count(self) -> int:
        return sum(
            len([e for e in s.timing_errors if e.kind == "sync_follow_up_origin"])
            for s in self.states.values()
        )

    @property
    def protocol_error_count(self) -> int:
        return sum(len(s.protocol_errors) for s in self.states.values())
