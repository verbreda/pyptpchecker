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
from .common import timestamp_delta_ns


@dataclass
class PendingSync:
    sequence: int
    timestamp: float
    port_number: int = 1
    two_step: bool = False
    followup_seen: bool = False
    timeout_reported: bool = False


@dataclass
class SyncState:
    """Sync/Follow_Up validation state for one clock identity."""

    syncs: int = 0
    followups: int = 0
    errors: List[SequenceError] = field(default_factory=list)
    pending_by_port: Dict[int, List[PendingSync]] = field(default_factory=dict)
    timing_errors: List[TimingError] = field(default_factory=list)
    interval_checks: int = 0
    two_step_syncs: int = 0
    two_step_followups: int = 0
    origin_interval_checks: int = 0
    last_follow_up_origin_by_port: Dict[int, int] = field(default_factory=dict)
    protocol_errors: List[ProtocolError] = field(default_factory=list)


class SyncAnalyzer:
    def __init__(self, config: AnalysisConfig) -> None:
        self.config = config
        # Keyed by (domain, clock_identity) to support multi-domain captures.
        self.states: Dict[Tuple[int, bytes], SyncState] = {}
        self.unmatched_followups = 0

    def observe(
        self,
        message: PtpMessage,
        timestamp: float,
        previous_sequence: Optional[int],
        previous_timestamp: Optional[float],
    ) -> None:
        message_type = message.message_type
        if message_type == SYNC:
            key = (message.domain, message.clock_identity)
            state = self.states.setdefault(key, SyncState())
            state.syncs += 1
            pending = state.pending_by_port.setdefault(message.port_number, [])
            pending.append(
                PendingSync(
                    sequence=message.sequence_id,
                    timestamp=timestamp,
                    port_number=message.port_number,
                    two_step=message.two_step,
                )
            )
            if message.two_step:
                state.two_step_syncs += 1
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

            if previous_timestamp is not None:
                state.interval_checks += 1
                actual = timestamp - previous_timestamp
                lower = self.config.sync_interval * (1.0 - self.config.tolerance)
                upper = self.config.sync_interval * (1.0 + self.config.tolerance)
                if actual < lower or actual > upper:
                    state.timing_errors.append(
                        TimingError(
                            kind="sync_interval",
                            message_type=message_type,
                            timestamp=timestamp,
                            expected=self.config.sync_interval,
                            actual=actual,
                            tolerance=self.config.tolerance,
                            source_clock_identity=message.clock_identity,
                            source_port_number=message.port_number,
                        )
                    )
            return

        if message_type != FOLLOW_UP:
            return

        state = self.states.get((message.domain, message.clock_identity))
        if state is None:
            self.unmatched_followups += 1
            return

        self._check_follow_up_origin(state, message, timestamp)
        state.followups += 1
        pending = state.pending_by_port.get(message.port_number)
        if not pending:
            state.errors.append(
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
            (e for e in reversed(pending) if e.sequence == message.sequence_id),
            None,
        )
        if matched is not None:
            matched.followup_seen = True
            if matched.two_step:
                state.two_step_followups += 1
                latency = timestamp - matched.timestamp
                if not matched.timeout_reported and (
                    latency < 0
                    or latency > self.config.follow_up_timeout + FOLLOW_UP_EPSILON
                ):
                    state.timing_errors.append(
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
                state.protocol_errors.append(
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

        expected = next(
            (e.sequence for e in pending if not e.followup_seen),
            pending[0].sequence if pending else None,
        )
        state.errors.append(
            SequenceError(
                kind="sync_follow_up",
                message_type=message_type,
                expected=expected,
                actual=message.sequence_id,
                timestamp=timestamp,
                source_clock_identity=message.clock_identity,
                source_port_number=message.port_number,
            )
        )

    def _check_follow_up_origin(
        self, state: SyncState, message: PtpMessage, timestamp: float
    ) -> None:
        origin_ns = message.origin_timestamp_ns
        if origin_ns is None:
            return
        port_number = message.port_number
        previous = state.last_follow_up_origin_by_port.get(port_number)
        state.last_follow_up_origin_by_port[port_number] = origin_ns
        if previous is None:
            return
        state.origin_interval_checks += 1
        actual = timestamp_delta_ns(origin_ns, previous) / 1_000_000_000.0
        lower = self.config.sync_interval * (1.0 - self.config.tolerance)
        upper = self.config.sync_interval * (1.0 + self.config.tolerance)
        if actual < lower or actual > upper:
            state.timing_errors.append(
                TimingError(
                    kind="sync_follow_up_origin",
                    message_type=FOLLOW_UP,
                    timestamp=timestamp,
                    expected=self.config.sync_interval,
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
