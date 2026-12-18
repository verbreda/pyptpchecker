"""Announce message validation (per domain/clock/port)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from ..config import AnalysisConfig
from ..model import (
    ANNOUNCE,
    ProtocolError,
    PtpMessage,
    TimingError,
    format_clock_identity,
)
from .common import resolve_interval


@dataclass
class AnnounceState:
    count: int = 0
    last_log_interval: Optional[int] = None
    last_sequence: Optional[int] = None
    last_timestamp: Optional[float] = None
    interval_checks: int = 0
    expected_interval: Optional[float] = None
    interval_source: str = "config"
    interval_log: Optional[int] = None
    last_gm_identity: Optional[bytes] = None
    last_steps_removed: Optional[int] = None
    last_time_source: Optional[int] = None
    last_priority1: Optional[int] = None
    last_clock_class: Optional[int] = None
    last_clock_accuracy: Optional[int] = None
    last_offset_scaled_log_variance: Optional[int] = None
    last_priority2: Optional[int] = None
    timing_errors: List[TimingError] = field(default_factory=list)
    protocol_errors: List[str] = field(default_factory=list)
    sequence_warnings: List[ProtocolError] = field(default_factory=list)

    @property
    def bmca_tuple(self):
        # Lower is better for the BMCA dataset comparison fields.
        if None in (
            self.last_priority1,
            self.last_clock_class,
            self.last_clock_accuracy,
            self.last_offset_scaled_log_variance,
            self.last_priority2,
            self.last_gm_identity,
        ):
            return None
        return (
            self.last_priority1,
            self.last_clock_class,
            self.last_clock_accuracy,
            self.last_offset_scaled_log_variance,
            self.last_priority2,
            self.last_gm_identity,
            self.last_steps_removed if self.last_steps_removed is not None else 0xFFFF,
        )


class AnnounceAnalyzer:
    """Checks Announce interval/consistency.

    - Validates observed interval against logMessageInterval (log2 seconds).
    - Flags logMessageInterval/body field changes on same (domain,clock,port).
    - Cross-checks Announce version/domain/header consistency is handled by
      HeaderAnalyzer; this analyzer focuses on Announce-specific fields.
    """

    def __init__(self, config: AnalysisConfig) -> None:
        self.config = config
        self.states: Dict[Tuple[int, bytes, int], AnnounceState] = {}

    def selected_master(self, domain: int = 0) -> Optional[bytes]:
        """Best BMCA candidate on a domain from observed Announces.

        Uses Announce dataset fields (priority1, clockClass, clockAccuracy,
        offsetScaledLogVariance, priority2, grandmasterIdentity, stepsRemoved).
        Returns the selected source clock identity, or None when insufficient.
        """

        best_key = None
        best_clock = None
        for (d, clock_identity, _port), state in self.states.items():
            if d != domain:
                continue
            bmca = state.bmca_tuple
            if bmca is None:
                continue
            if best_key is None or bmca < best_key:
                best_key = bmca
                best_clock = clock_identity
        return best_clock

    def observe(self, message: PtpMessage, timestamp: float) -> None:
        if message.message_type != ANNOUNCE:
            return
        key = (message.domain, message.clock_identity, message.port_number)
        state = self.states.setdefault(key, AnnounceState())
        state.count += 1
        if state.last_sequence is not None:
            expected_sequence = (state.last_sequence + 1) & 0xFFFF
            if message.sequence_id != expected_sequence:
                state.sequence_warnings.append(
                    ProtocolError(
                        kind="announce_sequence",
                        message_type=ANNOUNCE,
                        timestamp=timestamp,
                        sequence_id=message.sequence_id,
                        detail=(
                            f"Announce seq {message.sequence_id} on port "
                            f"{message.port_number}: expected "
                            f"{expected_sequence}"
                        ),
                        source_clock_identity=message.clock_identity,
                        source_port_number=message.port_number,
                    )
                )
        state.last_sequence = message.sequence_id

        # Cross-check against scope/common fields.
        if message.version != 2:
            state.protocol_errors.append(
                f"Announce versionPTP {message.version} != 2 on port "
                f"{message.port_number}"
            )

        if state.last_log_interval is None:
            state.last_log_interval = message.log_message_interval
        elif message.log_message_interval != state.last_log_interval:
            state.protocol_errors.append(
                f"Announce logMessageInterval changed from {state.last_log_interval} "
                f"to {message.log_message_interval} on port {message.port_number}"
            )
            state.last_log_interval = message.log_message_interval

        # Announce-specific body consistency (when parsed).
        gm = message.announce_grandmaster_identity
        if gm is not None:
            if state.last_gm_identity is None:
                state.last_gm_identity = gm
            elif gm != state.last_gm_identity:
                state.protocol_errors.append(
                    "Announce grandmasterIdentity changed from "
                    f"{format_clock_identity(state.last_gm_identity)} to "
                    f"{format_clock_identity(gm)} on port {message.port_number}"
                )
                state.last_gm_identity = gm
        if message.announce_steps_removed is not None:
            if state.last_steps_removed is None:
                state.last_steps_removed = message.announce_steps_removed
            elif message.announce_steps_removed != state.last_steps_removed:
                state.protocol_errors.append(
                    "Announce stepsRemoved changed from "
                    f"{state.last_steps_removed} to {message.announce_steps_removed} "
                    f"on port {message.port_number}"
                )
                state.last_steps_removed = message.announce_steps_removed
        if message.announce_time_source is not None:
            if state.last_time_source is None:
                state.last_time_source = message.announce_time_source
            elif message.announce_time_source != state.last_time_source:
                state.protocol_errors.append(
                    "Announce timeSource changed from "
                    f"0x{state.last_time_source:02x} to "
                    f"0x{message.announce_time_source:02x} "
                    f"on port {message.port_number}"
                )
                state.last_time_source = message.announce_time_source
        for attr, msg_attr in (
            ("last_priority1", "announce_priority1"),
            ("last_clock_class", "announce_clock_class"),
            ("last_clock_accuracy", "announce_clock_accuracy"),
            (
                "last_offset_scaled_log_variance",
                "announce_offset_scaled_log_variance",
            ),
            ("last_priority2", "announce_priority2"),
        ):
            value = getattr(message, msg_attr)
            if value is not None:
                setattr(state, attr, value)

        expected, source = resolve_interval(
            message.log_message_interval,
            1.0,
            self.config.auto_interval,
        )
        state.expected_interval = expected
        state.interval_source = source
        state.interval_log = message.log_message_interval
        if state.last_timestamp is not None:
            state.interval_checks += 1
            actual = timestamp - state.last_timestamp
            lower = expected * (1.0 - self.config.tolerance)
            upper = expected * (1.0 + self.config.tolerance)
            if actual < lower or actual > upper:
                state.timing_errors.append(
                    TimingError(
                        kind="announce_interval",
                        message_type=ANNOUNCE,
                        timestamp=timestamp,
                        expected=expected,
                        actual=actual,
                        tolerance=self.config.tolerance,
                        source_clock_identity=message.clock_identity,
                        source_port_number=message.port_number,
                    )
                )
        state.last_timestamp = timestamp

    def finalize(self, now: float) -> None:
        return

    @property
    def count(self) -> int:
        return sum(s.count for s in self.states.values())

    @property
    def interval_count(self) -> int:
        return sum(s.interval_checks for s in self.states.values())

    @property
    def timing_error_count(self) -> int:
        return sum(len(s.timing_errors) for s in self.states.values())

    @property
    def protocol_error_count(self) -> int:
        return sum(len(s.protocol_errors) for s in self.states.values())
