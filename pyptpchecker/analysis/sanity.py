"""Message structure sanity checks: declared lengths and correctionField."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Tuple

from ..config import AnalysisConfig
from ..model import (
    RESERVED_MESSAGE_TYPES,
    ProtocolError,
    PtpMessage,
    expected_message_length,
    message_type_name,
    minimum_message_length,
)


@dataclass
class SanityState:
    """Per (domain, clock identity) message sanity state."""

    messages: int = 0
    length_errors: List[ProtocolError] = field(default_factory=list)
    correction_errors: List[ProtocolError] = field(default_factory=list)
    identity_warnings: List[ProtocolError] = field(default_factory=list)


class MessageSanityAnalyzer:
    """Checks messageLength/body size per message type and correctionField."""

    def __init__(self, config: AnalysisConfig) -> None:
        self.config = config
        self.states: Dict[Tuple[int, bytes], SanityState] = {}

    def observe(self, message: PtpMessage, timestamp: float) -> None:
        key = (message.domain, message.clock_identity)
        state = self.states.setdefault(key, SanityState())
        state.messages += 1

        self._check_length(state, message, timestamp)
        self._check_correction(state, message, timestamp)
        self._check_identity(state, message, timestamp)

    def _check_length(
        self, state: SanityState, message: PtpMessage, timestamp: float
    ) -> None:
        declared = message.message_length
        expected = expected_message_length(message.message_type)
        minimum = minimum_message_length(message.message_type)
        detail = None

        if expected is not None:
            if declared != expected:
                detail = (
                    f"{message_type_name(message.message_type)} "
                    f"messageLength {declared} != expected {expected} bytes"
                )
        elif minimum is not None:
            if declared < minimum:
                detail = (
                    f"{message_type_name(message.message_type)} "
                    f"messageLength {declared} < minimum {minimum} bytes"
                )

        if detail is not None:
            state.length_errors.append(
                ProtocolError(
                    kind="message_length",
                    message_type=message.message_type,
                    timestamp=timestamp,
                    sequence_id=message.sequence_id,
                    detail=(
                        f"{detail} (seq {message.sequence_id}, "
                        f"port {message.port_number})"
                    ),
                    source_clock_identity=message.clock_identity,
                    source_port_number=message.port_number,
                )
            )

    def _check_correction(
        self, state: SanityState, message: PtpMessage, timestamp: float
    ) -> None:
        correction_ns = message.correction_field_ns
        limit_ns = self.config.correction_limit_ns
        if abs(correction_ns) <= limit_ns:
            return
        state.correction_errors.append(
            ProtocolError(
                kind="correction_range",
                message_type=message.message_type,
                timestamp=timestamp,
                sequence_id=message.sequence_id,
                detail=(
                    f"{message_type_name(message.message_type)} seq "
                    f"{message.sequence_id}: correctionField "
                    f"{correction_ns:.3f} ns exceeds sanity limit "
                    f"+/-{limit_ns:.0f} ns"
                ),
                source_clock_identity=message.clock_identity,
                source_port_number=message.port_number,
            )
        )

    def _check_identity(
        self, state: SanityState, message: PtpMessage, timestamp: float
    ) -> None:
        if message.clock_identity == b"\x00" * 8:
            state.identity_warnings.append(
                ProtocolError(
                    kind="zero_clock_identity",
                    message_type=message.message_type,
                    timestamp=timestamp,
                    sequence_id=message.sequence_id,
                    detail=(
                        f"{message_type_name(message.message_type)} seq "
                        f"{message.sequence_id}: source clockIdentity is zero"
                    ),
                    source_port_number=message.port_number,
                )
            )
        if message.port_number == 0:
            state.identity_warnings.append(
                ProtocolError(
                    kind="zero_port_number",
                    message_type=message.message_type,
                    timestamp=timestamp,
                    sequence_id=message.sequence_id,
                    detail=(
                        f"{message_type_name(message.message_type)} seq "
                        f"{message.sequence_id}: source portNumber is zero"
                    ),
                    source_clock_identity=message.clock_identity,
                )
            )
        if message.message_type in RESERVED_MESSAGE_TYPES:
            state.identity_warnings.append(
                ProtocolError(
                    kind="reserved_message_type",
                    message_type=message.message_type,
                    timestamp=timestamp,
                    sequence_id=message.sequence_id,
                    detail=(
                        f"reserved messageType "
                        f"{message.message_type} seq {message.sequence_id}"
                    ),
                    source_clock_identity=message.clock_identity,
                    source_port_number=message.port_number,
                )
            )

    @property
    def message_count(self) -> int:
        return sum(state.messages for state in self.states.values())

    @property
    def length_error_count(self) -> int:
        return sum(len(state.length_errors) for state in self.states.values())

    @property
    def correction_error_count(self) -> int:
        return sum(
            len(state.correction_errors) for state in self.states.values()
        )

    @property
    def identity_warning_count(self) -> int:
        return sum(
            len(state.identity_warnings)
            for state in self.states.values()
        )

    @property
    def error_count(self) -> int:
        return self.length_error_count + self.correction_error_count

    @property
    def warning_count(self) -> int:
        return self.identity_warning_count
