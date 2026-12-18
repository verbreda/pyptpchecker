"""Common header consistency checks."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Set, Tuple

from ..model import HeaderFieldMismatch, PtpMessage


@dataclass
class HeaderFieldState:
    major_sdo_id: int
    minor_version_ptp: int
    domain_number: int
    version_ptp: int
    messages: int = 1
    mismatches: List[HeaderFieldMismatch] = field(default_factory=list)
    mismatched_fields: Set[str] = field(default_factory=set)
    domains_seen: Set[int] = field(default_factory=set)


class HeaderAnalyzer:
    def __init__(self) -> None:
        # Per clock identity (back-compat / requirement: consistent per clock).
        self.states: Dict[bytes, HeaderFieldState] = {}
        # Per (domain, clock identity) for cross-checking messages within same domain.
        self.domain_states: Dict[Tuple[int, bytes], HeaderFieldState] = {}

    def observe(self, message: PtpMessage, timestamp: float) -> None:
        self._observe_state(self.states, message.clock_identity, message, timestamp)
        self._observe_state(
            self.domain_states,
            (message.domain, message.clock_identity),
            message,
            timestamp,
        )

    def _observe_state(self, store, key, message: PtpMessage, timestamp: float) -> None:
        state = store.get(key)
        if state is None:
            store[key] = HeaderFieldState(
                major_sdo_id=message.major_sdo_id,
                minor_version_ptp=message.minor_version_ptp,
                domain_number=message.domain,
                version_ptp=message.version,
                domains_seen={message.domain},
            )
            return

        state.messages += 1
        values = (
            ("majorSdoId", state.major_sdo_id, message.major_sdo_id),
            ("minorVersionPtp", state.minor_version_ptp, message.minor_version_ptp),
            ("domainNumber", state.domain_number, message.domain),
            ("versionPTP", state.version_ptp, message.version),
        )
        state.domains_seen.add(message.domain)
        for field_name, expected, actual in values:
            if expected == actual or field_name in state.mismatched_fields:
                continue
            state.mismatched_fields.add(field_name)
            state.mismatches.append(
                HeaderFieldMismatch(
                    field=field_name,
                    expected=expected,
                    actual=actual,
                    timestamp=timestamp,
                    sequence_id=message.sequence_id,
                    message_type=message.message_type,
                    clock_identity=message.clock_identity,
                    port_number=message.port_number,
                )
            )

    @property
    def mismatch_count(self) -> int:
        return sum(len(s.mismatches) for s in self.states.values())

    @property
    def inconsistent_clock_count(self) -> int:
        return sum(1 for s in self.states.values() if s.mismatches)
