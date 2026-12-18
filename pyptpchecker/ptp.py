"""Layer-2 PTP parsing and per-clock statistics.

This module is the compatibility facade; implementation is split across:
- model.py: constants and data model
- parse.py: Ethernet/VLAN + PTP header parsing
- analysis/*: per-check analyzers
- config.py: AnalysisConfig
"""

from __future__ import annotations

from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Set, Tuple

from .analysis import (
    AnnounceAnalyzer,
    AnnounceState,
    HeaderAnalyzer,
    HeaderFieldState,
    MessageSanityAnalyzer,
    PdelayAnalyzer,
    PdelayMeasurement,
    PdelayState,
    PdelayTimestampState,
    PdelayTwoStepState,
    SanityState,
    SyncAnalyzer,
    SyncOffsetMeasurement,
    SyncState,
)
from .config import AnalysisConfig
from .model import (
    ETHERTYPE_PTP,
    FOLLOW_UP_TIMEOUT,
    INTERVAL_TOLERANCE,
    PDELAY_INTERVAL,
    PTP_VERSION_2,
    SUPPORTED_VERSION,
    SYNC_INTERVAL,
    VLAN_TPIDS,
    PtpMessage,
    format_clock_identity,
    message_type_name,
    ordered_message_types,
)
from .parse import parse_ptp_header, ptp_payload_offset
from .pcap import DLT_EN10MB, DLT_LINUX_SLL, DLT_LINUX_SLL2

# Re-exports for compatibility.
FOLLOW_UP = 8
PDELAY_REQ = 2
PDELAY_RESP = 3
PDELAY_RESP_FOLLOW_UP = 10
PTP_FLAG_TWO_STEP = 0x0200
SYNC = 0

__all__ = [
    "AnalysisConfig",
    "ClockStats",
    "DLT_EN10MB",
    "DLT_LINUX_SLL",
    "DLT_LINUX_SLL2",
    "FOLLOW_UP",
    "PDELAY_REQ",
    "PDELAY_RESP",
    "PDELAY_RESP_FOLLOW_UP",
    "PTP_FLAG_TWO_STEP",
    "PtpStats",
    "SYNC",
    "default_ptp_filter",
    "format_clock_identity",
    "message_type_name",
    "parse_ptp_header",
    "ptp_payload_offset",
]

# Back-compat names
PTP_VERSION_1588_2008 = PTP_VERSION_2
_VLAN_TPIDS = VLAN_TPIDS

_FILTER_LAYOUTS = {
    DLT_EN10MB: ([12, 16, 20, 24], [12, 16, 20]),
    DLT_LINUX_SLL: ([14, 18, 22, 26], [14, 18, 22]),
    DLT_LINUX_SLL2: ([0, 22, 26, 30], [0, 22, 26]),
}


def _tpid_check(offset: int) -> str:
    return "(" + " or ".join(
        f"ether[{offset}:2] = 0x{tpid:04x}" for tpid in sorted(VLAN_TPIDS)
    ) + ")"


def default_ptp_filter(linktype: int) -> Optional[str]:
    """Return a BPF filter matching layer-2 PTP for ``linktype``."""

    layout = _FILTER_LAYOUTS.get(linktype)
    if layout is None:
        return None
    ethertype_offsets, tag_offsets = layout

    branches = [f"ether[{ethertype_offsets[0]}:2] = 0x{ETHERTYPE_PTP:04x}"]
    for depth in range(1, len(ethertype_offsets)):
        conditions = " and ".join(_tpid_check(tag_offsets[i]) for i in range(depth))
        branches.append(
            f"({conditions} and "
            f"ether[{ethertype_offsets[depth]}:2] = 0x{ETHERTYPE_PTP:04x})"
        )
    return " or ".join(branches)


def _timestamp_delta_ns(current: int, previous: int) -> int:
    return current - previous


def _be16(frame: bytes, offset: int) -> int:
    return int.from_bytes(frame[offset : offset + 2], "big")


@dataclass
class ClockStats:
    """Aggregated counters for a single clock identity."""

    clock_identity: bytes
    tx: Counter = field(default_factory=Counter)
    last_sequence: Dict[int, int] = field(default_factory=dict)
    domains: Set[int] = field(default_factory=set)
    ports: Set[int] = field(default_factory=set)
    versions: Set[int] = field(default_factory=set)
    first_seen: float = 0.0
    last_seen: float = 0.0

    @property
    def name(self) -> str:
        return format_clock_identity(self.clock_identity)

    @property
    def total_tx(self) -> int:
        return sum(self.tx.values())


# Back-compat pending-state names used by older imports/tests (if any).
@dataclass
class PendingPdelay:
    sequence: int
    timestamp: float
    response_seen: bool = False
    followup_seen: bool = False
    responder_clock_identity: Optional[bytes] = None
    responder_port_number: Optional[int] = None
    response_two_step: Optional[bool] = None
    response_receipt_timestamp_ns: Optional[int] = None


@dataclass
class PendingFollowUp:
    sequence: int
    timestamp: float
    port_number: int = 1
    followup_seen: bool = False
    timeout_reported: bool = False


@dataclass
class PendingSync:
    sequence: int
    timestamp: float
    port_number: int = 1
    two_step: bool = False
    followup_seen: bool = False
    timeout_reported: bool = False


class PtpStats:
    """Accumulate PTP messages and derive per-clock TX/RX/check results.

    Supports multiple clock identities and multiple domains in the same capture.
    Checks are evaluated per (domain, clockIdentity, portNumber) where applicable.
    """

    def __init__(
        self,
        domains: Optional[Iterable[int]] = None,
        *,
        sync_interval: float = SYNC_INTERVAL,
        pdelay_interval: float = PDELAY_INTERVAL,
        follow_up_timeout: float = FOLLOW_UP_TIMEOUT,
        tolerance: float = INTERVAL_TOLERANCE,
        correction_limit_ns: float = 1_000_000_000.0,
        auto_interval: bool = True,
        config: Optional[AnalysisConfig] = None,
        on_pdelay_measurement=None,
        on_sync_offset=None,
    ) -> None:
        if config is None:
            config = AnalysisConfig(
                sync_interval=float(sync_interval),
                pdelay_interval=float(pdelay_interval),
                follow_up_timeout=float(follow_up_timeout),
                tolerance=float(tolerance),
                correction_limit_ns=float(correction_limit_ns),
                auto_interval=bool(auto_interval),
                domains=set(domains) if domains else None,
            )
        elif domains is not None:
            config = config.with_domains(set(domains))
        self.config = config
        self.domains: Optional[Set[int]] = (
            set(config.domains) if config.domains else None
        )
        self.sync_interval = float(config.sync_interval)
        self.pdelay_interval = float(config.pdelay_interval)
        self.follow_up_timeout = float(config.follow_up_timeout)
        self.tolerance = float(config.tolerance)

        self.frames = 0
        self.ptp_messages = 0
        self.non_ptp = 0
        self.malformed = 0
        self.unsupported_version = 0
        self.filtered_domain = 0
        self.by_type: Counter = Counter()
        # Keyed by clock_identity for compatibility. Multiple masters are
        # naturally supported. Domain+port is included in per-port check keys,
        # so multiple domains can be analyzed in the same capture.
        self.clocks: "OrderedDict[bytes, ClockStats]" = OrderedDict()
        # Also track (domain, clock_identity) records for multi-domain reporting.
        self.clock_records: "OrderedDict[Tuple[int, bytes], ClockStats]" = (
            OrderedDict()
        )
        self.first_timestamp: Optional[float] = None
        self.last_timestamp: Optional[float] = None

        self.header = HeaderAnalyzer()
        # Pdelay analyzer first: the Sync analyzer uses its path-delay
        # estimates to correct the slave-master offset.
        self.pdelay_analyzer = PdelayAnalyzer(
            config, on_measurement=on_pdelay_measurement
        )
        self.sync_analyzer = SyncAnalyzer(
            config,
            path_delay_lookup=self.pdelay_analyzer.latest_path_delay_ns,
            on_offset=on_sync_offset,
        )
        self.announce_analyzer = AnnounceAnalyzer(config)
        self.sanity_analyzer = MessageSanityAnalyzer(config)

        # Port-keyed last sequence/timestamp for interval/sequence checks.
        # Key includes domain so multiple domains can coexist.
        self.port_last_sequence: Dict[Tuple[int, bytes, int], Dict[int, int]] = {}
        self.port_last_timestamps: Dict[Tuple[int, bytes, int], Dict[int, float]] = {}

        # Back-compat state names exposed to render/tests.
        self.pdelay_unmatched_responses = 0
        self.pdelay_unmatched_followups = 0
        self.pdelay_unparsed = 0
        self.sync_unmatched_followups = 0

    # Expose analyzer state in the old attribute shape.
    @property
    def header_fields(self) -> Dict[bytes, HeaderFieldState]:
        return self.header.states

    @property
    def sync(self) -> Dict[bytes, SyncState]:
        # Back-compat view keyed by clock identity. If multiple domains were seen
        # for the same clock, expose the first; domain-specific view is available
        # via sync_by_domain.
        out: Dict[bytes, SyncState] = {}
        for (domain, clock), state in self.sync_analyzer.states.items():
            out.setdefault(clock, state)
        return out

    @property
    def sync_by_domain(self) -> Dict[Tuple[int, bytes], SyncState]:
        return self.sync_analyzer.states

    @property
    def pdelay(self) -> Dict[bytes, PdelayState]:
        out: Dict[bytes, PdelayState] = {}
        for (domain, clock), state in self.pdelay_analyzer.states.items():
            out.setdefault(clock, state)
        return out

    @property
    def pdelay_by_domain(self) -> Dict[Tuple[int, bytes], PdelayState]:
        return self.pdelay_analyzer.states

    @property
    def pdelay_two_step(self) -> Dict[bytes, PdelayTwoStepState]:
        out: Dict[bytes, PdelayTwoStepState] = {}
        for (domain, clock), state in self.pdelay_analyzer.two_step.items():
            out.setdefault(clock, state)
        return out

    @property
    def pdelay_timestamps(self) -> Dict[bytes, PdelayTimestampState]:
        out: Dict[bytes, PdelayTimestampState] = {}
        for (domain, clock), state in self.pdelay_analyzer.timestamps.items():
            out.setdefault(clock, state)
        return out

    @property
    def pdelay_measurements(self) -> List[PdelayMeasurement]:
        """All completed Pdelay exchanges with delay/rate-ratio estimates."""
        out: List[PdelayMeasurement] = []
        for state in self.pdelay_analyzer.states.values():
            out.extend(state.measurements)
        return out

    def pdelay_measurements_for(self, clock_identity: bytes) -> List[PdelayMeasurement]:
        """Completed Pdelay exchanges where ``clock_identity`` is the requester."""
        out: List[PdelayMeasurement] = []
        for (domain, requester), state in self.pdelay_analyzer.states.items():
            if requester != clock_identity:
                continue
            out.extend(state.measurements)
        return out

    @property
    def sync_offsets(self) -> List[SyncOffsetMeasurement]:
        """Slave-master offset estimates for all matched Sync/Follow_Up pairs."""
        out: List[SyncOffsetMeasurement] = []
        for state in self.sync_analyzer.states.values():
            out.extend(state.offsets)
        return out

    def sync_offsets_for(
        self, clock_identity: bytes
    ) -> List[SyncOffsetMeasurement]:
        """Offset estimates for Sync/Follow_Up pairs sent by a given clock."""
        out: List[SyncOffsetMeasurement] = []
        for (domain, clock), state in self.sync_analyzer.states.items():
            if clock != clock_identity:
                continue
            out.extend(state.offsets)
        return out

    @property
    def announce(self) -> Dict[Tuple[int, bytes, int], AnnounceState]:
        return self.announce_analyzer.states

    @property
    def message_sanity(self) -> Dict[Tuple[int, bytes], SanityState]:
        return self.sanity_analyzer.states

    @property
    def message_sanity_message_count(self) -> int:
        return self.sanity_analyzer.message_count

    @property
    def message_length_error_count(self) -> int:
        return self.sanity_analyzer.length_error_count

    @property
    def correction_error_count(self) -> int:
        return self.sanity_analyzer.correction_error_count

    @property
    def message_sanity_error_count(self) -> int:
        return self.sanity_analyzer.error_count

    @property
    def announce_count(self) -> int:
        return self.announce_analyzer.count

    @property
    def announce_interval_count(self) -> int:
        return self.announce_analyzer.interval_count

    @property
    def announce_timing_error_count(self) -> int:
        return self.announce_analyzer.timing_error_count

    @property
    def announce_protocol_error_count(self) -> int:
        return self.announce_analyzer.protocol_error_count

    def selected_master(self, domain: int = 0) -> Optional[bytes]:
        return self.announce_analyzer.selected_master(domain)

    def add_frame(
        self,
        frame: bytes,
        linktype: int,
        timestamp: float,
        timestamp_ns: Optional[int] = None,
    ) -> None:
        """Parse one captured frame and update the counters.

        ``timestamp_ns`` carries the exact integer capture timestamp when the
        caller has one (float seconds cannot represent nanoseconds at epoch
        scale); it defaults to ``timestamp`` converted to nanoseconds.
        """
        if timestamp_ns is None:
            timestamp_ns = round(timestamp * 1_000_000_000)

        self.frames += 1
        if self.first_timestamp is None or timestamp < self.first_timestamp:
            self.first_timestamp = timestamp
        if self.last_timestamp is None or timestamp > self.last_timestamp:
            self.last_timestamp = timestamp

        try:
            offset = ptp_payload_offset(frame, linktype)
            if offset is None:
                self.non_ptp += 1
                return

            message = parse_ptp_header(frame, offset)
            if message is None:
                self.malformed += 1
                return

            if self.domains is not None and message.domain not in self.domains:
                self.filtered_domain += 1
                return

            # Header consistency is checked for all parsed PTP messages in scope.
            self.header.observe(message, timestamp)

            # Announce-specific checks should still see received announce messages
            # (including bad version) for reporting/cross-checks.
            if message.message_type == 11:
                self.announce_analyzer.observe(message, timestamp)

            if message.version != SUPPORTED_VERSION:
                self.unsupported_version += 1
                return

            # Structural checks apply to every in-scope PTPv2 message, even
            # when another check would also report it.
            self.sanity_analyzer.observe(message, timestamp)

            self._add_message(message, timestamp, timestamp_ns)
        finally:
            self._finalize_timeouts(timestamp)

    def _add_message(
        self, message: PtpMessage, timestamp: float, timestamp_ns: int = 0
    ) -> None:
        self.ptp_messages += 1
        self.by_type[message.message_type] += 1

        clock = self.clocks.get(message.clock_identity)
        if clock is None:
            clock = ClockStats(
                clock_identity=message.clock_identity,
                first_seen=timestamp,
                last_seen=timestamp,
            )
            self.clocks[message.clock_identity] = clock
        else:
            if timestamp < clock.first_seen:
                clock.first_seen = timestamp
            if timestamp > clock.last_seen:
                clock.last_seen = timestamp

        clock.tx[message.message_type] += 1
        clock.domains.add(message.domain)
        clock.ports.add(message.port_number)
        clock.versions.add(message.version)

        record_key = (message.domain, message.clock_identity)
        record = self.clock_records.get(record_key)
        if record is None:
            record = ClockStats(
                clock_identity=message.clock_identity,
                first_seen=timestamp,
                last_seen=timestamp,
            )
            self.clock_records[record_key] = record
        else:
            if timestamp < record.first_seen:
                record.first_seen = timestamp
            if timestamp > record.last_seen:
                record.last_seen = timestamp
        record.tx[message.message_type] += 1
        record.domains.add(message.domain)
        record.ports.add(message.port_number)
        record.versions.add(message.version)
        record.last_sequence[message.message_type] = message.sequence_id

        # Port-keyed state includes domain to keep multi-domain captures isolated.
        port_key = (message.domain, message.clock_identity, message.port_number)
        previous_sequence_map = self.port_last_sequence.setdefault(port_key, {})
        previous_timestamp_map = self.port_last_timestamps.setdefault(port_key, {})
        previous_sequence = previous_sequence_map.get(message.message_type)
        previous_timestamp = previous_timestamp_map.get(message.message_type)
        previous_sequence_map[message.message_type] = message.sequence_id
        previous_timestamp_map[message.message_type] = timestamp

        clock.last_sequence[message.message_type] = message.sequence_id

        # Delegate to analyzers. They are responsible for per-port behavior.
        self.sync_analyzer.observe(
            message,
            timestamp,
            previous_sequence,
            previous_timestamp,
            timestamp_ns=timestamp_ns,
        )
        self.pdelay_analyzer.observe(
            message,
            timestamp,
            previous_sequence,
            previous_timestamp,
            timestamp_ns=timestamp_ns,
        )

        # Keep back-compat counters mirrored.
        self.sync_unmatched_followups = self.sync_analyzer.unmatched_followups
        self.pdelay_unmatched_responses = self.pdelay_analyzer.unmatched_responses
        self.pdelay_unmatched_followups = self.pdelay_analyzer.unmatched_followups
        self.pdelay_unparsed = self.pdelay_analyzer.unparsed

    def _finalize_timeouts(self, now: float) -> None:
        self.sync_analyzer.finalize(now)
        self.pdelay_analyzer.finalize(now)

    def finalize(self, timestamp: Optional[float] = None) -> None:
        """Report overdue two-step follow-ups at end of capture."""
        now = self.last_timestamp if timestamp is None else timestamp
        if now is not None:
            self._finalize_timeouts(now)

    def clock_for(
        self, clock_identity: bytes, domain: Optional[int] = None
    ) -> Optional[ClockStats]:
        """Compatibility helper: find a clock by identity (optionally domain)."""
        if domain is not None:
            return self.clock_records.get((domain, clock_identity))
        return self.clocks.get(clock_identity)

    def rx_count(self, clock: ClockStats, message_type: int) -> int:
        """Packets of ``message_type`` this clock received from others."""
        return self.by_type.get(message_type, 0) - clock.tx.get(message_type, 0)

    def rx_total(self, clock: ClockStats) -> int:
        """Total packets this clock received from other clocks."""
        return self.ptp_messages - clock.total_tx

    def message_types(self) -> List[int]:
        types = set(self.by_type)
        for clock in self.clocks.values():
            types.update(clock.tx)
        return ordered_message_types(types)

    # ---- aggregate properties (back-compat for render/JSON/tests) ----
    @property
    def pdelay_request_count(self) -> int:
        return self.pdelay_analyzer.request_count

    @property
    def sync_count(self) -> int:
        return self.sync_analyzer.count

    @property
    def sync_followup_count(self) -> int:
        return self.sync_analyzer.followup_count

    @property
    def sync_error_count(self) -> int:
        return self.sync_analyzer.error_count

    @property
    def sync_interval_count(self) -> int:
        return self.sync_analyzer.interval_count

    @property
    def sync_two_step_count(self) -> int:
        return self.sync_analyzer.two_step_count

    @property
    def sync_two_step_followup_count(self) -> int:
        return self.sync_analyzer.two_step_followup_count

    @property
    def sync_timing_error_count(self) -> int:
        return self.sync_analyzer.timing_error_count

    @property
    def sync_origin_interval_count(self) -> int:
        return self.sync_analyzer.origin_interval_count

    @property
    def sync_origin_error_count(self) -> int:
        return self.sync_analyzer.origin_error_count

    @property
    def sync_protocol_error_count(self) -> int:
        return self.sync_analyzer.protocol_error_count

    @property
    def pdelay_protocol_error_count(self) -> int:
        return self.pdelay_analyzer.protocol_error_count

    @property
    def pdelay_interval_count(self) -> int:
        return self.pdelay_analyzer.interval_count

    @property
    def pdelay_two_step_count(self) -> int:
        return self.pdelay_analyzer.two_step_count

    @property
    def pdelay_two_step_followup_count(self) -> int:
        return self.pdelay_analyzer.two_step_followup_count

    @property
    def pdelay_timing_error_count(self) -> int:
        return self.pdelay_analyzer.timing_error_count

    @property
    def pdelay_request_receipt_interval_count(self) -> int:
        return self.pdelay_analyzer.request_receipt_interval_count

    @property
    def pdelay_response_origin_interval_count(self) -> int:
        return self.pdelay_analyzer.response_origin_interval_count

    @property
    def pdelay_request_receipt_error_count(self) -> int:
        return self.pdelay_analyzer.request_receipt_error_count

    @property
    def pdelay_response_origin_error_count(self) -> int:
        return self.pdelay_analyzer.response_origin_error_count

    @property
    def pdelay_timestamp_error_count(self) -> int:
        return self.pdelay_analyzer.timestamp_error_count

    @property
    def header_field_mismatch_count(self) -> int:
        return self.header.mismatch_count

    @property
    def header_inconsistent_clock_count(self) -> int:
        return self.header.inconsistent_clock_count

    @property
    def total_check_errors(self) -> int:
        return (
            self.pdelay_error_count
            + self.pdelay_timing_error_count
            + self.pdelay_timestamp_error_count
            + self.pdelay_protocol_error_count
            + self.sync_error_count
            + self.sync_timing_error_count
            + self.sync_origin_error_count
            + self.sync_protocol_error_count
            + self.header_field_mismatch_count
            + self.announce_timing_error_count
            + self.announce_protocol_error_count
            + self.message_sanity_error_count
        )

    @property
    def passed(self) -> bool:
        return self.total_check_errors == 0

    @property
    def pdelay_response_count(self) -> int:
        return self.pdelay_analyzer.response_count

    @property
    def pdelay_followup_count(self) -> int:
        return self.pdelay_analyzer.followup_count

    @property
    def pdelay_error_count(self) -> int:
        return self.pdelay_analyzer.error_count

    @property
    def pdelay_checked_count(self) -> int:
        return self.pdelay_response_count + self.pdelay_followup_count

    @property
    def duration(self) -> Optional[float]:
        if self.first_timestamp is None or self.last_timestamp is None:
            return None
        return max(0.0, self.last_timestamp - self.first_timestamp)
