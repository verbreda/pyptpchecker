"""Layer-2 PTP packet parsing and per-clock statistics.

Only PTP frames carried directly in an Ethernet frame (EtherType 0x88F7,
optionally behind 802.1Q / 802.1ad VLAN tags) are considered.  IEEE
1588-2008 (PTPv2) and IEEE 802.1AS (gPTP) use this encapsulation.
"""

from __future__ import annotations

from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Set, Tuple

from .pcap import DLT_EN10MB, DLT_LINUX_SLL, DLT_LINUX_SLL2

ETHERTYPE_PTP = 0x88F7
ETHERTYPE_VLAN = 0x8100
ETHERTYPE_QINQ = 0x88A8
ETHERTYPE_QINQ_OLD = 0x9100
ETHERTYPE_QINQ_OLD2 = 0x9200

_VLAN_TPIDS = frozenset(
    (ETHERTYPE_VLAN, ETHERTYPE_QINQ, ETHERTYPE_QINQ_OLD, ETHERTYPE_QINQ_OLD2)
)
MAX_VLAN_TAGS = 3

PTP_HEADER_SIZE = 34
PTP_VERSION_1588_2008 = 2

#: Kernel-side filter used for live captures.  VLAN-tagged PTP is included
#: because VLAN offloading / qinq setups are common on PTP links.  The
#: filter is generated per link type by :func:`default_ptp_filter`.

# EtherType offsets for untagged packets and for one, two and three VLAN
# tags, plus the offsets of each VLAN tag's TPID.  These are absolute link
# layer offsets, so the filter does not depend on libpcap's stateful
# ``vlan`` keyword (which does not compose well with OR branches).
_FILTER_LAYOUTS = {
    DLT_EN10MB: ([12, 16, 20, 24], [12, 16, 20]),
    DLT_LINUX_SLL: ([14, 18, 22, 26], [14, 18, 22]),
    DLT_LINUX_SLL2: ([0, 22, 26, 30], [0, 22, 26]),
}


def _tpid_check(offset: int) -> str:
    return "(" + " or ".join(
        f"ether[{offset}:2] = 0x{tpid:04x}" for tpid in sorted(_VLAN_TPIDS)
    ) + ")"


def default_ptp_filter(linktype: int) -> Optional[str]:
    """Return a BPF filter matching layer-2 PTP for ``linktype``.

    Returns ``None`` for link types on which PTP over Ethernet cannot
    occur (or whose offsets are unknown); callers should then capture
    without a kernel filter.
    """

    layout = _FILTER_LAYOUTS.get(linktype)
    if layout is None:
        return None
    ethertype_offsets, tag_offsets = layout

    branches = [f"ether[{ethertype_offsets[0]}:2] = 0x{ETHERTYPE_PTP:04x}"]
    for depth in range(1, len(ethertype_offsets)):
        conditions = " and ".join(
            _tpid_check(tag_offsets[i]) for i in range(depth)
        )
        branches.append(
            f"({conditions} and "
            f"ether[{ethertype_offsets[depth]}:2] = 0x{ETHERTYPE_PTP:04x})"
        )
    return " or ".join(branches)


MESSAGE_TYPE_NAMES = {
    0: "Sync",
    1: "Delay_Req",
    2: "Pdelay_Req",
    3: "Pdelay_Resp",
    8: "Follow_Up",
    9: "Delay_Resp",
    10: "Pdelay_Resp_Follow_Up",
    11: "Announce",
    12: "Signaling",
    13: "Management",
}

PDELAY_REQ = 2
PDELAY_RESP = 3
PDELAY_RESP_FOLLOW_UP = 10
SYNC = 0
FOLLOW_UP = 8

PTP_FLAG_TWO_STEP = 0x0200

#: Nominal transmission intervals and tolerances used by the checker.
SYNC_INTERVAL = 0.125
PDELAY_INTERVAL = 1.0
INTERVAL_TOLERANCE = 0.25
FOLLOW_UP_TIMEOUT = 0.010
_FOLLOW_UP_EPSILON = 1e-9

#: Display order groups the event/general messages in a logical way.
MESSAGE_TYPE_ORDER = (0, 8, 1, 9, 2, 3, 10, 11, 12, 13)


def message_type_name(message_type: int) -> str:
    """Return the standard name for a PTP message type."""

    return MESSAGE_TYPE_NAMES.get(message_type, f"Reserved_0x{message_type:X}")


def ordered_message_types(message_types: Iterable[int]) -> List[int]:
    """Order message types for display, keeping unknown types at the end."""

    present = set(message_types)
    known = [mtype for mtype in MESSAGE_TYPE_ORDER if mtype in present]
    unknown = sorted(mtype for mtype in present if mtype not in MESSAGE_TYPE_ORDER)
    return known + unknown


def format_clock_identity(clock_identity: bytes) -> str:
    """Format an 8-byte PTP clockIdentity as colon-separated hex."""

    return ":".join(f"{byte:02x}" for byte in clock_identity)


PTP_TIMESTAMP_MODULUS_NS = (1 << 48) * 1_000_000_000


def _timestamp_delta_ns(current: int, previous: int) -> int:
    difference = current - previous
    if difference < 0:
        # PTP timestamps use a 48-bit seconds field.
        difference += PTP_TIMESTAMP_MODULUS_NS
    return difference


def _be16(frame: bytes, offset: int) -> int:
    return (frame[offset] << 8) | frame[offset + 1]


def ptp_payload_offset(frame: bytes, linktype: int) -> Optional[int]:
    """Return the offset of the PTP payload in ``frame``, or ``None``.

    ``None`` means the frame is not layer-2 PTP (wrong EtherType or a
    link type that cannot carry PTP).  Handles Ethernet, Linux cooked
    captures (SLL/SLL2) and up to three VLAN tags.
    """

    if linktype == DLT_EN10MB:
        if len(frame) < 14:
            return None
        ethertype_offset = 12
    elif linktype == DLT_LINUX_SLL:
        if len(frame) < 16:
            return None
        ethertype_offset = 14
    elif linktype == DLT_LINUX_SLL2:
        if len(frame) < 20:
            return None

        protocol = _be16(frame, 0)
        if protocol == ETHERTYPE_PTP:
            return 20
        if protocol not in _VLAN_TPIDS:
            return None

        # In SLL2 the 20-byte pseudo-header is followed by the VLAN tag
        # itself (TCI + inner EtherType); there is no outer TPID field.
        if len(frame) < 24:
            return None
        ethertype_offset = 22
        for _ in range(MAX_VLAN_TAGS):
            if ethertype_offset + 2 > len(frame):
                return None
            ethertype = _be16(frame, ethertype_offset)
            if ethertype in _VLAN_TPIDS:
                ethertype_offset += 4
                continue
            if ethertype == ETHERTYPE_PTP:
                return ethertype_offset + 2
            return None
        return None
    else:
        return None

    for _ in range(MAX_VLAN_TAGS + 1):
        if ethertype_offset + 2 > len(frame):
            return None
        ethertype = _be16(frame, ethertype_offset)
        if ethertype in _VLAN_TPIDS:
            # TPID, TCI, then the next EtherType.
            if ethertype_offset + 6 > len(frame):
                return None
            ethertype_offset += 4
            continue
        if ethertype == ETHERTYPE_PTP:
            return ethertype_offset + 2
        return None

    return None


@dataclass(frozen=True)
class PtpMessage:
    """Fields from the common PTP header that pyptpchecker needs."""

    message_type: int
    version: int
    minor_version_ptp: int
    domain: int
    clock_identity: bytes
    port_number: int
    sequence_id: int
    message_length: int
    flags: int
    correction_raw: int
    transport_specific: int
    control: int
    log_message_interval: int
    requesting_clock_identity: Optional[bytes] = None
    requesting_port_number: Optional[int] = None
    origin_timestamp_ns: Optional[int] = None
    request_receipt_timestamp_ns: Optional[int] = None
    response_origin_timestamp_ns: Optional[int] = None

    @property
    def type_name(self) -> str:
        return message_type_name(self.message_type)

    @property
    def correction_ns(self) -> float:
        """correctionField in nanoseconds (scaled by 2^-16)."""

        return self.correction_raw / 65536.0

    @property
    def two_step(self) -> bool:
        return bool(self.flags & PTP_FLAG_TWO_STEP)

    @property
    def major_sdo_id(self) -> int:
        return self.transport_specific


def parse_ptp_header(data: bytes, offset: int) -> Optional[PtpMessage]:
    """Parse the 34-byte PTP header at ``offset``.

    Returns ``None`` if the frame is too short or the PTP header is
    invalid (for example a messageLength smaller than the header).
    """

    if offset < 0 or len(data) - offset < PTP_HEADER_SIZE:
        return None

    raw = memoryview(data)[offset : offset + PTP_HEADER_SIZE]
    message_length = int.from_bytes(raw[2:4], "big")
    if message_length < PTP_HEADER_SIZE:
        return None

    log_interval = raw[33]
    if log_interval >= 128:
        log_interval -= 256

    message_type = raw[0] & 0x0F
    requesting_clock_identity = None
    requesting_port_number = None
    if (
        message_type in (PDELAY_RESP, PDELAY_RESP_FOLLOW_UP)
        and message_length >= 54
        and len(data) - offset >= 54
    ):
        requester = memoryview(data)[offset + 44 : offset + 54]
        requesting_clock_identity = bytes(requester[0:8])
        requesting_port_number = int.from_bytes(requester[8:10], "big")

    origin_timestamp_ns = None
    if (
        message_type in (SYNC, FOLLOW_UP)
        and message_length >= 44
        and len(data) - offset >= 44
    ):
        timestamp = memoryview(data)[offset + 34 : offset + 44]
        seconds = int.from_bytes(timestamp[0:6], "big")
        nanoseconds = int.from_bytes(timestamp[6:10], "big")
        if nanoseconds < 1_000_000_000:
            origin_timestamp_ns = seconds * 1_000_000_000 + nanoseconds

    request_receipt_timestamp_ns = None
    response_origin_timestamp_ns = None
    if (
        message_type in (PDELAY_RESP, PDELAY_RESP_FOLLOW_UP)
        and message_length >= 44
        and len(data) - offset >= 44
    ):
        timestamp = memoryview(data)[offset + 34 : offset + 44]
        seconds = int.from_bytes(timestamp[0:6], "big")
        nanoseconds = int.from_bytes(timestamp[6:10], "big")
        if nanoseconds < 1_000_000_000:
            value = seconds * 1_000_000_000 + nanoseconds
            if message_type == PDELAY_RESP:
                request_receipt_timestamp_ns = value
            else:
                response_origin_timestamp_ns = value

    return PtpMessage(
        message_type=message_type,
        transport_specific=raw[0] >> 4,
        version=raw[1] & 0x0F,
        minor_version_ptp=raw[1] >> 4,
        message_length=message_length,
        domain=raw[4],
        flags=int.from_bytes(raw[6:8], "big"),
        correction_raw=int.from_bytes(raw[8:16], "big", signed=True),
        clock_identity=bytes(raw[20:28]),
        port_number=int.from_bytes(raw[28:30], "big"),
        sequence_id=int.from_bytes(raw[30:32], "big"),
        control=raw[32],
        log_message_interval=log_interval,
        requesting_clock_identity=requesting_clock_identity,
        requesting_port_number=requesting_port_number,
        origin_timestamp_ns=origin_timestamp_ns,
        request_receipt_timestamp_ns=request_receipt_timestamp_ns,
        response_origin_timestamp_ns=response_origin_timestamp_ns,
    )


@dataclass
class ClockStats:
    """Per-clock-identity counters."""

    clock_identity: bytes
    first_seen: float
    last_seen: float
    tx: Counter = field(default_factory=Counter)
    domains: Set[int] = field(default_factory=set)
    ports: Set[int] = field(default_factory=set)
    versions: Set[int] = field(default_factory=set)
    last_sequence: Dict[int, int] = field(default_factory=dict)

    @property
    def name(self) -> str:
        return format_clock_identity(self.clock_identity)

    @property
    def total_tx(self) -> int:
        return sum(self.tx.values())


@dataclass(frozen=True)
class SequenceError:
    """A sequence-number check that failed for a message exchange."""

    kind: str  # "request", "response" or "follow_up"
    message_type: int
    expected: Optional[int]
    actual: int
    timestamp: float
    source_clock_identity: Optional[bytes] = None
    source_port_number: Optional[int] = None

    def describe(self) -> str:
        name = message_type_name(self.message_type)
        suffix = (
            f" (port {self.source_port_number})"
            if self.source_port_number is not None
            else ""
        )
        if self.expected is None:
            return f"{name}: unexpected sequence {self.actual}{suffix}"
        return (
            f"{name}: expected {self.expected}, got {self.actual}{suffix}"
        )


@dataclass(frozen=True)
class ProtocolError:
    """A non-sequence, non-timing PTP exchange error."""

    kind: str
    message_type: int
    timestamp: float
    sequence_id: int
    detail: str
    source_clock_identity: Optional[bytes] = None
    source_port_number: Optional[int] = None

    def describe(self) -> str:
        return self.detail


@dataclass(frozen=True)
class HeaderFieldMismatch:
    """A PTP common-header field that differs between messages."""

    field: str
    expected: int
    actual: int
    timestamp: float
    sequence_id: int
    message_type: int

    def describe(self) -> str:
        return f"{self.field}: expected {self.expected}, got {self.actual}"


@dataclass
class HeaderFieldState:
    """Observed common-header values for one clock identity."""

    major_sdo_id: int
    minor_version_ptp: int
    domain_number: int
    version_ptp: int
    messages: int = 1
    mismatches: List[HeaderFieldMismatch] = field(default_factory=list)
    mismatched_fields: Set[str] = field(default_factory=set)


@dataclass(frozen=True)
class TimingError:
    """A timing check that failed for a transmitted PTP message."""

    kind: str
    message_type: int
    timestamp: float
    expected: float
    actual: Optional[float]
    tolerance: Optional[float] = None
    sequence_id: Optional[int] = None
    source_clock_identity: Optional[bytes] = None
    source_port_number: Optional[int] = None

    def describe(self) -> str:
        suffix = (
            f" (port {self.source_port_number})"
            if self.source_port_number is not None
            else ""
        )
        if self.kind in ("sync_interval", "pdelay_interval"):
            label = "Sync" if self.kind == "sync_interval" else "Pdelay_Req"
            tolerance = (
                f" +/-{self.tolerance * 100:.0f}%"
                if self.tolerance is not None
                else ""
            )
            actual = "?" if self.actual is None else f"{self.actual:.3f}"
            return (
                f"{label} interval: expected ~{self.expected:.3f} s"
                f"{tolerance}, got {actual} s{suffix}"
            )

        if self.kind in (
            "pdelay_request_receipt",
            "pdelay_response_origin",
        ):
            label = (
                "Pdelay_Resp requestReceiptTimestamp"
                if self.kind == "pdelay_request_receipt"
                else "Pdelay_Resp_Follow_Up responseOriginTimestamp"
            )
            tolerance = (
                f" +/-{self.tolerance * 100:.0f}%"
                if self.tolerance is not None
                else ""
            )
            actual = "?" if self.actual is None else f"{self.actual:.3f}"
            return (
                f"{label} seq {self.sequence_id}: expected "
                f"~{self.expected:.3f} s{tolerance}, got {actual} s{suffix}"
            )

        if self.kind == "sync_follow_up_origin":
            tolerance = (
                f" +/-{self.tolerance * 100:.0f}%"
                if self.tolerance is not None
                else ""
            )
            actual = "?" if self.actual is None else f"{self.actual:.3f}"
            return (
                f"Sync Follow_Up preciseOriginTimestamp seq "
                f"{self.sequence_id}: expected ~{self.expected:.3f} s"
                f"{tolerance}, got {actual} s{suffix}"
            )

        label = (
            "Sync two-step Follow_Up"
            if self.kind == "sync_follow_up"
            else "Pdelay_Resp Follow_Up"
        )
        if self.actual is None:
            return (
                f"{label} seq {self.sequence_id}: missing within "
                f"{self.expected * 1000:.0f} ms{suffix}"
            )
        return (
            f"{label} seq {self.sequence_id}: arrived after "
            f"{self.actual * 1000:.1f} ms "
            f"(limit {self.expected * 1000:.0f} ms){suffix}"
        )


@dataclass
class PendingPdelay:
    """A transmitted Pdelay_Req that can still receive a response."""

    sequence: int
    timestamp: float
    response_seen: bool = False
    followup_seen: bool = False
    responder_clock_identity: Optional[bytes] = None
    responder_port_number: Optional[int] = None
    response_two_step: Optional[bool] = None
    response_receipt_timestamp_ns: Optional[int] = None


@dataclass
class PdelayState:
    """Pdelay request/response validation state for one requester clock."""

    requests: int = 0
    responses: int = 0
    followups: int = 0
    errors: List[SequenceError] = field(default_factory=list)
    pending_by_port: Dict[int, List[PendingPdelay]] = field(
        default_factory=dict
    )
    timing_errors: List[TimingError] = field(default_factory=list)
    interval_checks: int = 0
    peer_by_port: Dict[int, Tuple[bytes, int]] = field(
        default_factory=dict
    )
    protocol_errors: List["ProtocolError"] = field(default_factory=list)


@dataclass
class PendingFollowUp:
    """A transmitted two-step response waiting for its Follow_Up."""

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
    pending_by_port: Dict[int, List[PendingFollowUp]] = field(
        default_factory=dict
    )


@dataclass
class PdelayTimestampState:
    """Pdelay response body timestamp progression for one clock."""

    request_receipt_checks: int = 0
    response_origin_checks: int = 0
    last_request_receipt_by_port: Dict[int, int] = field(
        default_factory=dict
    )
    last_response_origin_by_port: Dict[int, int] = field(
        default_factory=dict
    )
    errors: List[TimingError] = field(default_factory=list)


@dataclass
class PendingSync:
    """A transmitted Sync that can still receive a Follow_Up."""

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
    pending_by_port: Dict[int, List[PendingSync]] = field(
        default_factory=dict
    )
    timing_errors: List[TimingError] = field(default_factory=list)
    interval_checks: int = 0
    two_step_syncs: int = 0
    two_step_followups: int = 0
    origin_interval_checks: int = 0
    last_follow_up_origin_by_port: Dict[int, int] = field(
        default_factory=dict
    )
    protocol_errors: List[ProtocolError] = field(default_factory=list)


class PtpStats:
    """Accumulate PTP messages and derive per-clock TX/RX counts.

    TX counts are exact: a message is transmitted by the clock identity
    in its sourcePortIdentity.  RX counts are inferred: a clock receives
    every message of a given type that was sent by another clock seen in
    the same capture.  This is correct for the usual use case (one link
    or a mirror port carrying a shared PTP segment) and needs no
    knowledge of which clock is local.

    The last sequence number sent by each clock is recorded per message
    type.  For Sync/Follow_Up exchanges, every Sync sequence number must be
    the previous Sync sequence plus one, and each Follow_Up must carry the
    sequence number of an outstanding Sync from the same clock.  For Pdelay
    exchanges, the sequence number of every Pdelay_Req must be the previous
    one plus one (modulo 65536), and the Pdelay_Resp and
    Pdelay_Resp_Follow_Up addressed to that requester must carry the
    sequence number of one of its outstanding Pdelay_Req messages.
    """

    def __init__(
        self,
        domains: Optional[Iterable[int]] = None,
        *,
        sync_interval: float = SYNC_INTERVAL,
        pdelay_interval: float = PDELAY_INTERVAL,
        follow_up_timeout: float = FOLLOW_UP_TIMEOUT,
        tolerance: float = INTERVAL_TOLERANCE,
    ) -> None:
        self.domains: Optional[Set[int]] = set(domains) if domains else None
        self.sync_interval = float(sync_interval)
        self.pdelay_interval = float(pdelay_interval)
        self.follow_up_timeout = float(follow_up_timeout)
        self.tolerance = float(tolerance)
        self.frames = 0
        self.ptp_messages = 0
        self.non_ptp = 0
        self.malformed = 0
        self.unsupported_version = 0
        self.filtered_domain = 0
        self.by_type: Counter = Counter()
        self.clocks: "OrderedDict[bytes, ClockStats]" = OrderedDict()
        self.first_timestamp: Optional[float] = None
        self.last_timestamp: Optional[float] = None
        self.pdelay: Dict[bytes, PdelayState] = {}
        self.pdelay_unmatched_responses = 0
        self.pdelay_unmatched_followups = 0
        self.pdelay_unparsed = 0
        self.sync: Dict[bytes, SyncState] = {}
        self.sync_unmatched_followups = 0
        self.pdelay_two_step: Dict[bytes, PdelayTwoStepState] = {}
        self.pdelay_timestamps: Dict[bytes, PdelayTimestampState] = {}
        self.header_fields: Dict[bytes, HeaderFieldState] = {}
        self.port_last_sequence: Dict[
            Tuple[bytes, int], Dict[int, int]
        ] = {}
        self.port_last_timestamps: Dict[
            Tuple[bytes, int], Dict[int, float]
        ] = {}

    def add_frame(self, frame: bytes, linktype: int, timestamp: float) -> None:
        """Parse one captured frame and update the counters."""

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

            self._check_header_fields(message, timestamp)

            if message.version != PTP_VERSION_1588_2008:
                self.unsupported_version += 1
                return

            self._add_message(message, timestamp)
        finally:
            # The arrival of any frame may show that a two-step
            # follow-up is now overdue.
            self._finalize_timeouts(timestamp)

    def _check_header_fields(
        self, message: PtpMessage, timestamp: float
    ) -> None:
        state = self.header_fields.get(message.clock_identity)
        if state is None:
            self.header_fields[message.clock_identity] = HeaderFieldState(
                major_sdo_id=message.major_sdo_id,
                minor_version_ptp=message.minor_version_ptp,
                domain_number=message.domain,
                version_ptp=message.version,
            )
            return

        state.messages += 1
        values = (
            ("majorSdoId", state.major_sdo_id, message.major_sdo_id),
            (
                "minorVersionPtp",
                state.minor_version_ptp,
                message.minor_version_ptp,
            ),
            ("domainNumber", state.domain_number, message.domain),
            ("versionPTP", state.version_ptp, message.version),
        )
        for field_name, expected, actual in values:
            if (
                expected == actual
                or field_name in state.mismatched_fields
            ):
                continue
            state.mismatches.append(
                HeaderFieldMismatch(
                    field=field_name,
                    expected=expected,
                    actual=actual,
                    timestamp=timestamp,
                    sequence_id=message.sequence_id,
                    message_type=message.message_type,
                )
            )
            state.mismatched_fields.add(field_name)

    def _add_message(self, message: PtpMessage, timestamp: float) -> None:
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

        previous_sequence_map = self.port_last_sequence.setdefault(
            (message.clock_identity, message.port_number), {}
        )
        previous_timestamp_map = self.port_last_timestamps.setdefault(
            (message.clock_identity, message.port_number), {}
        )
        previous_sequence = previous_sequence_map.get(
            message.message_type
        )
        previous_timestamp = previous_timestamp_map.get(
            message.message_type
        )
        previous_sequence_map[message.message_type] = message.sequence_id
        previous_timestamp_map[message.message_type] = timestamp

        clock.last_sequence[message.message_type] = message.sequence_id

        self._check_sync_sequence(message, timestamp, previous_sequence)
        self._check_pdelay_sequence(message, timestamp, previous_sequence)
        self._check_pdelay_two_step(message, timestamp)
        self._check_pdelay_timestamp_progression(message, timestamp)
        self._check_interval(message, timestamp, previous_timestamp)

    def _check_sync_sequence(
        self,
        message: PtpMessage,
        timestamp: float,
        previous_sequence: Optional[int],
    ) -> None:
        message_type = message.message_type

        if message_type == SYNC:
            state = self.sync.setdefault(
                message.clock_identity, SyncState()
            )
            state.syncs += 1
            pending = state.pending_by_port.setdefault(
                message.port_number, []
            )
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
            return

        if message_type != FOLLOW_UP:
            return

        state = self.sync.get(message.clock_identity)
        if state is None:
            # No Sync from this clock was seen, so the Follow_Up cannot
            # be checked.
            self.sync_unmatched_followups += 1
            return

        self._check_follow_up_origin(
            state, message, timestamp, message.port_number
        )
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
            (
                entry
                for entry in reversed(pending)
                if entry.sequence == message.sequence_id
            ),
            None,
        )
        if matched is not None:
            matched.followup_seen = True
            if matched.two_step:
                state.two_step_followups += 1
                latency = timestamp - matched.timestamp
                if not matched.timeout_reported and (
                    latency < 0
                    or latency
                    > self.follow_up_timeout + _FOLLOW_UP_EPSILON
                ):
                    state.timing_errors.append(
                        TimingError(
                            kind="sync_follow_up",
                            message_type=SYNC,
                            timestamp=timestamp,
                            expected=self.follow_up_timeout,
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
                            f"Follow_Up seq {message.sequence_id}: "
                            f"unexpected for a one-step Sync on port "
                            f"{message.port_number}"
                        ),
                        source_clock_identity=message.clock_identity,
                        source_port_number=message.port_number,
                    )
                )
            return

        expected = next(
            (
                entry.sequence
                for entry in pending
                if not entry.followup_seen
            ),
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
        self,
        state: SyncState,
        message: PtpMessage,
        timestamp: float,
        port_number: int,
    ) -> None:
        origin_ns = message.origin_timestamp_ns
        if origin_ns is None:
            return

        previous = state.last_follow_up_origin_by_port.get(port_number)
        state.last_follow_up_origin_by_port[port_number] = origin_ns
        if previous is None:
            return

        state.origin_interval_checks += 1
        actual = (
            _timestamp_delta_ns(origin_ns, previous) / 1_000_000_000.0
        )

        tolerance = self.tolerance
        lower = self.sync_interval * (1.0 - tolerance)
        upper = self.sync_interval * (1.0 + tolerance)
        if actual < lower or actual > upper:
            state.timing_errors.append(
                TimingError(
                    kind="sync_follow_up_origin",
                    message_type=FOLLOW_UP,
                    timestamp=timestamp,
                    expected=self.sync_interval,
                    actual=actual,
                    tolerance=tolerance,
                    sequence_id=message.sequence_id,
                    source_clock_identity=message.clock_identity,
                    source_port_number=message.port_number,
                )
            )

    def _check_pdelay_sequence(
        self,
        message: PtpMessage,
        timestamp: float,
        previous_sequence: Optional[int],
    ) -> None:
        message_type = message.message_type

        if message_type == PDELAY_REQ:
            state = self.pdelay.setdefault(
                message.clock_identity, PdelayState()
            )
            state.requests += 1
            pending = state.pending_by_port.setdefault(
                message.port_number, []
            )
            pending.append(
                PendingPdelay(
                    sequence=message.sequence_id,
                    timestamp=timestamp,
                )
            )
            # Keep the queue bounded; Pdelay exchanges are normally
            # completed long before this becomes relevant.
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
            self.pdelay_unparsed += 1
            return

        state = self.pdelay.get(requester)
        if state is None:
            # No Pdelay_Req from this requester was seen in the capture,
            # so the response cannot be checked.
            if message_type == PDELAY_RESP:
                self.pdelay_unmatched_responses += 1
            else:
                self.pdelay_unmatched_followups += 1
            return

        pending = state.pending_by_port.get(requester_port)
        if not pending:
            if message_type == PDELAY_RESP:
                self.pdelay_unmatched_responses += 1
            else:
                self.pdelay_unmatched_followups += 1
            return

        if message_type == PDELAY_RESP:
            state.responses += 1
            kind = "response"
        else:
            state.followups += 1
            kind = "follow_up"

        matched = next(
            (
                entry
                for entry in reversed(pending)
                if entry.sequence == message.sequence_id
            ),
            None,
        )
        if matched is None:
            if message_type == PDELAY_RESP:
                expected = next(
                    (
                        entry.sequence
                        for entry in pending
                        if not entry.response_seen
                    ),
                    pending[0].sequence,
                )
            else:
                expected = next(
                    (
                        entry.sequence
                        for entry in pending
                        if not entry.followup_seen
                    ),
                    pending[0].sequence,
                )
            state.errors.append(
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
            matched.response_receipt_timestamp_ns = (
                message.request_receipt_timestamp_ns
            )

            if source == requester_key:
                state.protocol_errors.append(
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

            expected_peer = state.peer_by_port.get(requester_port)
            if expected_peer is None:
                state.peer_by_port[requester_port] = source
            elif source != expected_peer:
                state.protocol_errors.append(
                    ProtocolError(
                        kind="peer_mismatch",
                        message_type=PDELAY_RESP,
                        timestamp=timestamp,
                        sequence_id=message.sequence_id,
                        detail=(
                            f"Pdelay_Resp seq {message.sequence_id}: "
                            f"expected peer "
                            f"{format_clock_identity(expected_peer[0])} "
                            f"port {expected_peer[1]}, got "
                            f"{format_clock_identity(source[0])} "
                            f"port {source[1]}"
                        ),
                        source_clock_identity=message.clock_identity,
                        source_port_number=message.port_number,
                    )
                )
            return

        matched.followup_seen = True
        if matched.response_seen:
            responder = (
                matched.responder_clock_identity,
                matched.responder_port_number,
            )
            if responder != source:
                state.protocol_errors.append(
                    ProtocolError(
                        kind="follow_up_source",
                        message_type=PDELAY_RESP_FOLLOW_UP,
                        timestamp=timestamp,
                        sequence_id=message.sequence_id,
                        detail=(
                            f"Pdelay_Resp_Follow_Up seq "
                            f"{message.sequence_id}: source differs from "
                            f"Pdelay_Resp"
                        ),
                        source_clock_identity=message.clock_identity,
                        source_port_number=message.port_number,
                    )
                )
            if matched.response_two_step is False:
                state.protocol_errors.append(
                    ProtocolError(
                        kind="unexpected_follow_up",
                        message_type=PDELAY_RESP_FOLLOW_UP,
                        timestamp=timestamp,
                        sequence_id=message.sequence_id,
                        detail=(
                            f"Pdelay_Resp_Follow_Up seq "
                            f"{message.sequence_id}: unexpected for a "
                            "one-step Pdelay_Resp"
                        ),
                        source_clock_identity=message.clock_identity,
                        source_port_number=message.port_number,
                    )
                )

            receipt_ns = matched.response_receipt_timestamp_ns
            origin_ns = message.response_origin_timestamp_ns
            if receipt_ns is not None and origin_ns is not None:
                delta = _timestamp_delta_ns(origin_ns, receipt_ns)
                if delta > (
                    self.follow_up_timeout + _FOLLOW_UP_EPSILON
                ) * 1_000_000_000:
                    state.protocol_errors.append(
                        ProtocolError(
                            kind="pdelay_timestamp_order",
                            message_type=PDELAY_RESP_FOLLOW_UP,
                            timestamp=timestamp,
                            sequence_id=message.sequence_id,
                            detail=(
                                f"Pdelay_Resp_Follow_Up seq "
                                f"{message.sequence_id}: "
                                "responseOriginTimestamp is "
                                f"{delta / 1_000_000.0:.1f} ms after "
                                "requestReceiptTimestamp "
                                f"(limit "
                                f"{self.follow_up_timeout * 1000:.0f} ms)"
                            ),
                            source_clock_identity=message.clock_identity,
                            source_port_number=message.port_number,
                        )
                    )

    def _check_pdelay_two_step(
        self, message: PtpMessage, timestamp: float
    ) -> None:
        message_type = message.message_type

        if message_type == PDELAY_RESP:
            if not message.two_step:
                return
            state = self.pdelay_two_step.setdefault(
                message.clock_identity, PdelayTwoStepState()
            )
            state.responses += 1
            pending = state.pending_by_port.setdefault(
                message.port_number, []
            )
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

        state = self.pdelay_two_step.get(message.clock_identity)
        if state is None:
            return

        pending = state.pending_by_port.get(message.port_number)
        if not pending:
            return

        matched = next(
            (
                entry
                for entry in reversed(pending)
                if entry.sequence == message.sequence_id
            ),
            None,
        )
        if matched is None:
            return

        state.followups += 1
        matched.followup_seen = True
        latency = timestamp - matched.timestamp
        if not matched.timeout_reported and (
            latency < 0 or latency > self.follow_up_timeout + _FOLLOW_UP_EPSILON
        ):
            state.errors.append(
                TimingError(
                    kind="pdelay_follow_up",
                    message_type=PDELAY_RESP,
                    timestamp=timestamp,
                    expected=self.follow_up_timeout,
                    actual=latency,
                    sequence_id=message.sequence_id,
                    source_clock_identity=message.clock_identity,
                    source_port_number=message.port_number,
                )
            )

    def _check_pdelay_timestamp_progression(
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

        state = self.pdelay_timestamps.setdefault(
            message.clock_identity, PdelayTimestampState()
        )
        if message_type == PDELAY_RESP:
            previous = state.last_request_receipt_by_port.get(
                message.port_number
            )
            state.last_request_receipt_by_port[message.port_number] = value
        else:
            previous = state.last_response_origin_by_port.get(
                message.port_number
            )
            state.last_response_origin_by_port[message.port_number] = value

        if previous is None:
            return

        if message_type == PDELAY_RESP:
            state.request_receipt_checks += 1
        else:
            state.response_origin_checks += 1

        actual = _timestamp_delta_ns(value, previous) / 1_000_000_000.0
        tolerance = self.tolerance
        lower = self.pdelay_interval * (1.0 - tolerance)
        upper = self.pdelay_interval * (1.0 + tolerance)
        if actual < lower or actual > upper:
            state.errors.append(
                TimingError(
                    kind=kind,
                    message_type=message_type,
                    timestamp=timestamp,
                    expected=self.pdelay_interval,
                    actual=actual,
                    tolerance=tolerance,
                    sequence_id=message.sequence_id,
                    source_clock_identity=message.clock_identity,
                    source_port_number=message.port_number,
                )
            )

    def _check_interval(
        self,
        message: PtpMessage,
        timestamp: float,
        previous_timestamp: Optional[float],
    ) -> None:
        message_type = message.message_type

        if message_type == SYNC:
            state = self.sync.get(message.clock_identity)
            target = self.sync_interval
            kind = "sync_interval"
        elif message_type == PDELAY_REQ:
            state = self.pdelay.get(message.clock_identity)
            target = self.pdelay_interval
            kind = "pdelay_interval"
        else:
            return

        if state is None or previous_timestamp is None:
            return

        state.interval_checks += 1
        actual = timestamp - previous_timestamp
        lower = target * (1.0 - self.tolerance)
        upper = target * (1.0 + self.tolerance)
        if actual < lower or actual > upper:
            state.timing_errors.append(
                TimingError(
                    kind=kind,
                    message_type=message_type,
                    timestamp=timestamp,
                    expected=target,
                    actual=actual,
                    tolerance=self.tolerance,
                    source_clock_identity=message.clock_identity,
                    source_port_number=message.port_number,
                )
            )

    def _finalize_timeouts(self, now: float) -> None:
        for clock_identity, state in self.sync.items():
            for pending_entries in state.pending_by_port.values():
                for pending in pending_entries:
                    if (
                        pending.two_step
                        and not pending.followup_seen
                        and not pending.timeout_reported
                        and now - pending.timestamp
                        > self.follow_up_timeout + _FOLLOW_UP_EPSILON
                    ):
                        state.timing_errors.append(
                            TimingError(
                                kind="sync_follow_up",
                                message_type=SYNC,
                                timestamp=pending.timestamp,
                                expected=self.follow_up_timeout,
                                actual=None,
                                sequence_id=pending.sequence,
                                source_clock_identity=clock_identity,
                                source_port_number=pending.port_number,
                            )
                        )
                        pending.timeout_reported = True

        for clock_identity, state in self.pdelay_two_step.items():
            for pending_entries in state.pending_by_port.values():
                for pending in pending_entries:
                    if (
                        not pending.followup_seen
                        and not pending.timeout_reported
                        and now - pending.timestamp
                        > self.follow_up_timeout + _FOLLOW_UP_EPSILON
                    ):
                        state.errors.append(
                            TimingError(
                                kind="pdelay_follow_up",
                                message_type=PDELAY_RESP,
                                timestamp=pending.timestamp,
                                expected=self.follow_up_timeout,
                                actual=None,
                                sequence_id=pending.sequence,
                                source_clock_identity=clock_identity,
                                source_port_number=pending.port_number,
                            )
                        )
                        pending.timeout_reported = True

    def finalize(self, timestamp: Optional[float] = None) -> None:
        """Report overdue two-step follow-ups at end of capture."""

        now = self.last_timestamp if timestamp is None else timestamp
        if now is not None:
            self._finalize_timeouts(now)

    def rx_count(self, clock: ClockStats, message_type: int) -> int:
        """Packets of ``message_type`` this clock received from others."""

        return self.by_type.get(message_type, 0) - clock.tx.get(message_type, 0)

    def rx_total(self, clock: ClockStats) -> int:
        """Total packets this clock received from other clocks."""

        return self.ptp_messages - clock.total_tx

    def message_types(self) -> List[int]:
        """All message types observed in the filtered capture."""

        types = set(self.by_type)
        for clock in self.clocks.values():
            types.update(clock.tx)
        return ordered_message_types(types)

    @property
    def pdelay_request_count(self) -> int:
        return sum(state.requests for state in self.pdelay.values())

    @property
    def sync_count(self) -> int:
        return sum(state.syncs for state in self.sync.values())

    @property
    def sync_followup_count(self) -> int:
        return sum(state.followups for state in self.sync.values())

    @property
    def sync_error_count(self) -> int:
        return sum(len(state.errors) for state in self.sync.values())

    @property
    def sync_interval_count(self) -> int:
        return sum(state.interval_checks for state in self.sync.values())

    @property
    def sync_two_step_count(self) -> int:
        return sum(state.two_step_syncs for state in self.sync.values())

    @property
    def sync_two_step_followup_count(self) -> int:
        return sum(
            state.two_step_followups for state in self.sync.values()
        )

    @property
    def sync_timing_error_count(self) -> int:
        return sum(
            len(
                [
                    error
                    for error in state.timing_errors
                    if error.kind != "sync_follow_up_origin"
                ]
            )
            for state in self.sync.values()
        )

    @property
    def sync_origin_interval_count(self) -> int:
        return sum(
            state.origin_interval_checks for state in self.sync.values()
        )

    @property
    def sync_origin_error_count(self) -> int:
        return sum(
            len(
                [
                    error
                    for error in state.timing_errors
                    if error.kind == "sync_follow_up_origin"
                ]
            )
            for state in self.sync.values()
        )

    @property
    def sync_protocol_error_count(self) -> int:
        return sum(
            len(state.protocol_errors) for state in self.sync.values()
        )

    @property
    def pdelay_protocol_error_count(self) -> int:
        return sum(
            len(state.protocol_errors) for state in self.pdelay.values()
        )

    @property
    def pdelay_interval_count(self) -> int:
        return sum(state.interval_checks for state in self.pdelay.values())

    @property
    def pdelay_two_step_count(self) -> int:
        return sum(
            state.responses for state in self.pdelay_two_step.values()
        )

    @property
    def pdelay_two_step_followup_count(self) -> int:
        return sum(
            state.followups for state in self.pdelay_two_step.values()
        )

    @property
    def pdelay_timing_error_count(self) -> int:
        return sum(
            len(state.timing_errors) for state in self.pdelay.values()
        ) + sum(
            len(state.errors) for state in self.pdelay_two_step.values()
        )

    @property
    def pdelay_request_receipt_interval_count(self) -> int:
        return sum(
            state.request_receipt_checks
            for state in self.pdelay_timestamps.values()
        )

    @property
    def pdelay_response_origin_interval_count(self) -> int:
        return sum(
            state.response_origin_checks
            for state in self.pdelay_timestamps.values()
        )

    @property
    def pdelay_request_receipt_error_count(self) -> int:
        return sum(
            1
            for state in self.pdelay_timestamps.values()
            for error in state.errors
            if error.kind == "pdelay_request_receipt"
        )

    @property
    def pdelay_response_origin_error_count(self) -> int:
        return sum(
            1
            for state in self.pdelay_timestamps.values()
            for error in state.errors
            if error.kind == "pdelay_response_origin"
        )

    @property
    def pdelay_timestamp_error_count(self) -> int:
        return sum(
            len(state.errors) for state in self.pdelay_timestamps.values()
        )

    @property
    def header_field_mismatch_count(self) -> int:
        return sum(
            len(state.mismatches) for state in self.header_fields.values()
        )

    @property
    def header_inconsistent_clock_count(self) -> int:
        return sum(
            1
            for state in self.header_fields.values()
            if state.mismatches
        )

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
        )

    @property
    def passed(self) -> bool:
        return self.total_check_errors == 0

    @property
    def pdelay_response_count(self) -> int:
        return sum(state.responses for state in self.pdelay.values())

    @property
    def pdelay_followup_count(self) -> int:
        return sum(state.followups for state in self.pdelay.values())

    @property
    def pdelay_error_count(self) -> int:
        return sum(len(state.errors) for state in self.pdelay.values())

    @property
    def pdelay_checked_count(self) -> int:
        return self.pdelay_response_count + self.pdelay_followup_count

    @property
    def duration(self) -> Optional[float]:
        """Span between the first and last packet timestamp, in seconds."""

        if self.first_timestamp is None or self.last_timestamp is None:
            return None
        return max(0.0, self.last_timestamp - self.first_timestamp)
