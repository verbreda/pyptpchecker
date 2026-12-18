"""Data model for parsed PTP messages and analysis findings."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

ETHERTYPE_PTP = 0x88F7
ETHERTYPE_VLAN = 0x8100
ETHERTYPE_QINQ = 0x88A8
ETHERTYPE_QINQ_OLD = 0x9100
ETHERTYPE_QINQ_OLD2 = 0x9200

VLAN_TPIDS = frozenset(
    (ETHERTYPE_VLAN, ETHERTYPE_QINQ, ETHERTYPE_QINQ_OLD, ETHERTYPE_QINQ_OLD2)
)
MAX_VLAN_TAGS = 3

PTP_HEADER_SIZE = 34
PTP_VERSION_2 = 2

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

SYNC = 0
DELAY_REQ = 1
PDELAY_REQ = 2
PDELAY_RESP = 3
FOLLOW_UP = 8
DELAY_RESP = 9
PDELAY_RESP_FOLLOW_UP = 10
ANNOUNCE = 11
SIGNALING = 12
MANAGEMENT = 13

PTP_FLAG_TWO_STEP = 0x0200

MESSAGE_TYPE_ORDER = (0, 8, 1, 9, 2, 3, 10, 11, 12, 13)

# Message types reserved by IEEE 1588 (no defined body format here).
RESERVED_MESSAGE_TYPES = frozenset({4, 5, 6, 7, 14, 15})

# Defaults (also exposed via config).
SYNC_INTERVAL = 0.125
PDELAY_INTERVAL = 1.0
INTERVAL_TOLERANCE = 0.25
FOLLOW_UP_TIMEOUT = 0.010
FOLLOW_UP_EPSILON = 1e-9

# Message lengths mandated by IEEE 1588-2008 (Table 24).  A few message
# types may carry optional TLVs, so only a minimum can be enforced for them.
EXACT_MESSAGE_LENGTHS = {
    SYNC: 44,
    DELAY_REQ: 44,
    PDELAY_REQ: 54,
    PDELAY_RESP: 54,
    DELAY_RESP: 44,
    PDELAY_RESP_FOLLOW_UP: 54,
    ANNOUNCE: 64,
}
MINIMUM_MESSAGE_LENGTHS = {
    # Follow_Up may carry a Follow_Up information TLV.
    FOLLOW_UP: 44,
    # Signaling/Management carry variable-length TLVs.
    SIGNALING: 44,
    MANAGEMENT: 48,
}

# Supported scope: PTPv2 over L2, peer-delay mechanism (802.1AS/gPTP).
SUPPORTED_VERSION = PTP_VERSION_2
PEER_DELAY_MESSAGE_TYPES = frozenset(
    {PDELAY_REQ, PDELAY_RESP, PDELAY_RESP_FOLLOW_UP}
)
SYNC_MESSAGE_TYPES = frozenset({SYNC, FOLLOW_UP})
E2E_MESSAGE_TYPES = frozenset({DELAY_REQ, DELAY_RESP})


def expected_message_length(message_type: int) -> Optional[int]:
    """Fixed messageLength for a type, or None when it is variable/unknown."""

    return EXACT_MESSAGE_LENGTHS.get(message_type)


def minimum_message_length(message_type: int) -> Optional[int]:
    """Minimum messageLength for a type with optional/variable TLVs."""

    return MINIMUM_MESSAGE_LENGTHS.get(message_type)


def message_type_name(message_type: int) -> str:
    return MESSAGE_TYPE_NAMES.get(message_type, f"Reserved_0x{message_type:X}")


def ordered_message_types(message_types):
    present = set(message_types)
    known = [mtype for mtype in MESSAGE_TYPE_ORDER if mtype in present]
    unknown = sorted(mtype for mtype in present if mtype not in MESSAGE_TYPE_ORDER)
    return known + unknown


def format_clock_identity(clock_identity: bytes) -> str:
    return ":".join(f"{byte:02x}" for byte in clock_identity)


@dataclass(frozen=True)
class PortIdentity:
    clock_identity: bytes
    port_number: int

    @property
    def clock_name(self) -> str:
        return format_clock_identity(self.clock_identity)

    def __str__(self) -> str:
        return f"{self.clock_name}-{self.port_number}"


@dataclass(frozen=True)
class PtpMessage:
    """A parsed PTPv2 common header and the fields we need."""

    message_type: int
    version: int
    message_length: int
    domain: int
    flags: int
    correction_field_ns: float
    clock_identity: bytes
    port_number: int
    sequence_id: int
    log_message_interval: int
    control: int
    # 802.1AS uses majorSdoId in the high nibble of the first byte.
    major_sdo_id: int = 0
    minor_version_ptp: int = 0
    # PTP timestamp carried by Sync/Follow_Up (origin) and
    # Pdelay_Resp_Follow_Up (responseOrigin).  ``None`` when not present
    # or not parseable.
    origin_timestamp_ns: Optional[int] = None
    request_receipt_timestamp_ns: Optional[int] = None
    response_origin_timestamp_ns: Optional[int] = None
    requesting_clock_identity: Optional[bytes] = None
    requesting_port_number: Optional[int] = None
    # Announce body (optional)
    announce_grandmaster_identity: Optional[bytes] = None
    announce_steps_removed: Optional[int] = None
    announce_time_source: Optional[int] = None
    announce_log_message_interval: Optional[int] = None
    announce_priority1: Optional[int] = None
    announce_clock_class: Optional[int] = None
    announce_clock_accuracy: Optional[int] = None
    announce_offset_scaled_log_variance: Optional[int] = None
    announce_priority2: Optional[int] = None
    # Back-compat raw correctionField (scaled-by-2**16 integer).
    correction_raw: int = 0

    @property
    def source_port_identity(self) -> PortIdentity:
        return PortIdentity(self.clock_identity, self.port_number)

    @property
    def requesting_port_identity(self) -> Optional[PortIdentity]:
        if (
            self.requesting_clock_identity is None
            or self.requesting_port_number is None
        ):
            return None
        return PortIdentity(
            self.requesting_clock_identity, self.requesting_port_number
        )

    @property
    def name(self) -> str:
        return message_type_name(self.message_type)

    @property
    def type_name(self) -> str:
        return self.name

    @property
    def correction_ns(self) -> float:
        return self.correction_field_ns

    @property
    def is_event(self) -> bool:
        return self.message_type in {0, 1, 2, 3}

    @property
    def two_step(self) -> bool:
        return (self.flags & PTP_FLAG_TWO_STEP) != 0

    @property
    def is_peer_delay(self) -> bool:
        return self.message_type in PEER_DELAY_MESSAGE_TYPES

    @property
    def is_e2e_delay(self) -> bool:
        return self.message_type in E2E_MESSAGE_TYPES


@dataclass(frozen=True)
class SequenceError:
    kind: str
    message_type: int
    expected: Optional[int]
    actual: int
    timestamp: float
    source_clock_identity: Optional[bytes] = None
    source_port_number: Optional[int] = None

    def describe(self) -> str:
        name = message_type_name(self.message_type)
        who = ""
        if self.source_clock_identity is not None:
            who = f" from {format_clock_identity(self.source_clock_identity)}"
            if self.source_port_number is not None:
                who += f" port {self.source_port_number}"
        if self.kind == "sync_follow_up":
            if self.expected is None:
                return f"Follow_Up seq {self.actual}{who}: no Sync seen for this port"
            return (
                f"Follow_Up seq {self.actual}{who} does not match "
                f"outstanding Sync seq {self.expected} "
                f"(Follow_Up: expected {self.expected}, got {self.actual})"
            )
        if self.expected is None:
            return f"{name} seq {self.actual}{who}: no matching request"
        return (
            f"{name}{who}: expected seq {self.expected}, got {self.actual} "
            f"({name}: expected {self.expected}, got {self.actual})"
        )


@dataclass(frozen=True)
class ProtocolError:
    kind: str
    message_type: int
    timestamp: float
    sequence_id: Optional[int]
    detail: str
    source_clock_identity: Optional[bytes] = None
    source_port_number: Optional[int] = None

    def describe(self) -> str:
        return self.detail


@dataclass(frozen=True)
class HeaderFieldMismatch:
    field: str
    expected: object
    actual: object
    timestamp: float
    sequence_id: int
    message_type: int
    clock_identity: Optional[bytes] = None
    port_number: Optional[int] = None

    def describe(self) -> str:
        # Keep message-detail in text while also satisfying legacy tests/CLI
        # that look for "field: expected X, got Y".
        name = message_type_name(self.message_type)
        return (
            f"{name} seq {self.sequence_id}: {self.field} changed from "
            f"{self.expected} to {self.actual} "
            f"({self.field}: expected {self.expected}, got {self.actual})"
        )


@dataclass(frozen=True)
class TimingError:
    kind: str
    message_type: int
    timestamp: float
    expected: float
    actual: Optional[float]
    tolerance: float = INTERVAL_TOLERANCE
    sequence_id: Optional[int] = None
    source_clock_identity: Optional[bytes] = None
    source_port_number: Optional[int] = None

    def describe(self) -> str:
        name = message_type_name(self.message_type)
        who = ""
        if self.source_clock_identity is not None:
            who = f" from {format_clock_identity(self.source_clock_identity)}"
            if self.source_port_number is not None:
                who += f" port {self.source_port_number}"
        if self.kind in {"sync_follow_up", "pdelay_follow_up"}:
            if self.actual is None:
                return (
                    f"{name} Follow_Up seq {self.sequence_id}{who}: "
                    f"missing after {self.expected * 1000:.0f} ms "
                    f"(missing within {self.expected * 1000:.0f} ms)"
                )
            return (
                f"{name} Follow_Up seq {self.sequence_id}{who}: "
                f"{self.actual * 1000:.3f} ms after response "
                f"(limit {self.expected * 1000:.0f} ms)"
            )

        actual = "missing" if self.actual is None else f"{self.actual:.6f} s"
        if self.kind == "sync_interval":
            label = "Sync interval"
        elif self.kind == "pdelay_interval":
            label = "Pdelay_Req interval"
        elif self.kind == "sync_follow_up_origin":
            label = f"Follow_Up preciseOriginTimestamp delta seq {self.sequence_id}"
        elif self.kind == "pdelay_request_receipt":
            label = f"Pdelay_Resp requestReceiptTimestamp delta seq {self.sequence_id}"
        elif self.kind == "pdelay_response_origin":
            label = (
                f"Pdelay_Resp_Follow_Up responseOriginTimestamp delta "
                f"seq {self.sequence_id}"
            )
        elif self.kind == "sync_follow_up_origin_negative":
            label = (
                f"Follow_Up preciseOriginTimestamp moved backwards "
                f"seq {self.sequence_id}"
            )
        elif self.kind == "pdelay_request_receipt_negative":
            label = (
                f"Pdelay_Resp requestReceiptTimestamp moved backwards "
                f"seq {self.sequence_id}"
            )
        elif self.kind == "pdelay_response_origin_negative":
            label = (
                f"Pdelay_Resp_Follow_Up responseOriginTimestamp moved "
                f"backwards seq {self.sequence_id}"
            )
        elif self.kind == "pdelay_origin_before_receipt":
            label = (
                f"Pdelay_Resp_Follow_Up responseOriginTimestamp precedes "
                f"requestReceiptTimestamp seq {self.sequence_id}"
            )
        else:
            label = name
        if self.kind.endswith("_negative"):
            return (
                f"{label}{who}: moved backwards by "
                f"{abs(self.actual or 0.0):.9f} s (not a 48-bit wrap)"
            )
        if self.kind == "pdelay_origin_before_receipt":
            return (
                f"{label}{who}: precedes requestReceiptTimestamp by "
                f"{abs(self.actual or 0.0):.9f} s"
            )
        tolerance_pct = self.tolerance * 100
        return (
            f"{label}{who}: {actual} "
            f"(expected {self.expected:.3f} s ±{tolerance_pct:g}%)"
        )
