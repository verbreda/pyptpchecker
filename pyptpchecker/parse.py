"""Packet parsing for layer-2 PTP (Ethernet + PTPv2 common header/body)."""

from __future__ import annotations

from typing import Optional

from .model import (
    ETHERTYPE_PTP,
    FOLLOW_UP,
    MAX_VLAN_TAGS,
    PDELAY_RESP,
    PDELAY_RESP_FOLLOW_UP,
    PTP_HEADER_SIZE,
    SYNC,
    VLAN_TPIDS,
    PtpMessage,
)
from .pcap import DLT_EN10MB, DLT_LINUX_SLL, DLT_LINUX_SLL2

PTP_TIMESTAMP_MODULUS_NS = (1 << 48) * 1_000_000_000


def _be16(frame: bytes, offset: int) -> int:
    return (frame[offset] << 8) | frame[offset + 1]


def ptp_payload_offset(frame: bytes, linktype: int) -> Optional[int]:
    """Return the byte offset of the PTP common header in ``frame``.

    Only Ethernet (EN10MB) and Linux cooked captures are supported.  The
    frame must carry PTP directly in an Ethernet frame (optionally behind
    VLAN tags) with EtherType 0x88F7.  Non-PTP frames return ``None``.
    """

    if linktype == DLT_EN10MB:
        if len(frame) < 14:
            return None
        ethertype_offset = 12
    elif linktype == DLT_LINUX_SLL:
        # Linux cooked v1 header: packet type(2) + arphrd(2) + lladdrlen(2)
        # + lladdr(8) + protocol(2) = 16 bytes.
        if len(frame) < 16:
            return None
        ethertype_offset = 14
    elif linktype == DLT_LINUX_SLL2:
        # Linux cooked v2 header: proto(2) + reserved(2) + ifindex(4)
        # + arphrd(2) + packet type(1) + lladdrlen(1) + lladdr(8) = 20.
        if len(frame) < 20:
            return None

        protocol = _be16(frame, 0)
        if protocol == ETHERTYPE_PTP:
            return 20
        if protocol not in VLAN_TPIDS:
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
            if ethertype in VLAN_TPIDS:
                ethertype_offset += 4
                continue
            if ethertype == ETHERTYPE_PTP:
                return ethertype_offset + 2
            return None
        return None
    else:
        return None

    offset = ethertype_offset
    for _ in range(MAX_VLAN_TAGS + 1):
        if len(frame) < offset + 2:
            return None
        ethertype = _be16(frame, offset)

        if ethertype in VLAN_TPIDS:
            # VLAN header is: TPID (already read) + TCI (2 bytes) + next
            # EtherType (2 bytes).  Advance to the inner EtherType.
            if len(frame) < offset + 4:
                return None
            offset += 4
            continue

        if ethertype == ETHERTYPE_PTP:
            # Return offset even if truncated; header parser will report
            # malformed/truncated frames.
            return offset + 2

        return None

    return None


def parse_ptp_header(data: bytes, offset: int) -> Optional[PtpMessage]:
    """Parse a PTP common header starting at ``offset``.

    Returns ``None`` for truncated or structurally impossible headers.
    ``versionPTP`` is not filtered here so callers can count non-v2
    traffic separately.
    """

    if len(data) < offset + PTP_HEADER_SIZE:
        return None

    first = data[offset]
    transport_specific = (first >> 4) & 0x0F
    message_type = first & 0x0F
    version = data[offset + 1] & 0x0F
    minor_version_ptp = (data[offset + 1] >> 4) & 0x0F
    message_length = _be16(data, offset + 2)
    domain = data[offset + 4]
    flags = _be16(data, offset + 6)
    correction = int.from_bytes(data[offset + 8 : offset + 16], "big", signed=True)
    clock_identity = bytes(data[offset + 20 : offset + 28])
    port_number = _be16(data, offset + 28)
    sequence_id = _be16(data, offset + 30)
    control = data[offset + 32]
    log_message_interval = int.from_bytes(
        data[offset + 33 : offset + 34], "big", signed=True
    )

    if message_length < PTP_HEADER_SIZE:
        return None
    if len(data) < offset + message_length:
        return None

    # IEEE 1588 stores correctionField as a fixed-point nanoseconds value
    # scaled by 2**16.
    correction_field_ns = correction / 65536.0

    # PTP common header byte 0 is transportSpecific(4) | messageType(4).
    # 802.1AS uses majorSdoId in the transportSpecific nibble.
    major_sdo_id = transport_specific

    origin_timestamp_ns = None
    request_receipt_timestamp_ns = None
    response_origin_timestamp_ns = None
    requesting_clock_identity = None
    requesting_port_number = None
    # Sync and Follow_Up both carry originTimestamp/preciseOriginTimestamp.
    if (
        message_type in (SYNC, FOLLOW_UP)
        and message_length >= PTP_HEADER_SIZE + 10
        and len(data) >= offset + PTP_HEADER_SIZE + 10
    ):
        origin_timestamp_ns = _parse_timestamp_ns(
            data, offset + PTP_HEADER_SIZE
        )
    if (
        message_type == PDELAY_RESP
        and message_length >= PTP_HEADER_SIZE + 20
        and len(data) >= offset + PTP_HEADER_SIZE + 20
    ):
        request_receipt_timestamp_ns = _parse_timestamp_ns(
            data, offset + PTP_HEADER_SIZE
        )
        requesting_clock_identity = bytes(
            data[offset + PTP_HEADER_SIZE + 10 : offset + PTP_HEADER_SIZE + 18]
        )
        requesting_port_number = _be16(data, offset + PTP_HEADER_SIZE + 18)
    if (
        message_type == PDELAY_RESP_FOLLOW_UP
        and message_length >= PTP_HEADER_SIZE + 20
        and len(data) >= offset + PTP_HEADER_SIZE + 20
    ):
        response_origin_timestamp_ns = _parse_timestamp_ns(
            data, offset + PTP_HEADER_SIZE
        )
        requesting_clock_identity = bytes(
            data[offset + PTP_HEADER_SIZE + 10 : offset + PTP_HEADER_SIZE + 18]
        )
        requesting_port_number = _be16(data, offset + PTP_HEADER_SIZE + 18)

    announce_grandmaster_identity = None
    announce_steps_removed = None
    announce_time_source = None
    announce_log_message_interval = None
    announce_priority1 = None
    announce_clock_class = None
    announce_clock_accuracy = None
    announce_offset_scaled_log_variance = None
    announce_priority2 = None
    # Announce body: common header(34) + originTimestamp(10) + 20 bytes = 64.
    if (
        message_type == 11
        and message_length >= 64
        and len(data) >= offset + 64
    ):
        announce_log_message_interval = log_message_interval
        body = offset + PTP_HEADER_SIZE
        # originTimestamp(10), currentUtcOffset(2), reserved(1), gmPriority1(1),
        # gmClockQuality: clockClass(1), clockAccuracy(1), variance(2),
        # gmPriority2(1), gmIdentity(8), stepsRemoved(2), timeSource(1)
        announce_priority1 = data[body + 13]
        announce_clock_class = data[body + 14]
        announce_clock_accuracy = data[body + 15]
        announce_offset_scaled_log_variance = _be16(data, body + 16)
        announce_priority2 = data[body + 18]
        announce_grandmaster_identity = bytes(data[body + 19 : body + 27])
        announce_steps_removed = _be16(data, body + 27)
        announce_time_source = data[body + 29]

    return PtpMessage(
        message_type=message_type,
        version=version,
        message_length=message_length,
        domain=domain,
        flags=flags,
        correction_field_ns=correction_field_ns,
        clock_identity=clock_identity,
        port_number=port_number,
        sequence_id=sequence_id,
        log_message_interval=log_message_interval,
        control=control,
        major_sdo_id=major_sdo_id,
        minor_version_ptp=minor_version_ptp,
        origin_timestamp_ns=origin_timestamp_ns,
        request_receipt_timestamp_ns=request_receipt_timestamp_ns,
        response_origin_timestamp_ns=response_origin_timestamp_ns,
        requesting_clock_identity=requesting_clock_identity,
        requesting_port_number=requesting_port_number,
        announce_grandmaster_identity=announce_grandmaster_identity,
        announce_steps_removed=announce_steps_removed,
        announce_time_source=announce_time_source,
        announce_log_message_interval=announce_log_message_interval,
        announce_priority1=announce_priority1,
        announce_clock_class=announce_clock_class,
        announce_clock_accuracy=announce_clock_accuracy,
        announce_offset_scaled_log_variance=announce_offset_scaled_log_variance,
        announce_priority2=announce_priority2,
        correction_raw=correction,
    )


def _parse_timestamp_ns(data: bytes, offset: int) -> Optional[int]:
    if len(data) < offset + 10:
        return None
    seconds = int.from_bytes(data[offset : offset + 6], "big")
    nanoseconds = int.from_bytes(data[offset + 6 : offset + 10], "big")
    if nanoseconds >= 1_000_000_000:
        return None
    return seconds * 1_000_000_000 + nanoseconds
