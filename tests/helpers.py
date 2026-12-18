"""Shared helpers for building synthetic PTP frames and pcap files."""

from __future__ import annotations

import struct
from typing import Iterable, Optional, Sequence, Tuple, Union

ETHERTYPE_PTP = 0x88F7
ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_VLAN = 0x8100
ETHERTYPE_QINQ = 0x88A8

PTP_DST = bytes.fromhex("0180c200000e")
MASTER = bytes.fromhex("001b21fffeaabbcc")
SLAVE = bytes.fromhex("001b21fffeddeeff")
OTHER = bytes.fromhex("020000fffe112233")

# EUI-64 clock identities are usually the port MAC with ff:fe inserted
# after the OUI; the frames themselves use plain 6-byte MAC addresses.
MASTER_MAC = bytes.fromhex("001b21aabbcc")

BODY_LENGTHS = {
    0: 10,   # Sync
    1: 10,   # Delay_Req
    2: 20,   # Pdelay_Req
    3: 20,   # Pdelay_Resp
    8: 10,   # Follow_Up
    9: 10,   # Delay_Resp
    10: 20,  # Pdelay_Resp_Follow_Up
    11: 30,  # Announce
    12: 6,   # Signaling (TLV header only)
    13: 14,  # Management
}


def ptp_payload(
    message_type: int = 0,
    *,
    version: int = 2,
    minor_version: int = 0,
    domain: int = 0,
    clock_identity: bytes = MASTER,
    port_number: int = 1,
    sequence_id: int = 0,
    flags: int = 0,
    correction_raw: int = 0,
    transport_specific: int = 0,
    body_length: Optional[int] = None,
    message_length: Optional[int] = None,
    requesting_clock_identity: Optional[bytes] = None,
    requesting_port_number: int = 1,
    origin_timestamp_ns: Optional[int] = None,
    log_message_interval: Optional[int] = None,
) -> bytes:
    """Build a PTP header plus a body."""

    if body_length is None:
        body_length = BODY_LENGTHS.get(message_type, 0)
    if message_length is None:
        message_length = 34 + body_length

    header = bytearray(34)
    header[0] = ((transport_specific & 0x0F) << 4) | (message_type & 0x0F)
    header[1] = ((minor_version & 0x0F) << 4) | (version & 0x0F)
    header[2:4] = message_length.to_bytes(2, "big")
    header[4] = domain & 0xFF
    header[6:8] = flags.to_bytes(2, "big")
    header[8:16] = correction_raw.to_bytes(8, "big", signed=True)
    header[20:28] = clock_identity
    header[28:30] = port_number.to_bytes(2, "big")
    header[30:32] = sequence_id.to_bytes(2, "big")
    header[32] = 0
    if log_message_interval is None:
        # Sync/Follow_Up advertise the 125 ms default; Pdelay/Announce/etc.
        # use a 1 s nominal interval.
        log_message_interval = -3 if message_type in (0, 8) else 0
    header[33] = log_message_interval & 0xFF

    body = bytearray(body_length)
    if origin_timestamp_ns is not None and body_length >= 10:
        seconds, nanoseconds = divmod(origin_timestamp_ns, 1_000_000_000)
        body[0:6] = seconds.to_bytes(6, "big")
        body[6:10] = nanoseconds.to_bytes(4, "big")
    if (
        requesting_clock_identity is not None
        and message_type in (3, 10)  # Pdelay_Resp / Pdelay_Resp_Follow_Up
        and body_length >= 20
    ):
        body[10:18] = requesting_clock_identity
        body[18:20] = (requesting_port_number & 0xFFFF).to_bytes(2, "big")

    return bytes(header) + bytes(body)


def _tag_chain(tags: Sequence[int], ethertype: int) -> bytes:
    """TCI/EtherType chain used behind an SLL pseudo header."""

    result = b""
    for index, tci in enumerate(tags):
        result += struct.pack("!H", tci & 0x0FFF)
        if index < len(tags) - 1:
            result += struct.pack("!H", ETHERTYPE_VLAN)
        else:
            result += struct.pack("!H", ethertype)
    return result


def ethernet_frame(
    payload: bytes,
    *,
    src: bytes = MASTER_MAC,
    dst: bytes = PTP_DST,
    vlan_tags: Sequence[int] = (),
    ethertype: int = ETHERTYPE_PTP,
) -> bytes:
    header = dst + src
    tags = list(vlan_tags)
    for index, tci in enumerate(tags):
        tpid = ETHERTYPE_QINQ if index < len(tags) - 1 else ETHERTYPE_VLAN
        header += struct.pack("!HH", tpid, tci & 0x0FFF)
    header += struct.pack("!H", ethertype)
    return header + payload


def sll_frame(
    payload: bytes,
    *,
    src: bytes = MASTER_MAC,
    vlan_tags: Sequence[int] = (),
    ethertype: int = ETHERTYPE_PTP,
) -> bytes:
    """Build a Linux cooked v1 (DLT_LINUX_SLL) frame."""

    tags = list(vlan_tags)
    if tags:
        protocol = ETHERTYPE_QINQ if len(tags) > 1 else ETHERTYPE_VLAN
        body = _tag_chain(tags, ethertype) + payload
    else:
        protocol = ethertype
        body = payload

    header = struct.pack("!HHH", 4, 1, 6) + src.ljust(8, b"\x00")[:8]
    header += struct.pack("!H", protocol)
    return header + body


def sll2_frame(
    payload: bytes,
    *,
    src: bytes = MASTER_MAC,
    vlan_tags: Sequence[int] = (),
    ethertype: int = ETHERTYPE_PTP,
) -> bytes:
    """Build a Linux cooked v2 (DLT_LINUX_SLL2) frame."""

    tags = list(vlan_tags)
    if tags:
        protocol = ETHERTYPE_QINQ if len(tags) > 1 else ETHERTYPE_VLAN
        body = _tag_chain(tags, ethertype) + payload
    else:
        protocol = ethertype
        body = payload

    header = struct.pack("!HHIHBB", protocol, 0, 1, 1, 4, 6)
    header += src.ljust(8, b"\x00")[:8]
    return header + body


def write_pcap(
    path,
    frames: Iterable[Union[bytes, Tuple[float, bytes]]],
    *,
    linktype: int = 1,
    timestamp: float = 1_700_000_000.0,
    step: float = 0.01,
) -> None:
    """Write frames to a classic libpcap savefile."""

    with open(path, "wb") as handle:
        handle.write(
            struct.pack(
                "<IHHiIII",
                0xA1B2C3D4,
                2,
                4,
                0,
                0,
                65535,
                linktype,
            )
        )
        for index, entry in enumerate(frames):
            if isinstance(entry, tuple):
                ts, frame = entry
            else:
                ts = timestamp + index * step
                frame = entry
            seconds = int(ts)
            microseconds = int(round((ts - seconds) * 1_000_000))
            if microseconds >= 1_000_000:
                seconds += 1
                microseconds -= 1_000_000
            handle.write(
                struct.pack("<IIII", seconds, microseconds, len(frame), len(frame))
            )
            handle.write(frame)


def write_pcapng(
    path,
    frames: Iterable[Union[bytes, Tuple[float, bytes]]],
    *,
    linktype: int = 1,
    timestamp: float = 1_700_000_000.0,
    step: float = 0.01,
) -> None:
    """Write frames to a minimal pcapng savefile."""

    def block(block_type: int, body: bytes) -> bytes:
        total_length = 12 + len(body)
        return (
            struct.pack("<II", block_type, total_length)
            + body
            + struct.pack("<I", total_length)
        )

    out = bytearray()
    out += block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    out += block(1, struct.pack("<HHI", linktype, 0, 65535))

    for index, entry in enumerate(frames):
        if isinstance(entry, tuple):
            ts, frame = entry
        else:
            ts = timestamp + index * step
            frame = entry
        microseconds = int(round(ts * 1_000_000))
        padded = frame + b"\x00" * (-len(frame) % 4)
        body = struct.pack(
            "<IIIII",
            0,
            (microseconds >> 32) & 0xFFFFFFFF,
            microseconds & 0xFFFFFFFF,
            len(frame),
            len(frame),
        )
        out += block(6, body + padded)

    with open(path, "wb") as handle:
        handle.write(out)

