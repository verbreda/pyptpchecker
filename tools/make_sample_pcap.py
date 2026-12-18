#!/usr/bin/env python3
"""Generate a small gPTP sample capture for trying out pyptpchecker."""

from __future__ import annotations

import argparse
import struct
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

ETHERTYPE_PTP = 0x88F7
ETHERTYPE_VLAN = 0x8100
ETHERTYPE_QINQ = 0x88A8
ETHERTYPE_IPV4 = 0x0800
TWO_STEP = 0x0200

PTP_DST = bytes.fromhex("0180c200000e")
MASTER_MAC = bytes.fromhex("001b21aabbcc")
SLAVE_MAC = bytes.fromhex("001b21ddeeff")
MASTER_ID = bytes.fromhex("001b21fffeaabbcc")
SLAVE_ID = bytes.fromhex("001b21fffeddeeff")

# Synthetic Pdelay geometry: a 1 us request->response capture gap with a
# 200 ns responder turnaround, i.e. a 400 ns one-way path-delay estimate.
# Classic pcap timestamps have microsecond resolution, so these are the
# smallest steps that can be represented.
RESPONSE_DELAY = 0.000001
FOLLOW_UP_DELAY = 0.000002
TURNAROUND_NS = 200
PDELAY_DELAY_NS = (1_000 - TURNAROUND_NS) // 2

# The capture clock (slave) is 500 ns ahead of the master clock, so the
# Sync/Follow_Up offset estimate should come out at +500 ns once the 400 ns
# path delay is removed.
BASE_SECONDS = 1_700_000_000.0
BASE_NS = 1_700_000_000 * 1_000_000_000
CAPTURE_CLOCK_OFFSET_NS = 500
PATH_DELAY = 0.000000400

BODY_LENGTHS: Dict[int, int] = {
    0: 10, 1: 10, 2: 20, 3: 20, 8: 10,
    9: 10, 10: 20, 11: 30, 12: 6, 13: 14,
}


def ptp_payload(
    message_type: int,
    clock_id: bytes,
    *,
    domain: int = 0,
    sequence_id: int = 0,
    flags: int = 0,
    requesting_clock_id: Optional[bytes] = None,
    requesting_port: int = 1,
    origin_timestamp_ns: Optional[int] = None,
    log_message_interval: Optional[int] = None,
) -> bytes:
    body_length = BODY_LENGTHS.get(message_type, 0)
    message_length = 34 + body_length
    header = bytearray(34)
    header[0] = message_type & 0x0F
    header[1] = 2
    header[2:4] = message_length.to_bytes(2, "big")
    header[4] = domain
    header[6:8] = flags.to_bytes(2, "big")
    header[20:28] = clock_id
    header[28:30] = (1).to_bytes(2, "big")
    header[30:32] = sequence_id.to_bytes(2, "big")
    # Signed 8-bit logMessageInterval. Sync/Follow_Up use -3 (125 ms);
    # Announce is generated with 0 (1 s).
    if log_message_interval is None:
        log_message_interval = -3 if message_type in (0, 8) else 0
    header[33] = log_message_interval & 0xFF

    body = bytearray(body_length)
    if origin_timestamp_ns is not None and body_length >= 10:
        seconds, nanoseconds = divmod(origin_timestamp_ns, 1_000_000_000)
        body[0:6] = seconds.to_bytes(6, "big")
        body[6:10] = nanoseconds.to_bytes(4, "big")
    if (
        requesting_clock_id is not None
        and message_type in (3, 10)  # Pdelay_Resp / Pdelay_Resp_Follow_Up
        and body_length >= 20
    ):
        body[10:18] = requesting_clock_id
        body[18:20] = (requesting_port & 0xFFFF).to_bytes(2, "big")
    if message_type == 11 and body_length >= 30:  # Announce
        body[10:12] = (37).to_bytes(2, "big")  # currentUtcOffset
        body[13] = 128  # gmPriority1
        body[14] = 248  # gmClockClass
        body[15] = 0xFE  # gmClockAccuracy
        body[16:18] = (0xFFFF).to_bytes(2, "big")  # variance
        body[18] = 128  # gmPriority2
        body[19:27] = clock_id  # grandmasterIdentity
        body[29] = 0x20  # timeSource

    return bytes(header) + bytes(body)


def ethernet_frame(
    payload: bytes,
    src: bytes,
    *,
    vlan_tags: Sequence[int] = (),
    ethertype: int = ETHERTYPE_PTP,
) -> bytes:
    frame = PTP_DST + src
    tags = list(vlan_tags)
    for index, vid in enumerate(tags):
        tpid = ETHERTYPE_QINQ if index < len(tags) - 1 else ETHERTYPE_VLAN
        frame += struct.pack("!HH", tpid, vid & 0x0FFF)
    frame += struct.pack("!H", ethertype)
    return frame + payload


def write_pcap(path: Path, frames: List[Tuple[int, bytes]]) -> None:
    """Write a nanosecond-precision libpcap savefile.

    Timestamps are integer nanoseconds since the Unix epoch; using integers
    avoids the ~0.5 us float rounding that a 1.7e9 second base would impose.
    """

    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as handle:
        # 0xA1B23C4D = nanosecond-resolution pcap magic.
        handle.write(struct.pack("<IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1))
        for timestamp_ns, frame in sorted(frames, key=lambda item: item[0]):
            seconds, nanoseconds = divmod(timestamp_ns, 1_000_000_000)
            handle.write(
                struct.pack("<IIII", seconds, nanoseconds, len(frame), len(frame))
            )
            handle.write(frame)


def build_sample() -> List[Tuple[int, bytes]]:
    frames: List[Tuple[int, bytes]] = []

    def add(
        timestamp: float,
        source: bytes,
        clock_id: bytes,
        message_type: int,
        *,
        domain: int = 0,
        sequence_id: int = 0,
        tags: Sequence[int] = (),
        flags: int = 0,
        requesting_clock_id: Optional[bytes] = None,
        requesting_port: int = 1,
        origin_timestamp_ns: Optional[int] = None,
        log_message_interval: Optional[int] = None,
    ) -> None:
        frames.append(
            (
                BASE_NS
                + round(timestamp * 1_000_000_000)
                + CAPTURE_CLOCK_OFFSET_NS,
                ethernet_frame(
                    ptp_payload(
                        message_type,
                        clock_id,
                        domain=domain,
                        sequence_id=sequence_id,
                        flags=flags,
                        requesting_clock_id=requesting_clock_id,
                        requesting_port=requesting_port,
                        origin_timestamp_ns=origin_timestamp_ns,
                        log_message_interval=log_message_interval,
                    ),
                    source,
                    vlan_tags=tags,
                ),
            )
        )

    # --- Announce once per second -------------------------------------
    for index in range(3):
        add(
            index * 1.0,
            MASTER_MAC,
            MASTER_ID,
            11,  # Announce
            sequence_id=index,
            log_message_interval=0,
        )
    add(
        3.000,
        MASTER_MAC,
        MASTER_ID,
        11,
        sequence_id=3,
        tags=(100,),
        log_message_interval=0,
    )

    # --- Sync + Follow_Up every 125 ms --------------------------------
    start_ns = BASE_NS
    for index in range(20):
        timestamp = 0.100 + index * 0.125
        origin_ns = start_ns + round(timestamp * 1_000_000_000)
        tags: Sequence[int] = ()
        if index in (16, 17):
            tags = (100,)
        elif index == 18:
            tags = (200, 100)
        add(
            timestamp + PATH_DELAY,
            MASTER_MAC,
            MASTER_ID,
            0,  # Sync
            sequence_id=index,
            flags=TWO_STEP,
            tags=tags,
            # Two-step Sync carries no origin timestamp; the Follow_Up does.
        )
        add(
            timestamp + PATH_DELAY + 0.001,
            MASTER_MAC,
            MASTER_ID,
            8,  # Follow_Up
            sequence_id=index,
            tags=tags,
            origin_timestamp_ns=origin_ns,
        )

    # --- peer delay exchange, master initiates, every second ----------
    for index in range(3):
        timestamp = 0.010 + index
        response_ns = (
            start_ns + 10_000_000 + index * 1_000_000_000
        )
        add(
            timestamp,
            MASTER_MAC,
            MASTER_ID,
            2,  # Pdelay_Req
            sequence_id=index,
        )
        add(
            timestamp + RESPONSE_DELAY,
            SLAVE_MAC,
            SLAVE_ID,
            3,  # Pdelay_Resp
            sequence_id=index,
            flags=TWO_STEP,
            requesting_clock_id=MASTER_ID,
            origin_timestamp_ns=response_ns,
        )
        add(
            timestamp + FOLLOW_UP_DELAY,
            SLAVE_MAC,
            SLAVE_ID,
            10,  # Pdelay_Resp_Follow_Up
            sequence_id=index,
            requesting_clock_id=MASTER_ID,
            origin_timestamp_ns=response_ns + TURNAROUND_NS,
        )

    # --- peer delay exchange, slave initiates, every second -----------
    for index in range(3):
        timestamp = 0.020 + index
        response_ns = (
            start_ns + 20_000_000 + index * 1_000_000_000
        )
        add(
            timestamp,
            SLAVE_MAC,
            SLAVE_ID,
            2,  # Pdelay_Req
            sequence_id=index,
        )
        add(
            timestamp + RESPONSE_DELAY,
            MASTER_MAC,
            MASTER_ID,
            3,  # Pdelay_Resp
            sequence_id=index,
            flags=TWO_STEP,
            requesting_clock_id=SLAVE_ID,
            origin_timestamp_ns=response_ns,
        )
        add(
            timestamp + FOLLOW_UP_DELAY,
            MASTER_MAC,
            MASTER_ID,
            10,  # Pdelay_Resp_Follow_Up
            sequence_id=index,
            requesting_clock_id=SLAVE_ID,
            origin_timestamp_ns=response_ns + TURNAROUND_NS,
        )

    # --- delay request / response every second ------------------------
    for index in range(3):
        timestamp = 0.400 + index
        tags = (200, 100) if index == 2 else ()
        add(
            timestamp,
            SLAVE_MAC,
            SLAVE_ID,
            1,  # Delay_Req
            sequence_id=index,
            tags=tags,
        )
        add(
            timestamp + 0.001,
            MASTER_MAC,
            MASTER_ID,
            9,  # Delay_Resp
            sequence_id=index,
            tags=tags,
        )

    # --- unrelated traffic --------------------------------------------
    arp_like = PTP_DST + SLAVE_MAC + struct.pack("!H", ETHERTYPE_IPV4)
    frames.append(
        (
            BASE_NS + 2_800_000_000 + CAPTURE_CLOCK_OFFSET_NS,
            arp_like + b"\x00" * 46,
        )
    )
    return frames


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=Path("samples/gptp-sample.pcap"),
        help="output pcap path (default: samples/gptp-sample.pcap)",
    )
    args = parser.parse_args()

    frames = build_sample()
    write_pcap(args.output, frames)
    print(f"wrote {len(frames)} frames to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
