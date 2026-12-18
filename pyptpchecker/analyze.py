"""High-level capture analysis helpers.

This provides a small library API so callers don't have to drive the packet
loop manually.
"""

from __future__ import annotations

from typing import Iterable, Optional

from .config import AnalysisConfig
from .pcap import Capture, EndOfCapture, Packet
from .ptp import PtpStats


def analyze_packets(
    packets: Iterable[Packet],
    linktype: int,
    config: Optional[AnalysisConfig] = None,
) -> PtpStats:
    """Analyze an iterable of already-captured packets."""
    stats = PtpStats(config=config)
    for packet in packets:
        stats.add_frame(packet.data, linktype, packet.timestamp)
    stats.finalize()
    return stats


def analyze_capture(
    capture: Capture,
    config: Optional[AnalysisConfig] = None,
    *,
    count: int = 0,
    on_packet=None,
) -> PtpStats:
    """Analyze packets from an open Capture.

    For offline captures this reads until EOF. For live captures it returns when
    `count` is reached; callers wanting continuous live capture should drive the
    loop themselves (see CLI) or provide an on_packet callback that stops.
    """
    stats = PtpStats(config=config)
    try:
        while True:
            packet = capture.next_packet()
            if packet is None:
                if capture.offline:
                    break
                continue
            stats.add_frame(
                packet.data,
                capture.linktype,
                packet.timestamp,
                packet.timestamp_ns,
            )
            if on_packet is not None:
                on_packet(packet, stats)
            if count and stats.ptp_messages >= count:
                break
    except EndOfCapture:
        pass
    stats.finalize()
    return stats
