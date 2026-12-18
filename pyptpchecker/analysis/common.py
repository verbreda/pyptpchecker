"""Shared analyzer helpers."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List

PTP_TIMESTAMP_MODULUS_NS = (1 << 48) * 1_000_000_000
# A legitimate 48-bit wrap only happens when the previous timestamp is at the
# very end of the epoch and the new one at the very beginning.  Any smaller
# negative difference is a backwards jump and must not be papered over as a
# wrap (it would turn a -1 us glitch into an ~8.9 million year interval).
PTP_WRAP_WINDOW_NS = 3_600 * 1_000_000_000


def timestamp_delta_ns(current: int, previous: int) -> int:
    """Delta between two PTP timestamps in nanoseconds (48-bit wrap aware).

    Returns a negative value for a genuine backwards jump so callers can
    report it instead of treating it as a wrap.
    """

    difference = current - previous
    if (
        difference < 0
        and previous >= PTP_TIMESTAMP_MODULUS_NS - PTP_WRAP_WINDOW_NS
        and current <= PTP_WRAP_WINDOW_NS
    ):
        difference += PTP_TIMESTAMP_MODULUS_NS
    return difference


@dataclass
class CheckSection:
    """Generic check section for rendering/reporting."""

    name: str
    status: str  # ok|fail|warn|na
    summary: str = ""
    errors: List[object] = field(default_factory=list)
