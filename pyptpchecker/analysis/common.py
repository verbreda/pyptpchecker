"""Shared analyzer helpers."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List

PTP_TIMESTAMP_MODULUS_NS = (1 << 48) * 1_000_000_000


def timestamp_delta_ns(current: int, previous: int) -> int:
    """Delta between two PTP timestamps in nanoseconds (48-bit wrap aware)."""
    difference = current - previous
    if difference < 0:
        difference += PTP_TIMESTAMP_MODULUS_NS
    return difference


@dataclass
class CheckSection:
    """Generic check section for rendering/reporting."""

    name: str
    status: str  # ok|fail|warn|na
    summary: str = ""
    errors: List[object] = field(default_factory=list)
