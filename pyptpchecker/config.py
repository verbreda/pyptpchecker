"""Analysis configuration."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Set


@dataclass(frozen=True)
class AnalysisConfig:
    """Configuration for PTP analysis.

    Defaults match common 802.1AS/gPTP peer-delay settings.
    """

    sync_interval: float = 0.125
    pdelay_interval: float = 1.0
    follow_up_timeout: float = 0.010
    tolerance: float = 0.25
    # Sanity bound for a single message's correctionField (nanoseconds).
    correction_limit_ns: float = 1_000_000_000.0  # 1 second
    domains: Optional[Set[int]] = None
    # Scope/profile. Only PTPv2 over L2 peer-delay is validated.
    profile: str = "ieee1588-v2-l2-pdelay"
    strict: bool = False

    def with_domains(self, domains: Optional[Set[int]]) -> "AnalysisConfig":
        return AnalysisConfig(
            sync_interval=self.sync_interval,
            pdelay_interval=self.pdelay_interval,
            follow_up_timeout=self.follow_up_timeout,
            tolerance=self.tolerance,
            correction_limit_ns=self.correction_limit_ns,
            domains=set(domains) if domains else None,
            profile=self.profile,
            strict=self.strict,
        )
