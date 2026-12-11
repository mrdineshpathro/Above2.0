"""Statistical anomaly helpers.

The runtime detection engine performs windowed rate anomaly checks.
This module provides reusable helpers for statistical baselining.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class RollingRate:
    """Simple rolling rate tracker."""

    window_seconds: int = 60
    timestamps: list[float] = field(default_factory=list)

    def add(self, ts: float) -> None:
        self.timestamps.append(ts)
        cutoff = ts - self.window_seconds
        # prune occasionally
        if len(self.timestamps) > 1000:
            self.timestamps = [t for t in self.timestamps if t >= cutoff]

    def count(self, now: float) -> int:
        cutoff = now - self.window_seconds
        self.timestamps = [t for t in self.timestamps if t >= cutoff]
        return len(self.timestamps)


def zscore(value: float, mean: float, std: float) -> Optional[float]:
    if std == 0:
        return None
    return (value - mean) / std
