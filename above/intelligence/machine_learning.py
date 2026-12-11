"""Optional ML-based traffic anomaly scoring for ABOVE 3.0.

Uses Isolation Forest on simple traffic window features.
This is an assistive signal only, not proof of malicious activity.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from above.core.logger import get_logger

logger = get_logger("intelligence.ml")


@dataclass
class TrafficWindow:
    packets: int = 0
    bytes: int = 0
    unique_src_ips: int = 0
    unique_dst_ips: int = 0
    unique_src_macs: int = 0
    arp_count: int = 0
    dns_count: int = 0
    dhcp_count: int = 0
    tcp_count: int = 0
    udp_count: int = 0
    icmp_count: int = 0
    broadcast_count: int = 0

    def as_features(self) -> list[float]:
        return [
            float(self.packets),
            float(self.bytes),
            float(self.unique_src_ips),
            float(self.unique_dst_ips),
            float(self.unique_src_macs),
            float(self.arp_count),
            float(self.dns_count),
            float(self.dhcp_count),
            float(self.tcp_count),
            float(self.udp_count),
            float(self.icmp_count),
            float(self.broadcast_count),
        ]


class TrafficAnomalyModel:
    """Isolation Forest model for traffic windows."""

    def __init__(self, *, contamination: float = 0.05, min_samples: int = 30, random_state: int = 42) -> None:
        self.contamination = contamination
        self.min_samples = min_samples
        self.random_state = random_state
        self._model: Any = None
        self._samples: list[list[float]] = []
        self._trained = False

    @property
    def trained(self) -> bool:
        return self._trained

    def add_window(self, window: TrafficWindow) -> None:
        self._samples.append(window.as_features())

    def can_train(self) -> bool:
        return len(self._samples) >= self.min_samples

    def train(self) -> bool:
        if not self.can_train():
            return False
        try:
            from sklearn.ensemble import IsolationForest
        except Exception as exc:
            logger.warning("scikit-learn not available: %s", exc)
            return False

        model = IsolationForest(
            contamination=self.contamination,
            random_state=self.random_state,
            n_estimators=100,
        )
        model.fit(self._samples)
        self._model = model
        self._trained = True
        logger.info("Trained IsolationForest on %s windows", len(self._samples))
        return True

    def score(self, window: TrafficWindow) -> Optional[dict[str, Any]]:
        """Return anomaly score for a window.

        More negative decision_function scores are more anomalous.
        """
        if not self._trained or self._model is None:
            return None
        try:
            features = [window.as_features()]
            pred = int(self._model.predict(features)[0])  # -1 anomaly, 1 normal
            score = float(self._model.decision_function(features)[0])
            return {
                "is_anomaly": pred == -1,
                "anomaly_score": score,
                "prediction": pred,
                "sample_count": len(self._samples),
                "explanation": "Isolation Forest score over traffic-window features; negative/low scores indicate unusual patterns relative to observed baseline.",
            }
        except Exception as exc:
            logger.warning("ML scoring failed: %s", exc)
            return None

    def train_and_score(self, window: TrafficWindow) -> Optional[dict[str, Any]]:
        self.add_window(window)
        if not self._trained and self.can_train():
            self.train()
        return self.score(window)
