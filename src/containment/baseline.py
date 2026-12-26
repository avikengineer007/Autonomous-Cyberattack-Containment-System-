from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Dict, List

from .models import FeatureVector

TRACKED_FEATURES = (
    "flow_count",
    "unique_dst_ips",
    "unique_dst_ports",
    "new_dst_ip_ratio",
    "bytes_out_total",
    "dns_query_count",
    "dns_nxdomain_ratio",
    "dns_avg_entropy",
)


@dataclass
class FeatureStats:
    mean: float = 0.0
    var: float = 1e-6
    count: int = 0

    @property
    def std(self) -> float:
        return max(math.sqrt(self.var), 1e-3)


@dataclass
class DeviceBaseline:
    device_id: str
    stats: Dict[str, FeatureStats] = field(default_factory=dict)
    learning_windows: int = 0
    min_learning_windows: int = 5
    alpha: float = 0.1  # EWMA adaptation rate
    max_drift_ratio: float = 0.25  # Anti-poisoning: cap per-update shift
    history: List[List[float]] = field(default_factory=list)

    @property
    def is_learning(self) -> bool:
        return self.learning_windows < self.min_learning_windows

    def to_vector(self, fv: FeatureVector) -> List[float]:
        return [float(getattr(fv, name)) for name in TRACKED_FEATURES]

    def update(self, fv: FeatureVector, risk_score: float, gate_threshold: float = 40.0) -> bool:
        """Update baseline if risk_score is below gate_threshold (anti-poisoning).

        Returns True if baseline was updated, False if gated/rejected.
        """
        if not self.is_learning and risk_score >= gate_threshold:
            return False

        for name in TRACKED_FEATURES:
            val = float(getattr(fv, name))
            st = self.stats.setdefault(name, FeatureStats())
            if st.count == 0:
                st.mean = val
                st.var = 1.0
            else:
                # Cap per-window shift to prevent slow-boil poisoning
                delta = val - st.mean
                max_delta = max(abs(st.mean) * self.max_drift_ratio, 5.0)
                if abs(delta) > max_delta and not self.is_learning:
                    delta = math.copysign(max_delta, delta)
                new_mean = st.mean + self.alpha * delta
                st.var = (1 - self.alpha) * st.var + self.alpha * (delta ** 2)
                st.mean = new_mean
            st.count += 1

        self.learning_windows += 1
        self.history.append(self.to_vector(fv))
        if len(self.history) > 500:
            self.history.pop(0)
        return True

    def z_scores(self, fv: FeatureVector) -> Dict[str, float]:
        scores: Dict[str, float] = {}
        for name in TRACKED_FEATURES:
            val = float(getattr(fv, name))
            st = self.stats.get(name)
            if st is None or st.count < 2:
                scores[name] = 0.0
            else:
                scores[name] = (val - st.mean) / st.std
        return scores
