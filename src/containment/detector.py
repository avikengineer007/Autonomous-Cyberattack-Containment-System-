from __future__ import annotations

from typing import Dict, List, Optional

try:
    from sklearn.ensemble import IsolationForest
    HAS_SKLEARN = True
except ImportError:
    HAS_SKLEARN = False

from .baseline import DeviceBaseline
from .models import Alert, ContainmentState, FeatureVector


class DetectionEngine:
    """3-tier detection: explicit rules -> statistical Z-scores -> Isolation Forest."""

    def __init__(self, use_isolation_forest: bool = True) -> None:
        self.use_isolation_forest = use_isolation_forest and HAS_SKLEARN
        self.models: Dict[str, object] = {}

    def _fit_iforest_if_ready(self, baseline: DeviceBaseline) -> None:
        if not self.use_isolation_forest:
            return
        if len(baseline.history) >= 15 and baseline.device_id not in self.models:
            clf = IsolationForest(contamination=0.05, random_state=42)
            clf.fit(baseline.history)
            self.models[baseline.device_id] = clf

    @staticmethod
    def _recommended_state(risk_score: float) -> ContainmentState:
        if risk_score >= 85.0:
            return ContainmentState.QUARANTINE
        if risk_score >= 65.0:
            return ContainmentState.BLOCK_FLOWS
        if risk_score >= 40.0:
            return ContainmentState.RATE_LIMIT
        return ContainmentState.OBSERVE

    def evaluate(
        self,
        fv: FeatureVector,
        src_ip: str,
        baseline: DeviceBaseline,
        anomalous_dst_ips: Optional[List[str]] = None,
    ) -> Alert:
        reasons: List[str] = []
        risk = 0.0

        # Tier 1: Explicit rules (high-confidence indicators)
        if fv.unique_dst_ports >= 20 or fv.unique_dst_ips >= 25:
            risk += 55.0
            reasons.append(
                f"scan_fanout(ports={fv.unique_dst_ports}, ips={fv.unique_dst_ips})"
            )

        if fv.flow_count >= 4 and fv.iat_cv < 0.08 and fv.internal_flow_ratio < 0.5:
            risk += 45.0
            reasons.append(f"beaconing_regular_iat(cv={fv.iat_cv:.3f})")

        if fv.dns_query_count >= 10 and fv.dns_nxdomain_ratio >= 0.4:
            risk += 40.0
            reasons.append(f"dns_nxdomain_spike(ratio={fv.dns_nxdomain_ratio:.2f})")

        if fv.dns_query_count >= 5 and fv.dns_avg_entropy >= 4.2:
            risk += 35.0
            reasons.append(f"dns_high_entropy(entropy={fv.dns_avg_entropy:.2f})")

        # Tier 2: Statistical Z-score against per-device baseline
        if not baseline.is_learning:
            z = baseline.z_scores(fv)
            for feat, zval in z.items():
                if zval >= 3.5:
                    contrib = min(25.0, (zval - 2.5) * 8.0)
                    risk += contrib
                    reasons.append(f"{feat} +{zval:.1f} sigma")

        # Tier 3: Isolation Forest
        self._fit_iforest_if_ready(baseline)
        clf = self.models.get(baseline.device_id)
        if clf is not None:
            vec = [baseline.to_vector(fv)]
            pred = clf.predict(vec)[0]  # -1 = anomaly, 1 = normal
            if pred == -1:
                risk += 20.0
                reasons.append("isolation_forest_anomaly")

        risk_score = min(100.0, round(risk, 2))
        return Alert(
            ts=fv.window_end,
            device_id=fv.device_id,
            src_ip=src_ip,
            risk_score=risk_score,
            reasons=reasons,
            recommended_state=self._recommended_state(risk_score),
            anomalous_dst_ips=anomalous_dst_ips or [],
        )
