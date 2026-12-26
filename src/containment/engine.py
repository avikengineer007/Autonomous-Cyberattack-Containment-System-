from __future__ import annotations

from collections import defaultdict
from typing import Dict, List, Optional

from .baseline import DeviceBaseline
from .detector import DetectionEngine
from .enforcer import ContainmentEnforcer
from .features import FeatureExtractor
from .models import (
    Alert,
    ContainmentAction,
    ContainmentState,
    DeviceIdentity,
    DnsEvent,
    FlowEvent,
)
from .spoofing import SpoofingTracker


class ContainmentOrchestrator:
    """End-to-end pipeline: telemetry -> features -> baseline -> detection -> spoofing -> containment."""

    def __init__(self, dry_run: bool = True) -> None:
        self.extractor = FeatureExtractor()
        self.baselines: Dict[str, DeviceBaseline] = {}
        self.devices: Dict[str, DeviceIdentity] = {}
        self.detector = DetectionEngine()
        self.spoofing = SpoofingTracker()
        self.enforcer = ContainmentEnforcer(dry_run=dry_run)
        self.alerts: List[Alert] = []

    def register_device(
        self,
        device_id: str,
        ip: str,
        mac: Optional[str] = None,
        allowlisted: bool = False,
        critical: bool = False,
    ) -> DeviceIdentity:
        dev = DeviceIdentity(
            device_id=device_id,
            mac=mac,
            ip=ip,
            allowlisted=allowlisted,
            critical=critical,
        )
        self.devices[device_id] = dev
        self.baselines.setdefault(device_id, DeviceBaseline(device_id=device_id))
        return dev

    def process_window(
        self,
        device_id: str,
        flows: List[FlowEvent],
        dns_events: List[DnsEvent],
        window_start: float,
        window_end: float,
    ) -> Optional[ContainmentAction]:
        dev = self.devices[device_id]
        baseline = self.baselines[device_id]

        # Check for spoofing / quarantine evasion
        mac = flows[0].src_mac if flows else dev.mac
        dhcp_fp = flows[0].dhcp_fingerprint if flows else dev.dhcp_fingerprint
        spoofed, spoof_reason = self.spoofing.check_identity(dev.ip, mac, dhcp_fp)

        fv = self.extractor.extract(device_id, flows, dns_events, window_start, window_end)
        dst_ips = list({f.dst_ip for f in flows})
        alert = self.detector.evaluate(fv, dev.ip, baseline, anomalous_dst_ips=dst_ips[:5])

        if spoofed and spoof_reason:
            alert.risk_score = min(100.0, alert.risk_score + 60.0)
            alert.reasons.append(spoof_reason)
            alert.recommended_state = ContainmentState.QUARANTINE

        # Gate baseline updates on low risk score (anti-poisoning)
        baseline.update(fv, alert.risk_score)
        self.enforcer.expire_stale(window_end)

        if alert.risk_score >= 40.0:
            self.alerts.append(alert)
            action = self.enforcer.apply(alert, dev, now=window_end)
            if action and action.state == ContainmentState.QUARANTINE and not action.pending_approval:
                self.spoofing.mark_quarantined(dev.ip, mac, dhcp_fp)
            return action
        return None
