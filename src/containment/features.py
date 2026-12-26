from __future__ import annotations

import ipaddress
import math
from collections import Counter
from typing import Iterable, List, Set

from .models import DnsEvent, FeatureVector, FlowEvent


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_internal(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_private
    except ValueError:
        return False


class FeatureExtractor:
    """Extracts metadata-only per-device behavioural features over a time window."""

    def __init__(self) -> None:
        self.known_destinations: dict[str, Set[str]] = {}

    def extract(
        self,
        device_id: str,
        flows: Iterable[FlowEvent],
        dns_events: Iterable[DnsEvent],
        window_start: float,
        window_end: float,
    ) -> FeatureVector:
        flow_list: List[FlowEvent] = sorted(flows, key=lambda f: f.ts)
        dns_list: List[DnsEvent] = list(dns_events)

        known = self.known_destinations.setdefault(device_id, set())
        dst_ips = [f.dst_ip for f in flow_list]
        dst_ports = [f.dst_port for f in flow_list]

        new_dsts = sum(1 for ip in dst_ips if ip not in known)
        new_dst_ip_ratio = new_dsts / len(flow_list) if flow_list else 0.0
        known.update(dst_ips)

        internal_count = sum(1 for ip in dst_ips if _is_internal(ip))
        internal_flow_ratio = internal_count / len(flow_list) if flow_list else 1.0

        bytes_out = sum(f.bytes_out for f in flow_list)
        bytes_in = sum(f.bytes_in for f in flow_list)
        mean_duration = (
            sum(f.duration for f in flow_list) / len(flow_list) if flow_list else 0.0
        )

        # Inter-arrival time coefficient of variation (low CV with >=4 flows => regular beaconing)
        iat_cv = 1.0
        if len(flow_list) >= 4:
            iats = [
                flow_list[i].ts - flow_list[i - 1].ts
                for i in range(1, len(flow_list))
            ]
            mean_iat = sum(iats) / len(iats)
            if mean_iat > 0:
                var = sum((x - mean_iat) ** 2 for x in iats) / len(iats)
                iat_cv = math.sqrt(var) / mean_iat

        nxdomain_count = sum(1 for d in dns_list if d.rcode.upper() == "NXDOMAIN")
        dns_nxdomain_ratio = nxdomain_count / len(dns_list) if dns_list else 0.0
        dns_avg_entropy = (
            sum(_shannon_entropy(d.query) for d in dns_list) / len(dns_list)
            if dns_list
            else 0.0
        )

        return FeatureVector(
            device_id=device_id,
            window_start=window_start,
            window_end=window_end,
            flow_count=len(flow_list),
            unique_dst_ips=len(set(dst_ips)),
            unique_dst_ports=len(set(dst_ports)),
            new_dst_ip_ratio=new_dst_ip_ratio,
            internal_flow_ratio=internal_flow_ratio,
            bytes_out_total=bytes_out,
            bytes_in_total=bytes_in,
            mean_duration=mean_duration,
            iat_cv=iat_cv,
            dns_query_count=len(dns_list),
            dns_nxdomain_ratio=dns_nxdomain_ratio,
            dns_avg_entropy=dns_avg_entropy,
        )
