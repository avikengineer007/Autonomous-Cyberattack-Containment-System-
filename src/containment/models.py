from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional


class ContainmentState(str, Enum):
    OBSERVE = "OBSERVE"
    RATE_LIMIT = "RATE_LIMIT"
    BLOCK_FLOWS = "BLOCK_FLOWS"
    QUARANTINE = "QUARANTINE"


@dataclass
class FlowEvent:
    ts: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    proto: str  # tcp, udp, icmp
    bytes_in: int = 0
    bytes_out: int = 0
    packets_in: int = 0
    packets_out: int = 0
    duration: float = 0.0
    src_mac: Optional[str] = None
    dhcp_fingerprint: Optional[str] = None


@dataclass
class DnsEvent:
    ts: float
    src_ip: str
    query: str
    qtype: str = "A"
    rcode: str = "NOERROR"  # NOERROR, NXDOMAIN, etc.


@dataclass
class DeviceIdentity:
    device_id: str
    mac: Optional[str]
    ip: str
    dhcp_fingerprint: Optional[str] = None
    allowlisted: bool = False
    critical: bool = False
    first_seen: float = 0.0
    last_seen: float = 0.0
    state: ContainmentState = ContainmentState.OBSERVE


@dataclass
class FeatureVector:
    device_id: str
    window_start: float
    window_end: float
    flow_count: int
    unique_dst_ips: int
    unique_dst_ports: int
    new_dst_ip_ratio: float
    internal_flow_ratio: float
    bytes_out_total: int
    bytes_in_total: int
    mean_duration: float
    iat_cv: float  # Coefficient of variation of inter-arrival times (low = beaconing)
    dns_query_count: int
    dns_nxdomain_ratio: float
    dns_avg_entropy: float


@dataclass
class Alert:
    ts: float
    device_id: str
    src_ip: str
    risk_score: float  # 0-100
    reasons: List[str]
    recommended_state: ContainmentState
    anomalous_dst_ips: List[str] = field(default_factory=list)


@dataclass
class ContainmentAction:
    action_id: str
    device_id: str
    src_ip: str
    src_mac: Optional[str]
    state: ContainmentState
    created_at: float
    expires_at: float
    dry_run: bool
    reasons: List[str]
    blocked_dst_ips: List[str] = field(default_factory=list)
    rolled_back: bool = False
    pending_approval: bool = False
    nft_commands: List[str] = field(default_factory=list)
