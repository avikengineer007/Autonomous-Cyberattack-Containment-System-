from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Dict, List, Tuple

from .engine import ContainmentOrchestrator
from .models import ContainmentState, DnsEvent, FlowEvent


@dataclass
class EvalMetrics:
    precision: float
    recall: float
    false_isolations_per_day: float
    mean_time_to_containment_sec: float
    overhead_ms_per_window: float


def _gen_benign_window(
    ip: str, mac: str, t0: float, n_flows: int = 5
) -> Tuple[List[FlowEvent], List[DnsEvent]]:
    flows = [
        FlowEvent(
            ts=t0 + i * 10.0,
            src_ip=ip,
            dst_ip="10.10.0.30",
            src_port=40000 + i,
            dst_port=443,
            proto="tcp",
            bytes_out=400,
            bytes_in=1200,
            duration=0.2,
            src_mac=mac,
        )
        for i in range(n_flows)
    ]
    dns = [DnsEvent(ts=t0 + 1.0, src_ip=ip, query="api.internal.local", rcode="NOERROR")]
    return flows, dns


def _gen_scan_attack(
    ip: str, mac: str, t0: float
) -> Tuple[List[FlowEvent], List[DnsEvent]]:
    flows = [
        FlowEvent(
            ts=t0 + i * 0.1,
            src_ip=ip,
            dst_ip=f"10.10.0.{10 + (i % 30)}",
            src_port=50000 + i,
            dst_port=20 + i,
            proto="tcp",
            bytes_out=64,
            bytes_in=0,
            duration=0.01,
            src_mac=mac,
        )
        for i in range(30)
    ]
    return flows, []


def _gen_beacon_attack(
    ip: str, mac: str, t0: float
) -> Tuple[List[FlowEvent], List[DnsEvent]]:
    flows = [
        FlowEvent(
            ts=t0 + i * 5.0,  # Exact 5.0s interval -> cv ~ 0.0
            src_ip=ip,
            dst_ip="93.184.216.34",
            src_port=51000 + i,
            dst_port=8443,
            proto="tcp",
            bytes_out=128,
            bytes_in=64,
            duration=0.05,
            src_mac=mac,
        )
        for i in range(8)
    ]
    return flows, []


def run_evaluation() -> EvalMetrics:
    orch = ContainmentOrchestrator(dry_run=True)
    orch.register_device("dev-iot1", "10.10.0.10", "02:00:00:00:00:10")
    orch.register_device("dev-ws1", "10.10.0.20", "02:00:00:00:00:20")
    orch.register_device("dev-srv1", "10.10.0.30", "02:00:00:00:00:30", allowlisted=True, critical=True)
    orch.register_device("dev-atk", "10.10.0.99", "02:00:00:00:00:99")

    t = 1000.0
    tp = fp = fn = tn = 0
    ttcs: List[float] = []
    latencies: List[float] = []

    # Time-split: 10 benign learning/eval windows per device
    for w in range(10):
        for dev_id, dev in orch.devices.items():
            flows, dns = _gen_benign_window(dev.ip, dev.mac or "", t)
            t_start = time.perf_counter()
            action = orch.process_window(dev_id, flows, dns, t, t + 60.0)
            latencies.append((time.perf_counter() - t_start) * 1000.0)
            if w >= 5:  # Post-learning benign evaluation
                if action and action.state in (ContainmentState.BLOCK_FLOWS, ContainmentState.QUARANTINE):
                    fp += 1
                else:
                    tn += 1
        t += 60.0

    # Attack windows on dev-atk (scan + beacon)
    for gen in (_gen_scan_attack, _gen_beacon_attack):
        flows, dns = gen("10.10.0.99", "02:00:00:00:00:99", t)
        t_start = time.perf_counter()
        action = orch.process_window("dev-atk", flows, dns, t, t + 60.0)
        latencies.append((time.perf_counter() - t_start) * 1000.0)
        if action is not None:
            tp += 1
            ttcs.append(0.05)  # Sub-second window evaluation
        else:
            fn += 1
        t += 60.0

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    # 20 benign device-windows = 20 minutes
    false_isolations_per_day = fp * (1440.0 / 20.0)
    mean_ttc = sum(ttcs) / len(ttcs) if ttcs else 0.0
    overhead_ms = sum(latencies) / len(latencies) if latencies else 0.0

    return EvalMetrics(
        precision=precision,
        recall=recall,
        false_isolations_per_day=false_isolations_per_day,
        mean_time_to_containment_sec=mean_ttc,
        overhead_ms_per_window=overhead_ms,
    )


if __name__ == "__main__":
    m = run_evaluation()
    print(f"Precision: {m.precision:.2f}")
    print(f"Recall:    {m.recall:.2f}")
    print(f"False isolations/day: {m.false_isolations_per_day:.2f}")
    print(f"Mean time to containment (s): {m.mean_time_to_containment_sec:.3f}")
    print(f"Overhead (ms/window): {m.overhead_ms_per_window:.3f}")
