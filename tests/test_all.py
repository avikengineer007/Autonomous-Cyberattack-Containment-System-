import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from containment import ContainmentOrchestrator, ContainmentState, TelemetryIngestor
from containment.dashboard import build_status_payload
from containment.evaluate import run_evaluation


def test_zeek_and_suricata_ingestion():
    ing = TelemetryIngestor(max_queue_size=10)
    f1 = ing.ingest_zeek_conn_line(
        json.dumps({"ts": 1.0, "id.orig_h": "10.10.0.10", "id.resp_h": "10.10.0.30", "id.orig_p": 1234, "id.resp_p": 443, "proto": "tcp"})
    )
    d1 = ing.ingest_zeek_dns_line(
        json.dumps({"ts": 2.0, "id.orig_h": "10.10.0.10", "query": "example.com", "rcode_name": "NOERROR"})
    )
    f2 = ing.ingest_suricata_eve_line(
        json.dumps({"timestamp_epoch": 3.0, "event_type": "flow", "src_ip": "10.10.0.20", "dest_ip": "1.1.1.1", "src_port": 5555, "dest_port": 53, "proto": "udp", "flow": {"bytes_toserver": 60, "bytes_toclient": 120}})
    )
    assert f1 is not None and d1 is not None and f2 is not None
    assert len(list(ing.drain())) == 3


def test_dry_run_allowlist_and_rollback():
    executed = []
    orch = ContainmentOrchestrator(dry_run=False)
    orch.enforcer.cmd_runner = lambda cmd: (executed.append(cmd), 0)[1]
    orch.register_device("dev-srv1", "10.10.0.30", "02:00:00:00:00:30", allowlisted=True, critical=True)
    orch.register_device("dev-atk", "10.10.0.99", "02:00:00:00:00:99")

    # Allowlisted device should never be contained
    from containment.evaluate import _gen_scan_attack
    flows_srv, _ = _gen_scan_attack("10.10.0.30", "02:00:00:00:00:30", 100.0)
    assert orch.process_window("dev-srv1", flows_srv, [], 100.0, 160.0) is None

    # Non-allowlisted attacker should be contained and then rolled back
    flows_atk, _ = _gen_scan_attack("10.10.0.99", "02:00:00:00:00:99", 100.0)
    action = orch.process_window("dev-atk", flows_atk, [], 100.0, 160.0)
    assert action is not None
    assert len(executed) > 0
    assert orch.enforcer.rollback_all() == 1
    assert any("flush" in cmd for cmd in executed[-1])


def test_spoofing_evasion_detected():
    orch = ContainmentOrchestrator(dry_run=True)
    orch.register_device("dev-atk", "10.10.0.99", "02:00:00:00:00:99")
    orch.spoofing.mark_quarantined("10.10.0.99", "02:00:00:00:00:99")
    spoofed, reason = orch.spoofing.check_identity("10.10.0.99", "02:00:00:00:00:aa")
    assert spoofed is True
    assert "quarantined_ip_new_mac" in (reason or "")


def test_evaluation_and_dashboard():
    metrics = run_evaluation()
    assert metrics.precision == 1.0
    assert metrics.recall == 1.0
    assert metrics.false_isolations_per_day == 0.0

    orch = ContainmentOrchestrator(dry_run=True)
    orch.register_device("dev-iot1", "10.10.0.10", "02:00:00:00:00:10")
    payload = build_status_payload(orch)
    assert payload["dry_run"] is True
    assert "dev-iot1" in payload["devices"]
