from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Dict

from .engine import ContainmentOrchestrator


def build_status_payload(orchestrator: ContainmentOrchestrator) -> Dict[str, Any]:
    return {
        "dry_run": orchestrator.enforcer.dry_run,
        "devices": {
            dev_id: {
                "ip": dev.ip,
                "mac": dev.mac,
                "state": dev.state.value,
                "allowlisted": dev.allowlisted,
                "critical": dev.critical,
            }
            for dev_id, dev in orchestrator.devices.items()
        },
        "active_actions": [
            {
                "action_id": a.action_id,
                "device_id": a.device_id,
                "state": a.state.value,
                "dry_run": a.dry_run,
                "pending_approval": a.pending_approval,
                "reasons": a.reasons,
            }
            for a in orchestrator.enforcer.active_actions.values()
        ],
        "recent_alerts": [
            {
                "device_id": al.device_id,
                "risk_score": al.risk_score,
                "recommended_state": al.recommended_state.value,
                "reasons": al.reasons,
            }
            for al in orchestrator.alerts[-20:]
        ],
    }


def serve_dashboard(
    orchestrator: ContainmentOrchestrator, host: str = "127.0.0.1", port: int = 8080
) -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            payload = build_status_payload(orchestrator)
            body = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            return

    HTTPServer((host, port), Handler).serve_forever()
