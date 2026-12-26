from __future__ import annotations

import subprocess
import uuid
from typing import Callable, Dict, List, Optional, Set

from .models import Alert, ContainmentAction, ContainmentState, DeviceIdentity


DEFAULT_TTLS = {
    ContainmentState.RATE_LIMIT: 600.0,   # 10 min
    ContainmentState.BLOCK_FLOWS: 900.0,  # 15 min
    ContainmentState.QUARANTINE: 1800.0,  # 30 min
}


class ContainmentEnforcer:
    """Manages graduated containment actions via nftables with dry-run default,
    TTL auto-expiry, allowlists, human approval for critical devices, and rollback.
    """

    def __init__(
        self,
        dry_run: bool = True,
        allowlisted_ips: Optional[Set[str]] = None,
        cmd_runner: Optional[Callable[[List[str]], int]] = None,
    ) -> None:
        self.dry_run = dry_run
        self.allowlisted_ips: Set[str] = allowlisted_ips or {"10.10.0.1", "10.10.0.30"}
        self.cmd_runner = cmd_runner or self._default_runner
        self.active_actions: Dict[str, ContainmentAction] = {}
        self.audit_log: List[ContainmentAction] = []

    @staticmethod
    def _default_runner(cmd: List[str]) -> int:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        return proc.returncode

    def _build_nft_commands(
        self,
        state: ContainmentState,
        src_ip: str,
        src_mac: Optional[str],
        blocked_dst_ips: List[str],
    ) -> List[str]:
        cmds: List[str] = []
        if state == ContainmentState.RATE_LIMIT:
            cmds.append(
                f"nft add rule inet containment forward ip saddr {src_ip} "
                f"limit rate 10/second accept"
            )
            cmds.append(
                f"nft add rule inet containment forward ip saddr {src_ip} drop"
            )
        elif state == ContainmentState.BLOCK_FLOWS:
            for dst in blocked_dst_ips:
                cmds.append(
                    f"nft add rule inet containment forward ip saddr {src_ip} "
                    f"ip daddr {dst} drop"
                )
        elif state == ContainmentState.QUARANTINE:
            cmds.append(
                f"nft add rule inet containment forward ip saddr {src_ip} drop"
            )
            if src_mac:
                cmds.append(
                    f"nft add rule inet containment forward ether saddr {src_mac} drop"
                )
        return cmds

    def apply(
        self,
        alert: Alert,
        device: DeviceIdentity,
        now: float,
        human_approved: bool = False,
    ) -> Optional[ContainmentAction]:
        state = alert.recommended_state
        if state == ContainmentState.OBSERVE:
            return None

        # Never contain allowlisted gateway/management IPs
        if device.allowlisted or alert.src_ip in self.allowlisted_ips:
            return None

        pending_approval = False
        if device.critical and state in (
            ContainmentState.BLOCK_FLOWS,
            ContainmentState.QUARANTINE,
        ) and not human_approved:
            pending_approval = True

        ttl = DEFAULT_TTLS.get(state, 600.0)
        nft_cmds = self._build_nft_commands(
            state, alert.src_ip, device.mac, alert.anomalous_dst_ips
        )

        action = ContainmentAction(
            action_id=str(uuid.uuid4())[:8],
            device_id=device.device_id,
            src_ip=alert.src_ip,
            src_mac=device.mac,
            state=state,
            created_at=now,
            expires_at=now + ttl,
            dry_run=self.dry_run or pending_approval,
            reasons=list(alert.reasons),
            blocked_dst_ips=list(alert.anomalous_dst_ips),
            pending_approval=pending_approval,
            nft_commands=nft_cmds,
        )

        if not action.dry_run:
            for cmd_str in nft_cmds:
                self.cmd_runner(cmd_str.split())

        if not pending_approval:
            device.state = state
            self.active_actions[device.device_id] = action
        self.audit_log.append(action)
        return action

    def expire_stale(self, now: float) -> List[ContainmentAction]:
        expired: List[ContainmentAction] = []
        for dev_id, action in list(self.active_actions.items()):
            if now >= action.expires_at:
                action.rolled_back = True
                expired.append(action)
                del self.active_actions[dev_id]
        return expired

    def rollback_all(self) -> int:
        count = len(self.active_actions)
        if not self.dry_run and count > 0:
            self.cmd_runner(["nft", "flush", "table", "inet", "containment"])
        for action in self.active_actions.values():
            action.rolled_back = True
        self.active_actions.clear()
        return count
