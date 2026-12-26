from __future__ import annotations

from typing import Dict, Optional, Set, Tuple

from .models import ContainmentState


class SpoofingTracker:
    """Tracks multi-factor device identity (MAC, IP, DHCP fingerprint) to catch
    quarantine evasion via MAC or IP spoofing.
    """

    def __init__(self) -> None:
        self.ip_to_mac: Dict[str, str] = {}
        self.mac_to_ip: Dict[str, str] = {}
        self.quarantined_macs: Set[str] = set()
        self.quarantined_ips: Set[str] = set()
        self.quarantined_dhcp_fps: Set[str] = set()

    def mark_quarantined(
        self, ip: str, mac: Optional[str], dhcp_fp: Optional[str] = None
    ) -> None:
        self.quarantined_ips.add(ip)
        if mac:
            self.quarantined_macs.add(mac.lower())
        if dhcp_fp:
            self.quarantined_dhcp_fps.add(dhcp_fp)

    def clear_quarantine(
        self, ip: str, mac: Optional[str], dhcp_fp: Optional[str] = None
    ) -> None:
        self.quarantined_ips.discard(ip)
        if mac:
            self.quarantined_macs.discard(mac.lower())
        if dhcp_fp:
            self.quarantined_dhcp_fps.discard(dhcp_fp)

    def check_identity(
        self, ip: str, mac: Optional[str], dhcp_fp: Optional[str] = None
    ) -> Tuple[bool, Optional[str]]:
        """Returns (is_spoof_or_evasion, reason)."""
        mac_l = mac.lower() if mac else None

        # 1. Quarantined MAC reappearing with a new IP
        if mac_l and mac_l in self.quarantined_macs and ip not in self.quarantined_ips:
            return True, f"quarantined_mac_new_ip(mac={mac_l}, new_ip={ip})"

        # 2. Quarantined IP reappearing with a new MAC
        if ip in self.quarantined_ips and mac_l and mac_l not in self.quarantined_macs:
            return True, f"quarantined_ip_new_mac(ip={ip}, new_mac={mac_l})"

        # 3. Quarantined DHCP fingerprint reappearing under new MAC+IP
        if (
            dhcp_fp
            and dhcp_fp in self.quarantined_dhcp_fps
            and ip not in self.quarantined_ips
        ):
            return True, f"quarantined_dhcp_fp_evasion(ip={ip}, fp={dhcp_fp})"

        # 4. Sudden MAC/IP binding flip
        prev_mac = self.ip_to_mac.get(ip)
        if prev_mac and mac_l and prev_mac != mac_l:
            self.ip_to_mac[ip] = mac_l
            self.mac_to_ip[mac_l] = ip
            return True, f"ip_mac_binding_changed(ip={ip}, {prev_mac}->{mac_l})"

        if mac_l:
            self.ip_to_mac[ip] = mac_l
            self.mac_to_ip[mac_l] = ip
        return False, None
