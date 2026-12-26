# Threat Model

## 1. Assets to Protect
1. **Internal Network Devices**: Simulated IoT, workstations, and servers.
2. **Linux Gateway & Control Plane**: `nftables` ruleset, Zeek/Suricata telemetry, Python containment service.
3. **Management Access**: Admin SSH/API access to the gateway.
4. **Baseline Integrity**: Per-device behavioural profiles.

---

## 2. Threat Vectors & Mitigations

### 2.1 Same-Switch Lateral Movement (L2 Bypass)
- **Threat**: Two devices on the same unmanaged L2 switch/VLAN communicate directly via MAC/ARP without traversing the Linux gateway.
- **Limitation**: A router/gateway **cannot** intercept or block direct L2 switched traffic between two ports on the same unmanaged switch.
- **Mitigation**:
  - In the virtual lab and target deployment, isolate devices using **private VLANs / port isolation**, **host-based firewalls**, or **bridge-nf (`br_netfilter`)** where the Linux gateway acts as the L2 bridge.
  - Document this boundary explicitly as a deployment requirement.

### 2.2 Identity Spoofing (MAC / IP Spoofing)
- **Threat**: A quarantined device changes its MAC address and/or requests a new IP via DHCP (or sets a static IP) to evade `nftables` rules.
- **Mitigation**:
  - Track devices by **multi-factor identity**: MAC + IP + DHCP vendor/option fingerprint + behavioural profile.
  - Enforce **static/pinned DHCP leases** or **ARP-to-IP binding** (`nftables` ether + ip saddr matching) on the gateway.
  - Detect rapid MAC/IP churn on the same interface/subnet as a high-risk anomaly.

### 2.3 Baseline Poisoning ("Slow Boil")
- **Threat**: An attacker gradually increases beacon frequency or destination count over days/weeks so the EWMA baseline absorbs the malicious behaviour as normal.
- **Mitigation**:
  - Exclude any window with `risk_score > threshold` from baseline updates.
  - Cap maximum per-window baseline drift.
  - Retain a long-term "anchor" baseline snapshot for periodic comparison.

### 2.4 Management Lockout / Self-DoS
- **Threat**: False positive or attacker-triggered spoofed traffic causes the gateway to quarantine the admin workstation or itself.
- **Mitigation**:
  - Hardcoded **allowlist** for gateway interfaces, management subnets/ports, and critical infrastructure.
  - Containment rules live in a dedicated `nftables` table (`inet containment`) that is **never** allowed to drop established management SSH/API connections.
  - Dead-man's switch / TTL auto-expiry ensures temporary lockouts self-heal.

### 2.5 Telemetry Blindness / Resource Exhaustion
- **Threat**: High-rate traffic flood overwhelms Zeek or the Python ingestor, delaying containment.
- **Mitigation**:
  - Use `nftables` rate-limiting/synproxy at the perimeter.
  - Stream Zeek logs asynchronously with bounded queues and drop/sample policies under extreme load.
