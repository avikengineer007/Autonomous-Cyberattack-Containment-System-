# System Design: Autonomous Cyberattack Containment System

## 1. Overview
The **Autonomous Cyberattack Containment System Using Network Behaviour Fingerprinting** learns per-device normal communication profiles using network metadata (no payload inspection) and enforces graduated, reversible, time-bounded containment actions via `nftables` when a device's behaviour indicates compromise.

### Core Principles
- **Metadata-only**: Uses connection/flow, DNS, and ARP/DHCP metadata from Zeek/Suricata; never inspects packet payloads.
- **Graduated & Reversible**: `OBSERVE` -> `RATE_LIMIT` -> `BLOCK_FLOWS` -> `QUARANTINE`. All actions have TTLs (expire automatically unless renewed), are logged, and can be rolled back.
- **Fail-Safe Management**: Management access (SSH/API to gateway) and critical infrastructure are allowlisted. Default mode is `dry-run`.
- **Anti-Spoofing**: Devices are tracked by a composite identity (switch port/VLAN if available, DHCP fingerprint, JA3/JA4/TLS SNI metadata, behavioural fingerprint) rather than trusting MAC or IP alone.

---

## 2. High-Level Architecture

```
[Simulated Devices / LAN]
        | (L2/L3 traffic)
        v
+-------------------------------------------------------+
| Linux Gateway (VM -> Raspberry Pi)                    |
|                                                       |
|  [NIC / Bridge] ---> [Zeek / Suricata] (Telemetry)    |
|        |                    |                         |
|        | (nftables)         v (JSON/EVE logs)         |
|        |             [Telemetry Ingestor]             |
|        |                    |                         |
|        |                    v                         |
|        |             [Feature Extractor]              |
|        |                    |                         |
|        |                    v                         |
|        |             [Baseline & Drift Engine]        |
|        |                    |                         |
|        |                    v                         |
|        |             [Detection Engine]               |
|        |             (Rules + Stats + IsolationForest)|
|        |                    |                         |
|        |                    v (Risk Score + Reasons)  |
|        |             [Containment Engine]             |
|        |             (Dry-Run / Enforcer + TTL)       |
|        |                    |                         |
|        +<-------------------+ (nftables atomic rules) |
+-------------------------------------------------------+
```

---

## 3. Fingerprinting & Detection Pipeline

### 3.1 Per-Device Baseline Features (Metadata Only)
Computed over sliding time windows (e.g., 1m, 5m, 1h):
- **Destinations**: Unique destination IPs/subnets, ASN/geo diversity, new-destination rate.
- **Ports & Protocols**: Destination port distribution, protocol mix (TCP/UDP/ICMP), ephemeral vs. well-known ratios.
- **DNS Behaviour**: Query rate, NXDOMAIN ratio, domain entropy/length, unique TLDs, DNS-over-HTTPS/unexpected resolvers.
- **Flow Size & Timing**: Bytes in/out, packets in/out, flow duration, inter-arrival time (IAT) regularity (beaconing detection).
- **Peer Relationships**: Internal vs. external ratio, east-west peer count, fan-out/fan-in.

### 3.2 Baseline Learning, Drift & Anti-Poisoning
- **New Devices**: Placed in a `LEARNING` state (e.g., 24h or N flows) with conservative default rules; flagged if immediate scanning/beaconing occurs.
- **Legitimate Updates & Drift**: Exponentially weighted moving average (EWMA) with slow adaptation rate $\alpha$ for stable features.
- **Anti-Poisoning**:
  - **Frozen/Anchor Windows**: Updates to the baseline are gated—anomalous windows (risk score above threshold) are *excluded* from baseline updates.
  - **Rate-of-Change Cap**: Maximum allowed shift per update cycle prevents slow-boil poisoning.

### 3.3 Detection Tiers
1. **Explicit Rules**: Hard-coded high-confidence indicators (e.g., port scan fan-out > threshold, known-bad DNS tunneling patterns, unauthorized DHCP/ARP spoofing).
2. **Statistical Baselines**: Z-score / Robust MAD (Median Absolute Deviation) against per-device historical distributions.
3. **Machine Learning (Isolation Forest)**: Trained on per-device (or device-class) feature vectors to catch multi-dimensional anomalies.
4. **Explainability**: Every alert outputs a normalized `risk_score` (0–100) and a list of human-readable `reasons` (e.g., `["new_external_dest_rate +4.2 sigma", "nxdomain_ratio=0.45"]`).

---

## 4. Containment Engine

### 4.1 Graduated States
| State | Risk Score | Action | Default TTL |
|---|---|---|---|
| `OBSERVE` | 0–39 | Log only, no enforcement | N/A |
| `RATE_LIMIT` | 40–64 | `nftables` meter/limit on new flows/bandwidth | 10 min |
| `BLOCK_FLOWS` | 65–84 | Drop specific anomalous dest IP/port flows | 15 min |
| `QUARANTINE` | 85–100 | Drop all forwarding/east-west routed traffic; allow only DHCP/DNS/ARP to gateway (or full drop) | 30 min |

### 4.2 Safety & Rollback
- **Dry-Run Default**: Logs intended `nftables` commands without applying them unless `--enforce` is enabled.
- **Allowlist**: Gateway IPs, management SSH/UI ports, and critical devices (e.g., DNS/DHCP servers, medical/safety devices) require human approval before `BLOCK_FLOWS` or `QUARANTINE`.
- **Auto-Expiry & Rollback**: Every rule is tagged with a timestamp/TTL. A watchdog removes expired rules. A `rollback` command atomically flushes the containment `nftables` table/chain while leaving base routing and management rules intact.
