# Virtual Lab Topology

## 1. Overview
The lab runs on a single Linux host (VM) using network namespaces (`ip netns`) or lightweight containers/VMs connected to a Linux bridge (`br0`) managed by the gateway. This allows realistic L2/L3 traffic, `nftables` enforcement, and Zeek telemetry without requiring external hardware.

```
                  +-----------------------------------+
                  |        Linux Gateway (Host/VM)    |
                  |                                   |
                  |  eth0 (WAN/Mgmt) <--- Admin SSH   |
                  |                                   |
                  |  br0 (LAN Bridge: 10.10.0.1/24)   |
                  |   |  (Zeek monitors br0)          |
                  |   |  (nftables enforces on br0/fw)|
                  +---+-------------------------------+
                      |
       +--------------+--------------+--------------+
       |              |              |              |
  +----v----+    +----v----+    +----v----+    +----v----+
  | dev-iot1|    | dev-ws1 |    | dev-srv1|    | dev-atk |
  |10.10.0.10|   |10.10.0.20|   |10.10.0.30|   |10.10.0.99|
  | (Sensor)|    |(Workstn)|    | (HTTP/  |    |(Sim     |
  |         |    |         |    |  DNS)   |    | Attacker|
  +---------+    +---------+    +---------+    +---------+
```

## 2. Addressing & Interfaces
- **Gateway LAN (`br0`)**: `10.10.0.1/24`
- **Simulated Devices** (each in its own `ip netns` connected via `veth` pairs to `br0`):
  - `dev-iot1`: `10.10.0.10/24` — Periodic telemetry/MQTT-like HTTP POSTs to `dev-srv1` and external NTP/DNS.
  - `dev-ws1`: `10.10.0.20/24` — Normal web browsing / DNS queries.
  - `dev-srv1`: `10.10.0.30/24` — Internal DNS/HTTP server (allowlisted critical device).
  - `dev-atk`: `10.10.0.99/24` — Normal baseline initially, then executes safe simulated attacks (port scan, C2 beaconing, data exfiltration, MAC/IP spoofing).

## 3. Why `br0` + `br_netfilter`?
By placing each simulated device on a separate `veth` port of `br0` with `net.bridge.bridge-nf-call-iptables=1` (and `nftables` `bridge` / `inet` family hooks), the gateway **can** inspect and enforce on device-to-device traffic in the lab. In a physical deployment with an unmanaged switch, device-to-device traffic on the same switch bypasses the gateway unless port isolation / PVLANs are used.

## 4. Raspberry Pi Portability
- **CPU/RAM**: Python services + Zeek (or Suricata) + `nftables` are lightweight; on Raspberry Pi 4/5 (4GB+ RAM), Zeek can be configured with `AF_PACKET` and reduced worker threads.
- **Storage**: Logs rotate to `/var/log/containment/` with size caps to protect SD card longevity.
