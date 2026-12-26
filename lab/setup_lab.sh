#!/usr/bin/env bash
set -euo pipefail

# Setup isolated virtual lab using Linux bridge + network namespaces
BRIDGE="br0"
GATEWAY_IP="10.10.0.1/24"

echo "[*] Enabling br_netfilter and IP forwarding..."
modprobe br_netfilter || true
sysctl -w net.ipv4.ip_forward=1 >/dev/null
sysctl -w net.bridge.bridge-nf-call-iptables=1 >/dev/null || true

echo "[*] Creating bridge $BRIDGE..."
ip link add name "$BRIDGE" type bridge 2>/dev/null || true
ip addr replace "$GATEWAY_IP" dev "$BRIDGE"
ip link set "$BRIDGE" up

create_ns() {
    local ns="$1"
    local ip_cidr="$2"
    local mac="$3"
    local veth_host="veth-${ns}"
    local veth_ns="eth0"

    echo "[*] Creating namespace $ns ($ip_cidr, $mac)..."
    ip netns add "$ns" 2>/dev/null || true
    ip link add "$veth_host" type veth peer name "$veth_ns" netns "$ns"
    ip link set "$veth_host" master "$BRIDGE"
    ip link set "$veth_host" up

    ip netns exec "$ns" ip link set lo up
    ip netns exec "$ns" ip link set "$veth_ns" address "$mac"
    ip netns exec "$ns" ip addr replace "$ip_cidr" dev "$veth_ns"
    ip netns exec "$ns" ip link set "$veth_ns" up
    ip netns exec "$ns" ip route replace default via 10.10.0.1
}

create_ns "dev-iot1" "10.10.0.10/24" "02:00:00:00:00:10"
create_ns "dev-ws1"  "10.10.0.20/24" "02:00:00:00:00:20"
create_ns "dev-srv1" "10.10.0.30/24" "02:00:00:00:00:30"
create_ns "dev-atk"  "10.10.0.99/24" "02:00:00:00:00:99"

echo "[+] Lab setup complete. Bridge $BRIDGE at $GATEWAY_IP."
