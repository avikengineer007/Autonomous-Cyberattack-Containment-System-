#!/usr/bin/env bash
set -euo pipefail

for ns in dev-iot1 dev-ws1 dev-srv1 dev-atk; do
    echo "[*] Removing namespace $ns..."
    ip netns del "$ns" 2>/dev/null || true
    ip link del "veth-${ns}" 2>/dev/null || true
done

echo "[*] Removing bridge br0..."
ip link set br0 down 2>/dev/null || true
ip link del br0 type bridge 2>/dev/null || true
echo "[+] Lab teardown complete."
