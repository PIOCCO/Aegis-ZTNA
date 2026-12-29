#!/usr/bin/env bash
# AegisZTNA — Linux Network TUN & Routing Configuration Script
# This script prepares a Linux host for running the AegisZTNA VPN Gateway data plane.

set -euo pipefail

DEV_NAME="${1:-aegis0}"
GATEWAY_IP="${2:-10.8.0.1}"
SUBNET_CIDR="${3:-10.8.0.0/24}"
EGRESS_IFACE="${4:-$(ip route show default | awk '{print $5}' | head -n1)}"

echo "=== AegisZTNA Linux Network Setup ==="
echo "TUN Interface:    ${DEV_NAME}"
echo "Gateway Virtual IP: ${GATEWAY_IP}"
echo "Client Subnet:    ${SUBNET_CIDR}"
echo "Egress Interface: ${EGRESS_IFACE}"

# 1. Ensure kernel TUN module is loaded
if ! lsmod | grep -q "^tun"; then
    echo "[*] Loading Linux 'tun' kernel module..."
    modprobe tun
fi

# 2. Enable IPv4 packet forwarding in the Linux kernel
echo "[*] Enabling net.ipv4.ip_forward..."
sysctl -w net.ipv4.ip_forward=1 > /dev/null

# 3. Create persistent TUN interface (if not already created by gateway binary)
if ! ip link show "${DEV_NAME}" > /dev/null 2>&1; then
    echo "[*] Creating TUN interface ${DEV_NAME}..."
    ip tuntap add mode tun dev "${DEV_NAME}" user "$(id -u)"
fi

# 4. Assign Gateway IP and bring interface up
echo "[*] Configuring interface IP ${GATEWAY_IP}/24 and MTU 1420..."
ip addr add "${GATEWAY_IP}/24" dev "${DEV_NAME}" 2>/dev/null || true
ip link set dev "${DEV_NAME}" mtu 1420 up

# 5. Configure NAT / Masquerade for outbound Internet/LAN access from clients
if [ -n "${EGRESS_IFACE}" ]; then
    echo "[*] Configuring iptables NAT masquerade from ${SUBNET_CIDR} via ${EGRESS_IFACE}..."
    iptables -t nat -C POSTROUTING -s "${SUBNET_CIDR}" -o "${EGRESS_IFACE}" -j MASQUERADE 2>/dev/null || \
    iptables -t nat -A POSTROUTING -s "${SUBNET_CIDR}" -o "${EGRESS_IFACE}" -j MASQUERADE

    # Allow forwarding between TUN device and egress
    iptables -C FORWARD -i "${DEV_NAME}" -o "${EGRESS_IFACE}" -j ACCEPT 2>/dev/null || \
    iptables -A FORWARD -i "${DEV_NAME}" -o "${EGRESS_IFACE}" -j ACCEPT

    iptables -C FORWARD -i "${EGRESS_IFACE}" -o "${DEV_NAME}" -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || \
    iptables -A FORWARD -i "${EGRESS_IFACE}" -o "${DEV_NAME}" -m state --state RELATED,ESTABLISHED -j ACCEPT
fi

echo "[+] Linux TUN network setup complete. AegisZTNA gateway ready."
