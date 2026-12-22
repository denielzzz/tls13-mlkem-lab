#!/usr/bin/env bash
# ==============================================================================
# netns_setup.sh - Topologia Isolada veth + ip netns (ns_client <-> ns_server)
# Projeto de TCC (BCC - UFPR): Avaliacao Comparativa do Handshake TLS 1.3 com ML-KEM
#
# Enderecamento:
#   ns_client: veth_c = 10.200.1.1/24 (uplink: cliente -> servidor)
#   ns_server: veth_s = 10.200.1.2/24 (downlink: servidor -> cliente)
#
# Controles aplicados em ambos os namespaces:
#   - Loopback (lo) ativado
#   - Offloads TSO/GSO/GRO/LRO desativados via ethtool -K
#   - net.ipv4.tcp_no_metrics_save=1 e flush de ip tcp_metrics
# ==============================================================================

set -euo pipefail

ACTION="${1:-status}"
NS_CLIENT="ns_client"
NS_SERVER="ns_server"
VETH_CLIENT="veth_c"
VETH_SERVER="veth_s"
IP_CLIENT="10.200.1.1"
IP_SERVER="10.200.1.2"
SUBNET="10.200.1.0/24"
MTU_DEFAULT="1500"

setup_up() {
    local exists_c=0 exists_s=0
    ip netns list | grep -qw "${NS_CLIENT}" && exists_c=1 || true
    ip netns list | grep -qw "${NS_SERVER}" && exists_s=1 || true

    if [[ "${exists_c}" == "1" && "${exists_s}" == "1" ]]; then
        if ip netns exec "${NS_CLIENT}" ip link show dev "${VETH_CLIENT}" >/dev/null 2>&1 && \
           ip netns exec "${NS_SERVER}" ip link show dev "${VETH_SERVER}" >/dev/null 2>&1; then
            echo "[netns_setup] Topologia ${NS_CLIENT} <-> ${NS_SERVER} ja existe; reaplicando controles..."
        else
            setup_down
            exists_c=0
            exists_s=0
        fi
    fi

    if [[ "${exists_c}" == "0" || "${exists_s}" == "0" ]]; then
        setup_down
        ip netns add "${NS_CLIENT}"
        ip netns add "${NS_SERVER}"
        ip link add "${VETH_CLIENT}" type veth peer name "${VETH_SERVER}"
        ip link set "${VETH_CLIENT}" netns "${NS_CLIENT}"
        ip link set "${VETH_SERVER}" netns "${NS_SERVER}"

        ip netns exec "${NS_CLIENT}" ip addr add "${IP_CLIENT}/24" dev "${VETH_CLIENT}"
        ip netns exec "${NS_SERVER}" ip addr add "${IP_SERVER}/24" dev "${VETH_SERVER}"
    fi

    ip netns exec "${NS_CLIENT}" ip link set dev lo up
    ip netns exec "${NS_SERVER}" ip link set dev lo up
    ip netns exec "${NS_CLIENT}" ip link set dev "${VETH_CLIENT}" mtu "${MTU_DEFAULT}" up
    ip netns exec "${NS_SERVER}" ip link set dev "${VETH_SERVER}" mtu "${MTU_DEFAULT}" up

    # Desativa offloads de segmentacao/agregacao para capturas PCAP fieis a Ethernet real
    ip netns exec "${NS_CLIENT}" ethtool -K "${VETH_CLIENT}" tso off gso off gro off lro off 2>/dev/null || true
    ip netns exec "${NS_SERVER}" ethtool -K "${VETH_SERVER}" tso off gso off gro off lro off 2>/dev/null || true

    # Impede cache de ssthresh/rtt/cwnd entre experimentos
    ip netns exec "${NS_CLIENT}" sysctl -w net.ipv4.tcp_no_metrics_save=1 >/dev/null 2>&1 || true
    ip netns exec "${NS_SERVER}" sysctl -w net.ipv4.tcp_no_metrics_save=1 >/dev/null 2>&1 || true
    ip netns exec "${NS_CLIENT}" ip tcp_metrics flush all 2>/dev/null || true
    ip netns exec "${NS_SERVER}" ip tcp_metrics flush all 2>/dev/null || true

    # Pre-aquecimento ARP silencioso
    ip netns exec "${NS_CLIENT}" ping -c 1 -W 1 "${IP_SERVER}" >/dev/null 2>&1 || true

    echo "[netns_setup] UP: ${NS_CLIENT}(${IP_CLIENT}, ${VETH_CLIENT}) <-> ${NS_SERVER}(${IP_SERVER}, ${VETH_SERVER}), MTU=${MTU_DEFAULT}, offloads=off."
}

setup_down() {
    ip netns del "${NS_CLIENT}" 2>/dev/null || true
    ip netns del "${NS_SERVER}" 2>/dev/null || true
    ip link del "${VETH_CLIENT}" 2>/dev/null || true
    ip link del "${VETH_SERVER}" 2>/dev/null || true
    echo "[netns_setup] DOWN: namespaces removidos."
}

show_status() {
    echo "=== Namespaces ==="
    ip netns list || true
    echo "=== ${NS_CLIENT} (${VETH_CLIENT}) ==="
    ip netns exec "${NS_CLIENT}" ip -br addr show 2>/dev/null || echo "(ausente)"
    ip netns exec "${NS_CLIENT}" tc qdisc show dev "${VETH_CLIENT}" 2>/dev/null || true
    ip netns exec "${NS_CLIENT}" ethtool -k "${VETH_CLIENT}" 2>/dev/null | grep -E "tcp-segmentation-offload|generic-segmentation-offload|generic-receive-offload|large-receive-offload" || true
    echo "=== ${NS_SERVER} (${VETH_SERVER}) ==="
    ip netns exec "${NS_SERVER}" ip -br addr show 2>/dev/null || echo "(ausente)"
    ip netns exec "${NS_SERVER}" tc qdisc show dev "${VETH_SERVER}" 2>/dev/null || true
    ip netns exec "${NS_SERVER}" ip route show "${SUBNET}" 2>/dev/null || true
    ip netns exec "${NS_SERVER}" ethtool -k "${VETH_SERVER}" 2>/dev/null | grep -E "tcp-segmentation-offload|generic-segmentation-offload|generic-receive-offload|large-receive-offload" || true
}

case "${ACTION}" in
    up)
        setup_up ;;
    down)
        setup_down ;;
    status)
        show_status ;;
    *)
        echo "Uso: $0 <up|down|status>" >&2
        exit 1 ;;
esac
