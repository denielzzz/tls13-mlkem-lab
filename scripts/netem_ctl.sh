#!/usr/bin/env bash
# ==============================================================================
# netem_ctl.sh - Controle Independente de Uplink/Downlink em veth + ip netns
# Projeto de TCC (BCC - UFPR): Avaliacao Comparativa do Handshake TLS 1.3 com ML-KEM
#
# Opera sobre:
#   - ns_client / veth_c (uplink: cliente -> servidor)
#   - ns_server / veth_s (downlink: servidor -> cliente)
#
# Perfis simetricos dividem RTT/2 e jitter/2 por direcao.
# Suporta tambem parametros assimetricos (--up-loss, --down-loss, etc.),
# ajuste de MTU (--mtu 1500|1420|1280) e janela inicial TCP (--initcwnd 10|20).
# ==============================================================================

set -euo pipefail

ACTION="${1:-status}"
shift || true

NS_CLIENT="ns_client"
NS_SERVER="ns_server"
VETH_CLIENT="veth_c"
VETH_SERVER="veth_s"
SUBNET="10.200.1.0/24"
SRC_SERVER="10.200.1.2"

PROFILE=""
MTU_VAL="1500"
INITCWND="10"
JITTER_MODE="normal" # normal | none
CORR_PCT="25%"

UP_DELAY=""
DOWN_DELAY=""
UP_JITTER=""
DOWN_JITTER=""
UP_LOSS=""
DOWN_LOSS=""
UP_RATE=""
DOWN_RATE=""

SYM_RTT=""
SYM_JITTER=""
SYM_LOSS=""
SYM_RATE=""

LEGACY_IFACE=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --iface)
            LEGACY_IFACE="$2"; shift 2 ;;
        --profile)
            PROFILE="$2"; shift 2 ;;
        --mtu)
            MTU_VAL="$2"; shift 2 ;;
        --initcwnd)
            INITCWND="$2"; shift 2 ;;
        --rtt-ms)
            SYM_RTT="$2"; shift 2 ;;
        --jitter-ms)
            SYM_JITTER="$2"; shift 2 ;;
        --loss-pct)
            SYM_LOSS="$2"; shift 2 ;;
        --rate)
            SYM_RATE="$2"; shift 2 ;;
        --up-delay)
            UP_DELAY="$2"; shift 2 ;;
        --down-delay)
            DOWN_DELAY="$2"; shift 2 ;;
        --up-jitter)
            UP_JITTER="$2"; shift 2 ;;
        --down-jitter)
            DOWN_JITTER="$2"; shift 2 ;;
        --up-loss)
            UP_LOSS="$2"; shift 2 ;;
        --down-loss)
            DOWN_LOSS="$2"; shift 2 ;;
        --up-rate)
            UP_RATE="$2"; shift 2 ;;
        --down-rate)
            DOWN_RATE="$2"; shift 2 ;;
        --jitter-mode)
            JITTER_MODE="$2"; shift 2 ;;
        *)
            echo "[netem_ctl] Argumento desconhecido: $1" >&2
            exit 1 ;;
    esac
done

# Modo legado de interface unica (ex.: entrypoint.sh)
if [[ -n "${LEGACY_IFACE}" ]]; then
    if [[ "${ACTION}" == "clear" || "${ACTION}" == "reset" ]]; then
        tc qdisc del dev "${LEGACY_IFACE}" root 2>/dev/null || true
        ethtool -K "${LEGACY_IFACE}" tso off gso off gro off lro off 2>/dev/null || true
        sysctl -w net.ipv4.tcp_no_metrics_save=1 >/dev/null 2>&1 || true
        ip tcp_metrics flush all 2>/dev/null || true
    fi
    exit 0
fi

# Presets de perfis de rede
if [[ -n "${PROFILE}" ]]; then
    case "${PROFILE}" in
        datacenter|lan|baseline)
            SYM_RTT="0"; SYM_JITTER="0"; SYM_LOSS="0"; SYM_RATE="1gbit" ;;
        regional|man)
            SYM_RTT="20"; SYM_JITTER="1"; SYM_LOSS="0.1"; SYM_RATE="100mbit" ;;
        wan|continental)
            SYM_RTT="60"; SYM_JITTER="5"; SYM_LOSS="0.5"; SYM_RATE="50mbit" ;;
        wan_clean)
            SYM_RTT="60"; SYM_JITTER="0"; SYM_LOSS="0"; SYM_RATE="50mbit" ;;
        degraded|mobile|satellite|stress)
            SYM_RTT="150"; SYM_JITTER="15"; SYM_LOSS="3.0"; SYM_RATE="20mbit" ;;
        *)
            echo "[netem_ctl] Perfil desconhecido: ${PROFILE}" >&2
            exit 1 ;;
    esac
fi

# Resolve parametros simetricos (RTT/2 e jitter/2 por direcao) quando nao sobrescritos
half_val() {
    python3 -c "print(f'{float(\"${1:-0}\") / 2.0:.3f}')"
}

if [[ -z "${UP_DELAY}" ]]; then
    UP_DELAY=$(half_val "${SYM_RTT:-0}")
fi
if [[ -z "${DOWN_DELAY}" ]]; then
    DOWN_DELAY=$(half_val "${SYM_RTT:-0}")
fi
if [[ -z "${UP_JITTER}" ]]; then
    UP_JITTER=$(half_val "${SYM_JITTER:-0}")
fi
if [[ -z "${DOWN_JITTER}" ]]; then
    DOWN_JITTER=$(half_val "${SYM_JITTER:-0}")
fi
if [[ -z "${UP_LOSS}" ]]; then
    UP_LOSS="${SYM_LOSS:-0}"
fi
if [[ -z "${DOWN_LOSS}" ]]; then
    DOWN_LOSS="${SYM_LOSS:-0}"
fi
if [[ -z "${UP_RATE}" ]]; then
    UP_RATE="${SYM_RATE:-}"
fi
if [[ -z "${DOWN_RATE}" ]]; then
    DOWN_RATE="${SYM_RATE:-}"
fi

flush_and_transport() {
    ip netns exec "${NS_CLIENT}" tc qdisc del dev "${VETH_CLIENT}" root 2>/dev/null || true
    ip netns exec "${NS_SERVER}" tc qdisc del dev "${VETH_SERVER}" root 2>/dev/null || true

    ip netns exec "${NS_CLIENT}" ip link set dev "${VETH_CLIENT}" mtu "${MTU_VAL}"
    ip netns exec "${NS_SERVER}" ip link set dev "${VETH_SERVER}" mtu "${MTU_VAL}"

    ip netns exec "${NS_CLIENT}" ethtool -K "${VETH_CLIENT}" tso off gso off gro off lro off 2>/dev/null || true
    ip netns exec "${NS_SERVER}" ethtool -K "${VETH_SERVER}" tso off gso off gro off lro off 2>/dev/null || true

    ip netns exec "${NS_CLIENT}" sysctl -w net.ipv4.tcp_no_metrics_save=1 >/dev/null 2>&1 || true
    ip netns exec "${NS_SERVER}" sysctl -w net.ipv4.tcp_no_metrics_save=1 >/dev/null 2>&1 || true
    ip netns exec "${NS_CLIENT}" ip tcp_metrics flush all 2>/dev/null || true
    ip netns exec "${NS_SERVER}" ip tcp_metrics flush all 2>/dev/null || true

    # Configura initcwnd no servidor e verifica via ip route show
    ip netns exec "${NS_SERVER}" ip route replace "${SUBNET}" dev "${VETH_SERVER}" proto kernel scope link src "${SRC_SERVER}" initcwnd "${INITCWND}"
    local route_check
    route_check=$(ip netns exec "${NS_SERVER}" ip route show "${SUBNET}")
    if [[ "${route_check}" != *"initcwnd ${INITCWND}"* ]]; then
        echo "[netem_ctl] ERRO: initcwnd ${INITCWND} nao aplicado em ${NS_SERVER}: ${route_check}" >&2
        exit 1
    fi
}

build_netem_qdisc() {
    local ns="$1"
    local dev="$2"
    local delay="$3"
    local jitter="$4"
    local loss="$5"
    local rate="$6"

    local args=()
    local has_delay has_jitter has_loss
    has_delay=$(python3 -c "print(1 if float('${delay}') > 0 else 0)")
    has_jitter=$(python3 -c "print(1 if float('${jitter}') > 0 else 0)")
    has_loss=$(python3 -c "print(1 if float('${loss}') > 0 else 0)")

    if [[ "${has_delay}" == "1" ]]; then
        if [[ "${JITTER_MODE}" != "none" && "${has_jitter}" == "1" ]]; then
            args+=(delay "${delay}ms" "${jitter}ms" "${CORR_PCT}" distribution normal)
        else
            args+=(delay "${delay}ms")
        fi
    fi

    if [[ "${has_loss}" == "1" ]]; then
        args+=(loss "${loss}%")
    fi

    if [[ -n "${rate}" ]]; then
        args+=(rate "${rate}")
    fi

    if [[ ${#args[@]} -gt 0 ]]; then
        ip netns exec "${ns}" tc qdisc add dev "${dev}" root netem "${args[@]}" limit 10000
        echo "[netem_ctl] ${ns}/${dev}: netem ${args[*]}"
    else
        echo "[netem_ctl] ${ns}/${dev}: sem netem (baseline puro)"
    fi
}

case "${ACTION}" in
    clear|reset)
        flush_and_transport
        echo "[netem_ctl] Limpo: MTU=${MTU_VAL}, initcwnd=${INITCWND}."
        ;;
    apply)
        flush_and_transport
        build_netem_qdisc "${NS_CLIENT}" "${VETH_CLIENT}" "${UP_DELAY}" "${UP_JITTER}" "${UP_LOSS}" "${UP_RATE}"
        build_netem_qdisc "${NS_SERVER}" "${VETH_SERVER}" "${DOWN_DELAY}" "${DOWN_JITTER}" "${DOWN_LOSS}" "${DOWN_RATE}"
        echo "[netem_ctl] Ativo: MTU=${MTU_VAL}, initcwnd=${INITCWND}, jitter_mode=${JITTER_MODE}."
        ;;
    status)
        echo "=== ${NS_CLIENT}/${VETH_CLIENT} (uplink) ==="
        ip netns exec "${NS_CLIENT}" ip link show dev "${VETH_CLIENT}" || true
        ip netns exec "${NS_CLIENT}" tc qdisc show dev "${VETH_CLIENT}" || true
        echo "=== ${NS_SERVER}/${VETH_SERVER} (downlink) ==="
        ip netns exec "${NS_SERVER}" ip link show dev "${VETH_SERVER}" || true
        ip netns exec "${NS_SERVER}" tc qdisc show dev "${VETH_SERVER}" || true
        ip netns exec "${NS_SERVER}" ip route show "${SUBNET}" || true
        ;;
    *)
        echo "Uso: $0 <apply|clear|status> [--profile ...] [--mtu 1500|1420|1280] [--initcwnd 10|20] [--up-delay D] [--down-delay D] [--up-jitter J] [--down-jitter J] [--up-loss L] [--down-loss L] [--up-rate R] [--down-rate R] [--jitter-mode normal|none]" >&2
        exit 1 ;;
esac
