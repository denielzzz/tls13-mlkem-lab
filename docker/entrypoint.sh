#!/usr/bin/env bash
set -euo pipefail

# Aplica controles de transporte em IFACE somente se explicitamente definida.
# Quando executado com ip netns / veth, os scripts netns_setup.sh e netem_ctl.sh
# gerenciam veth_c (ns_client) e veth_s (ns_server) de forma isolada.
if [[ -n "${IFACE:-}" ]] && ip link show dev "${IFACE}" >/dev/null 2>&1; then
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
    if [[ -x "${SCRIPT_DIR}/scripts/netem_ctl.sh" ]]; then
        "${SCRIPT_DIR}/scripts/netem_ctl.sh" clear --iface "${IFACE}" || true
    fi
fi

exec "$@"
