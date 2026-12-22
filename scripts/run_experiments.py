#!/usr/bin/env python3
"""
run_experiments.py - Orquestrador Automatizado das 8 Suites Experimentais (TCC BCC/UFPR)
Topologia isolada via ip netns + veth com controle independente de uplink/downlink,
blocos aleatorizados intercalados (R=5, seed=20261222) e PKI de 3 niveis.

Suites:
  1. microbench       : 9 grupos x 2 providers, R=5 x 200 = 1.000/op (54.000 linhas)
  2. providers        : 6 grupos PQC/hibridos x 2 providers (veth, 0ms, 0%, web, ECDSA-P256 chain)
  3. network_profiles : 9 grupos x 4 perfis (datacenter/regional/wan/degraded), R=5 blocos
  4. ttfb_ttlb        : 4 grupos x 2 perfis (wan/degraded) x payloads (0B/10KB/100KB), R=5 blocos
  5. mtu_pcap         : 34 capturas Ethernet PCAP (18 MTU1500 + 8 MTU1420/1280 + 8 auth/IW)
  6. loss_asymmetric  : perda SOMENTE uplink {0,1,2,5}%, RTT=50ms, 4 configs, N=1.000/celula
  7. throughput       : 9 grupos, C=1 (5x5s) e C=8 (10x5s), taskset disjunto sobre veth
  8. auth_chains_iw   : X25519MLKEM768, 6 configs cert x IW10 vs IW20 em dc/wan_clean/degraded
"""

import argparse
import csv
import json
import os
import platform
import random
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

LAB_DIR = Path(__file__).resolve().parent.parent
BIN_DIR = LAB_DIR / "bin"
CERT_DIR = LAB_DIR / "certs"
SCRIPTS_DIR = LAB_DIR / "scripts"
RAW_DIR = LAB_DIR / "dados" / "raw"
PROC_DIR = LAB_DIR / "dados" / "processed"
PCAP_DIR = RAW_DIR / "pcaps"

sys.path.insert(0, str(SCRIPTS_DIR))
from dissect_pcap import FIELDNAMES as PCAP_FIELDNAMES, dissect_pcap  # noqa: E402

SEED = 20261222
NUM_BLOCKS = 5

ALL_9_GROUPS = [
    "X25519",
    "P-256",
    "P-384",
    "ML-KEM-512",
    "ML-KEM-768",
    "ML-KEM-1024",
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
]

PROVIDER_6_GROUPS = [
    "ML-KEM-512",
    "ML-KEM-768",
    "ML-KEM-1024",
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
]

OQS_SLOW_HYBRIDS = {"SecP256r1MLKEM768", "SecP384r1MLKEM1024"}

NETWORK_PROFILES = [
    {"name": "datacenter", "rtt_ms": 0.0, "jitter_ms": 0.0, "loss_pct": 0.0, "rate": "1gbit"},
    {"name": "regional", "rtt_ms": 20.0, "jitter_ms": 1.0, "loss_pct": 0.1, "rate": "100mbit"},
    {"name": "wan", "rtt_ms": 60.0, "jitter_ms": 5.0, "loss_pct": 0.5, "rate": "50mbit"},
    {"name": "degraded", "rtt_ms": 150.0, "jitter_ms": 15.0, "loss_pct": 3.0, "rate": "20mbit"},
]

TTFB_GROUPS = ["X25519", "P-384", "ML-KEM-768", "X25519MLKEM768"]
TTFB_PROFILES = [
    {"name": "wan", "rtt_ms": 60.0, "jitter_ms": 5.0, "loss_pct": 0.5, "rate": "50mbit"},
    {"name": "degraded", "rtt_ms": 150.0, "jitter_ms": 15.0, "loss_pct": 3.0, "rate": "20mbit"},
]
TTFB_PAYLOADS = [0, 10240, 102400]

MTU_KEY_GROUPS = ["X25519", "ML-KEM-768", "X25519MLKEM768", "SecP384r1MLKEM1024"]

LOSS_ASYM_LEVELS = [0.0, 1.0, 2.0, 5.0]
LOSS_ASYM_CONFIGS = [
    ("X25519", "web"),
    ("X25519MLKEM768", "minimal"),
    ("X25519MLKEM768", "web"),
    ("SecP384r1MLKEM1024", "web"),
]

# 6 configuracoes de autenticacao (cadeia real vs folha isolada)
AUTH_CHAIN_CONFIGS = [
    {
        "label": "ECDSA-P256-chain",
        "cert": "chain_ecdsa_p256.pem",
        "key": "server_ecdsa_p256.key",
        "ca": "ca_ecdsa_p256.crt",
    },
    {
        "label": "ECDSA-P384-chain",
        "cert": "chain_ecdsa_p384.pem",
        "key": "server_ecdsa_p384.key",
        "ca": "ca_ecdsa_p384.crt",
    },
    {
        "label": "ML-DSA-44-leaf",
        "cert": "server_mldsa44.crt",
        "key": "server_mldsa44.key",
        "ca": "ca_bundle_mldsa44.crt",
    },
    {
        "label": "ML-DSA-44-chain",
        "cert": "chain_mldsa44.pem",
        "key": "server_mldsa44.key",
        "ca": "ca_mldsa44.crt",
    },
    {
        "label": "ML-DSA-65-leaf",
        "cert": "server_mldsa65.crt",
        "key": "server_mldsa65.key",
        "ca": "ca_bundle_mldsa65.crt",
    },
    {
        "label": "ML-DSA-65-chain",
        "cert": "chain_mldsa65.pem",
        "key": "server_mldsa65.key",
        "ca": "ca_mldsa65.crt",
    },
]

AUTH_IW_PROFILES = [
    {"name": "datacenter", "rtt_ms": 0.0, "jitter_ms": 0.0, "loss_pct": 0.0, "rate": "1gbit"},
    {"name": "wan_clean", "rtt_ms": 60.0, "jitter_ms": 0.0, "loss_pct": 0.0, "rate": "50mbit"},
    {"name": "degraded", "rtt_ms": 150.0, "jitter_ms": 15.0, "loss_pct": 3.0, "rate": "20mbit"},
]


def get_mode_params(mode: str) -> dict:
    if mode == "pilot":
        return {
            "blocks": 2,
            "mb_warmup": 20, "mb_iters": 100, "mb_rounds": 5,
            "prov_fast_n": 30, "prov_fast_w": 5, "prov_slow_n": 20, "prov_slow_w": 3,
            "hs_dc_n": 20, "hs_reg_n": 20, "hs_wan_n": 20, "hs_deg_n": 10, "hs_w": 2,
            "ttfb_n": 10, "ttfb_w": 2,
            "loss_n": 20, "loss_w": 2,
            "tp_dur": 1, "tp_c1_runs": 1, "tp_c8_runs": 1, "tp_w": 5,
            "auth_dc_n": 20, "auth_wanclean_n": 20, "auth_deg_n": 10, "auth_w": 2,
        }
    return {
        "blocks": NUM_BLOCKS,
        "mb_warmup": 100, "mb_iters": 1000, "mb_rounds": 5,
        "prov_fast_n": 500, "prov_fast_w": 20, "prov_slow_n": 150, "prov_slow_w": 10,
        "hs_dc_n": 500, "hs_reg_n": 500, "hs_wan_n": 500, "hs_deg_n": 350, "hs_w": 10,
        "ttfb_n": 200, "ttfb_w": 5,
        "loss_n": 1000, "loss_w": 10,
        "tp_dur": 5, "tp_c1_runs": 5, "tp_c8_runs": 10, "tp_w": 25,
        "auth_dc_n": 250, "auth_wanclean_n": 250, "auth_deg_n": 150, "auth_w": 5,
    }


def run_cmd_capture(cmd) -> str:
    try:
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
        return res.stdout.strip()
    except Exception as exc:
        return f"erro: {exc}"


def taskset_prefix(cpus: str):
    if cpus and shutil.which("taskset"):
        return ["taskset", "-c", cpus]
    return []


class VethPair:
    """Representa um par isolado ip netns + veth para evitar fila compartilhada."""

    def __init__(self, idx: int, primary: bool = False):
        self.idx = idx
        self.primary = primary
        if primary:
            self.ns_c = "ns_client"
            self.ns_s = "ns_server"
            self.dev_c = "veth_c"
            self.dev_s = "veth_s"
            self.subnet = "10.200.1.0/24"
            self.ip_c = "10.200.1.1"
            self.ip_s = "10.200.1.2"
        else:
            octet = 10 + idx
            self.ns_c = f"ns_cli_{idx}"
            self.ns_s = f"ns_srv_{idx}"
            self.dev_c = f"vc_{idx}"
            self.dev_s = f"vs_{idx}"
            self.subnet = f"10.200.{octet}.0/24"
            self.ip_c = f"10.200.{octet}.1"
            self.ip_s = f"10.200.{octet}.2"

    def up(self):
        if self.primary:
            subprocess.run(["bash", str(SCRIPTS_DIR / "netns_setup.sh"), "up"], check=True, stdout=subprocess.DEVNULL)
            return
        self.down()
        for cmd in (
            ["ip", "netns", "add", self.ns_c],
            ["ip", "netns", "add", self.ns_s],
            ["ip", "link", "add", self.dev_c, "type", "veth", "peer", "name", self.dev_s],
            ["ip", "link", "set", self.dev_c, "netns", self.ns_c],
            ["ip", "link", "set", self.dev_s, "netns", self.ns_s],
            ["ip", "netns", "exec", self.ns_c, "ip", "addr", "add", f"{self.ip_c}/24", "dev", self.dev_c],
            ["ip", "netns", "exec", self.ns_s, "ip", "addr", "add", f"{self.ip_s}/24", "dev", self.dev_s],
            ["ip", "netns", "exec", self.ns_c, "ip", "link", "set", "dev", "lo", "up"],
            ["ip", "netns", "exec", self.ns_s, "ip", "link", "set", "dev", "lo", "up"],
            ["ip", "netns", "exec", self.ns_c, "ip", "link", "set", "dev", self.dev_c, "mtu", "1500", "up"],
            ["ip", "netns", "exec", self.ns_s, "ip", "link", "set", "dev", self.dev_s, "mtu", "1500", "up"],
        ):
            subprocess.run(cmd, check=True)
        for ns, dev in ((self.ns_c, self.dev_c), (self.ns_s, self.dev_s)):
            subprocess.run(["ip", "netns", "exec", ns, "ethtool", "-K", dev, "tso", "off", "gso", "off", "gro", "off", "lro", "off"],
                           check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["ip", "netns", "exec", ns, "sysctl", "-w", "net.ipv4.tcp_no_metrics_save=1"],
                           check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["ip", "netns", "exec", ns, "ip", "tcp_metrics", "flush", "all"],
                           check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["ip", "netns", "exec", self.ns_c, "ping", "-c", "1", "-W", "1", self.ip_s],
                       check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def down(self):
        if self.primary:
            subprocess.run(["bash", str(SCRIPTS_DIR / "netns_setup.sh"), "down"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return
        for cmd in (
            ["ip", "netns", "del", self.ns_c],
            ["ip", "netns", "del", self.ns_s],
            ["ip", "link", "del", self.dev_c],
            ["ip", "link", "del", self.dev_s],
        ):
            subprocess.run(cmd, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def apply_netem(
        self,
        mtu: int = 1500,
        initcwnd: int = 10,
        up_delay: float = 0.0,
        down_delay: float = 0.0,
        up_jitter: float = 0.0,
        down_jitter: float = 0.0,
        up_loss: float = 0.0,
        down_loss: float = 0.0,
        up_rate: str = "",
        down_rate: str = "",
        jitter_mode: str = "normal",
    ):
        if self.primary:
            cmd = [
                "bash", str(SCRIPTS_DIR / "netem_ctl.sh"), "apply",
                "--mtu", str(mtu),
                "--initcwnd", str(initcwnd),
                "--up-delay", f"{up_delay:.3f}",
                "--down-delay", f"{down_delay:.3f}",
                "--up-jitter", f"{up_jitter:.3f}",
                "--down-jitter", f"{down_jitter:.3f}",
                "--up-loss", f"{up_loss}",
                "--down-loss", f"{down_loss}",
                "--jitter-mode", jitter_mode,
            ]
            if up_rate:
                cmd += ["--up-rate", up_rate]
            if down_rate:
                cmd += ["--down-rate", down_rate]
            subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
            return

        for ns, dev in ((self.ns_c, self.dev_c), (self.ns_s, self.dev_s)):
            subprocess.run(["ip", "netns", "exec", ns, "tc", "qdisc", "del", "dev", dev, "root"],
                           check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["ip", "netns", "exec", ns, "ip", "link", "set", "dev", dev, "mtu", str(mtu)], check=True)
            subprocess.run(["ip", "netns", "exec", ns, "ethtool", "-K", dev, "tso", "off", "gso", "off", "gro", "off", "lro", "off"],
                           check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["ip", "netns", "exec", ns, "sysctl", "-w", "net.ipv4.tcp_no_metrics_save=1"],
                           check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["ip", "netns", "exec", ns, "ip", "tcp_metrics", "flush", "all"],
                           check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        subprocess.run(
            ["ip", "netns", "exec", self.ns_s, "ip", "route", "replace", self.subnet,
             "dev", self.dev_s, "proto", "kernel", "scope", "link", "src", self.ip_s,
             "initcwnd", str(initcwnd)],
            check=True,
        )
        route_out = run_cmd_capture(["ip", "netns", "exec", self.ns_s, "ip", "route", "show", self.subnet])
        if f"initcwnd {initcwnd}" not in route_out:
            raise RuntimeError(f"Falha ao aplicar initcwnd={initcwnd} em {self.ns_s}: {route_out}")

        for ns, dev, delay, jitter, loss, rate in (
            (self.ns_c, self.dev_c, up_delay, up_jitter, up_loss, up_rate),
            (self.ns_s, self.dev_s, down_delay, down_jitter, down_loss, down_rate),
        ):
            args = []
            if delay > 0:
                if jitter_mode != "none" and jitter > 0:
                    args += ["delay", f"{delay:.3f}ms", f"{jitter:.3f}ms", "25%", "distribution", "normal"]
                else:
                    args += ["delay", f"{delay:.3f}ms"]
            if loss > 0:
                args += ["loss", f"{loss}%"]
            if rate:
                args += ["rate", rate]
            if args:
                subprocess.run(
                    ["ip", "netns", "exec", ns, "tc", "qdisc", "add", "dev", dev, "root", "netem", *args, "limit", "10000"],
                    check=True,
                )

    def clear_netem(self, mtu: int = 1500, initcwnd: int = 10):
        self.apply_netem(mtu=mtu, initcwnd=initcwnd)

    def start_server(
        self,
        port: int,
        provider: str,
        cert_file: Path,
        key_file: Path,
        threads: int = 1,
        throughput_mode: bool = False,
        payload_bytes: int = 0,
        cpus: str = "",
    ) -> subprocess.Popen:
        cmd = ["ip", "netns", "exec", self.ns_s] + taskset_prefix(cpus) + [
            str(BIN_DIR / "tls_server"),
            "--bind", self.ip_s,
            "--port", str(port),
            "--cert", str(cert_file),
            "--key", str(key_file),
            "--provider", provider,
            "--threads", str(threads),
            "--payload-bytes", str(payload_bytes),
        ]
        if throughput_mode:
            cmd.append("--throughput-mode")
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.18)
        return proc

    def run_client(self, args_list: list, cpus: str = ""):
        cmd = ["ip", "netns", "exec", self.ns_c] + taskset_prefix(cpus) + [
            str(BIN_DIR / "tls_client"),
            "--host", self.ip_s,
            *args_list,
        ]
        return subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, check=False)


def stop_server(proc: subprocess.Popen):
    if proc and proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            proc.kill()


def append_csv_files(dst_path: Path, src_paths: list):
    write_header = not dst_path.exists() or dst_path.stat().st_size == 0
    with open(dst_path, "a", encoding="utf-8") as dst:
        for sp in src_paths:
            if not sp.exists() or sp.stat().st_size == 0:
                continue
            with open(sp, "r", encoding="utf-8") as src:
                lines = src.readlines()
            if not lines:
                continue
            if write_header:
                dst.writelines(lines)
                write_header = False
            else:
                dst.writelines(lines[1:])


def record_environment(mode: str, total_seconds: float = 0.0, suite_times: dict = None):
    PROC_DIR.mkdir(parents=True, exist_ok=True)
    cpu_model = "desconhecido"
    cpu_flags = ""
    cpu_count = os.cpu_count() or 0
    if Path("/proc/cpuinfo").exists():
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("model name") and cpu_model == "desconhecido":
                cpu_model = line.split(":", 1)[1].strip()
            if line.startswith("flags") and not cpu_flags:
                wanted = {"avx", "avx2", "bmi1", "bmi2", "adx", "aes", "sha_ni", "rdtscp", "constant_tsc"}
                present = [f for f in line.split(":", 1)[1].split() if f in wanted]
                cpu_flags = " ".join(sorted(set(present)))

    py_pkgs = {}
    for pkg in ("numpy", "scipy", "pandas", "matplotlib", "seaborn"):
        try:
            mod = __import__(pkg)
            py_pkgs[pkg] = getattr(mod, "__version__", "unknown")
        except ImportError:
            py_pkgs[pkg] = None

    oqs_prov_path = ""
    for candidate in (
        "/workspace/lib/ossl-modules/oqsprovider.so",
        "/usr/lib/x86_64-linux-gnu/ossl-modules/oqsprovider.so",
        "/usr/local/lib64/ossl-modules/oqsprovider.so",
        "/usr/local/lib/ossl-modules/oqsprovider.so",
    ):
        if Path(candidate).exists():
            oqs_prov_path = candidate
            break

    cert_sizes_path = CERT_DIR / "cert_sizes.json"
    cert_sizes = json.loads(cert_sizes_path.read_text(encoding="utf-8")) if cert_sizes_path.exists() else {}

    env_info = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "mode": mode,
        "seed": SEED,
        "blocks": NUM_BLOCKS if mode == "full" else 2,
        "topology": "ip netns (ns_client 10.200.1.1/24 <-> ns_server 10.200.1.2/24 via veth, offloads=off)",
        "kernel": platform.release(),
        "os": platform.platform(),
        "cpu_model": cpu_model,
        "cpu_logical_threads": cpu_count,
        "cpu_flags_relevant": cpu_flags,
        "openssl_version": run_cmd_capture(["openssl", "version", "-a"]).splitlines()[0],
        "gcc_version": run_cmd_capture(["gcc", "--version"]).splitlines()[0],
        "liboqs_version": run_cmd_capture(["pkg-config", "--modversion", "liboqs"]),
        "oqsprovider_module": oqs_prov_path,
        "python_version": sys.version.split()[0],
        "python_packages": py_pkgs,
        "tcpdump_version": run_cmd_capture(["tcpdump", "--version"]).splitlines()[0],
        "src_cflags": "-O3 -march=native -Wall -Wextra -Werror -std=c11",
        "pki_hierarchy": "Root CA -> Intermediate CA -> Server Leaf (SAN: localhost, servicos.portal.ufpr.br, 127.0.0.1, 10.200.1.2)",
        "cert_sizes": cert_sizes,
        "total_runtime_s": round(total_seconds, 2),
        "suite_runtimes_s": {k: round(v, 2) for k, v in (suite_times or {}).items()},
    }
    out_path = PROC_DIR / "ambiente_execucao.json"
    out_path.write_text(json.dumps(env_info, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"[env] Ambiente registrado em {out_path}", flush=True)


def ensure_prerequisites():
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    PROC_DIR.mkdir(parents=True, exist_ok=True)
    PCAP_DIR.mkdir(parents=True, exist_ok=True)
    if not (BIN_DIR / "kem_microbench").exists():
        subprocess.run(["make", "-C", str(LAB_DIR / "src")], check=True)
    if not (CERT_DIR / "chain_mldsa65.pem").exists():
        subprocess.run(["bash", str(SCRIPTS_DIR / "gen_certs.sh"), str(CERT_DIR)], check=True)


def split_blocks(total_n: int, num_blocks: int) -> list:
    base = total_n // num_blocks
    rem = total_n % num_blocks
    return [base + (1 if b < rem else 0) for b in range(num_blocks)]


# ==============================================================================
# Suite 1: microbench (9 grupos x 2 providers, R=5 blocos aleatorizados)
# ==============================================================================
def run_suite_microbench(params: dict, clean: bool) -> float:
    csv_out = RAW_DIR / "microbench.csv"
    if clean and csv_out.exists():
        csv_out.unlink()

    t0 = time.monotonic()
    print(f"[Suite 1/8] microbench (9 grupos x 2 providers, R={params['mb_rounds']}, N={params['mb_iters']}/op)...", flush=True)
    for prov in ("default", "oqsprovider"):
        cmd = taskset_prefix("0") + [
            str(BIN_DIR / "kem_microbench"),
            "--alg", "all",
            "--provider", prov,
            "--warmup", str(params["mb_warmup"]),
            "--iterations", str(params["mb_iters"]),
            "--rounds", str(params["mb_rounds"]),
            "--seed", str(SEED),
            "--csv", str(csv_out),
        ]
        res = subprocess.run(cmd, check=False, stderr=subprocess.PIPE, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"microbench ({prov}) falhou rc={res.returncode}: {res.stderr.strip()}")
    dt = time.monotonic() - t0
    print(f"  -> {csv_out.name} concluido em {dt:.1f}s", flush=True)
    return dt


# ==============================================================================
# Suite 2: providers (6 grupos PQC/hibridos x 2 providers sobre veth)
# ==============================================================================
def run_suite_providers(params: dict, veth: VethPair, port: int, clean: bool) -> float:
    csv_out = RAW_DIR / "providers_comparison.csv"
    if clean and csv_out.exists():
        csv_out.unlink()

    t0 = time.monotonic()
    blocks = params["blocks"]
    print(f"[Suite 2/8] providers (6 grupos x 2 providers sobre veth, R={blocks} blocos aleatorizados)...", flush=True)
    veth.clear_netem(mtu=1500, initcwnd=10)

    cert_p256 = CERT_DIR / "chain_ecdsa_p256.pem"
    key_p256 = CERT_DIR / "server_ecdsa_p256.key"
    ca_p256 = CERT_DIR / "ca_ecdsa_p256.crt"

    rng = random.Random(SEED + 2)
    items = [(prov, alg) for prov in ("default", "oqsprovider") for alg in PROVIDER_6_GROUPS]
    servers = {
        "default": veth.start_server(port, "default", cert_p256, key_p256, cpus="0"),
        "oqsprovider": veth.start_server(port + 1, "oqsprovider", cert_p256, key_p256, cpus="1"),
    }
    try:
        for b in range(blocks):
            order = items[:]
            rng.shuffle(order)
            for prov, alg in order:
                is_slow = (prov == "oqsprovider" and alg in OQS_SLOW_HYBRIDS)
                total_n = params["prov_slow_n"] if is_slow else params["prov_fast_n"]
                n_blk = split_blocks(total_n, blocks)[b]
                w_blk = (params["prov_slow_w"] if is_slow else params["prov_fast_w"]) if b == 0 else 2
                srv_port = port if prov == "default" else port + 1
                res = veth.run_client(
                    [
                        "--port", str(srv_port),
                        "--ca", str(ca_p256),
                        "--alg", alg,
                        "--provider", prov,
                        "--client-profile", "web",
                        "--auth-label", "ECDSA-P256-chain",
                        "--profile", f"prov_{prov}",
                        "--rtt-ms", "0", "--loss-pct", "0", "--jitter-ms", "0",
                        "--block-id", str(b + 1),
                        "--warmup", str(w_blk),
                        "--iterations", str(n_blk),
                        "--csv", str(csv_out),
                    ],
                    cpus="2",
                )
                if res.returncode != 0:
                    raise RuntimeError(f"providers {prov}/{alg} falhou: {res.stderr.strip()}")
    finally:
        for s in servers.values():
            stop_server(s)
    dt = time.monotonic() - t0
    print(f"  -> {csv_out.name} concluido em {dt:.1f}s", flush=True)
    return dt


# ==============================================================================
# Suite 3: network_profiles (9 grupos x 4 perfis, R=5 blocos isolados em paralelo)
# ==============================================================================
def _worker_network_block(idx: int, prof: dict, block_id: int, n_blk: int, w_blk: int, port: int, out_csv: Path):
    vp = VethPair(idx=idx, primary=False)
    vp.up()
    try:
        half_rtt = prof["rtt_ms"] / 2.0
        half_jit = prof["jitter_ms"] / 2.0
        vp.apply_netem(
            mtu=1500, initcwnd=10,
            up_delay=half_rtt, down_delay=half_rtt,
            up_jitter=half_jit, down_jitter=half_jit,
            up_loss=prof["loss_pct"], down_loss=prof["loss_pct"],
            up_rate=prof["rate"], down_rate=prof["rate"],
            jitter_mode="normal",
        )
        srv = vp.start_server(port, "default", CERT_DIR / "chain_ecdsa_p256.pem", CERT_DIR / "server_ecdsa_p256.key")
        try:
            rng = random.Random(SEED + 300 + idx)
            timeout_ms = 15000 if (prof["loss_pct"] >= 1.0 or prof["rtt_ms"] >= 100.0) else 6000
            order = ALL_9_GROUPS[:]
            rng.shuffle(order)
            for alg in order:
                res = vp.run_client([
                    "--port", str(port),
                    "--ca", str(CERT_DIR / "ca_ecdsa_p256.crt"),
                    "--alg", alg,
                    "--provider", "default",
                    "--client-profile", "web",
                    "--auth-label", "ECDSA-P256-chain",
                    "--profile", prof["name"],
                    "--rtt-ms", str(prof["rtt_ms"]),
                    "--loss-pct", str(prof["loss_pct"]),
                    "--jitter-ms", str(prof["jitter_ms"]),
                    "--block-id", str(block_id),
                    "--warmup", str(w_blk),
                    "--iterations", str(n_blk),
                    "--timeout-ms", str(timeout_ms),
                    "--csv", str(out_csv),
                ])
                if res.returncode != 0:
                    raise RuntimeError(f"network_profiles {prof['name']}/b{block_id}/{alg}: {res.stderr.strip()}")
        finally:
            stop_server(srv)
    finally:
        vp.down()
    return f"{prof['name']}_b{block_id}"


def run_suite_network_profiles(params: dict, port: int, clean: bool) -> float:
    csv_out = RAW_DIR / "network_profiles.csv"
    if clean and csv_out.exists():
        csv_out.unlink()

    t0 = time.monotonic()
    blocks = params["blocks"]
    print(f"[Suite 3/8] network_profiles (9 grupos x 4 perfis, R={blocks} blocos isolados em paralelo)...", flush=True)
    n_map = {
        "datacenter": params["hs_dc_n"],
        "regional": params["hs_reg_n"],
        "wan": params["hs_wan_n"],
        "degraded": params["hs_deg_n"],
    }
    with tempfile.TemporaryDirectory() as td:
        all_paths = []
        for pi, prof in enumerate(NETWORK_PROFILES):
            tp = time.monotonic()
            splits = split_blocks(n_map[prof["name"]], blocks)
            b_paths = [Path(td) / f"{prof['name']}_b{b+1}.csv" for b in range(blocks)]
            all_paths.extend(b_paths)
            with ThreadPoolExecutor(max_workers=blocks) as ex:
                futs = [
                    ex.submit(
                        _worker_network_block,
                        1 + b, prof, b + 1, splits[b],
                        params["hs_w"] if b == 0 else 2,
                        port + pi * 10 + b,
                        b_paths[b],
                    )
                    for b in range(blocks)
                ]
                for f in as_completed(futs):
                    f.result()
            print(f"    -> Perfil {prof['name']} (N={n_map[prof['name']]}) concluido em {time.monotonic() - tp:.1f}s", flush=True)
        append_csv_files(csv_out, all_paths)
    dt = time.monotonic() - t0
    print(f"  -> {csv_out.name} concluido em {dt:.1f}s", flush=True)
    return dt


# ==============================================================================
# Suite 4: ttfb_ttlb (4 grupos x wan/degraded x 0B/10KB/100KB, R=5 blocos)
# ==============================================================================
def _worker_ttfb_block(idx: int, prof: dict, payload_bytes: int, block_id: int, n_blk: int, w_blk: int, port: int, out_csv: Path):
    vp = VethPair(idx=idx, primary=False)
    vp.up()
    try:
        half_rtt = prof["rtt_ms"] / 2.0
        half_jit = prof["jitter_ms"] / 2.0
        vp.apply_netem(
            mtu=1500, initcwnd=10,
            up_delay=half_rtt, down_delay=half_rtt,
            up_jitter=half_jit, down_jitter=half_jit,
            up_loss=prof["loss_pct"], down_loss=prof["loss_pct"],
            up_rate=prof["rate"], down_rate=prof["rate"],
            jitter_mode="normal",
        )
        srv = vp.start_server(
            port, "default",
            CERT_DIR / "chain_ecdsa_p256.pem",
            CERT_DIR / "server_ecdsa_p256.key",
            payload_bytes=payload_bytes,
        )
        try:
            rng = random.Random(SEED + 400 + idx)
            timeout_ms = 20000 if prof["name"] == "degraded" else 10000
            order = TTFB_GROUPS[:]
            rng.shuffle(order)
            for alg in order:
                res = vp.run_client([
                    "--port", str(port),
                    "--ca", str(CERT_DIR / "ca_ecdsa_p256.crt"),
                    "--alg", alg,
                    "--provider", "default",
                    "--client-profile", "web",
                    "--auth-label", "ECDSA-P256-chain",
                    "--profile", prof["name"],
                    "--rtt-ms", str(prof["rtt_ms"]),
                    "--loss-pct", str(prof["loss_pct"]),
                    "--jitter-ms", str(prof["jitter_ms"]),
                    "--payload-bytes", str(payload_bytes),
                    "--block-id", str(block_id),
                    "--warmup", str(w_blk),
                    "--iterations", str(n_blk),
                    "--timeout-ms", str(timeout_ms),
                    "--csv", str(out_csv),
                ])
                if res.returncode != 0:
                    raise RuntimeError(f"ttfb_ttlb {prof['name']}/{payload_bytes}/b{block_id}/{alg}: {res.stderr.strip()}")
        finally:
            stop_server(srv)
    finally:
        vp.down()
    return f"{prof['name']}_{payload_bytes}B_b{block_id}"


def run_suite_ttfb_ttlb(params: dict, port: int, clean: bool) -> float:
    csv_out = RAW_DIR / "ttfb_ttlb.csv"
    if clean and csv_out.exists():
        csv_out.unlink()

    t0 = time.monotonic()
    blocks = params["blocks"]
    cells = [(prof, pb) for prof in TTFB_PROFILES for pb in TTFB_PAYLOADS]
    print(f"[Suite 4/8] ttfb_ttlb (4 grupos x 2 perfis x 3 payloads, R={blocks} blocos em paralelo, N={params['ttfb_n']})...", flush=True)
    with tempfile.TemporaryDirectory() as td:
        all_paths = []
        splits = split_blocks(params["ttfb_n"], blocks)
        for ci, (prof, pb) in enumerate(cells):
            tp = time.monotonic()
            b_paths = [Path(td) / f"{prof['name']}_{pb}_b{b+1}.csv" for b in range(blocks)]
            all_paths.extend(b_paths)
            with ThreadPoolExecutor(max_workers=blocks) as ex:
                futs = [
                    ex.submit(
                        _worker_ttfb_block,
                        10 + b, prof, pb, b + 1, splits[b],
                        params["ttfb_w"] if b == 0 else 1,
                        port + ci * 10 + b,
                        b_paths[b],
                    )
                    for b in range(blocks)
                ]
                for f in as_completed(futs):
                    f.result()
            print(f"    -> Celula {prof['name']}_{pb}B concluida em {time.monotonic() - tp:.1f}s", flush=True)
        append_csv_files(csv_out, all_paths)
    dt = time.monotonic() - t0
    print(f"  -> {csv_out.name} concluido em {dt:.1f}s", flush=True)
    return dt


# ==============================================================================
# Suite 5: mtu_pcap (34 capturas Ethernet PCAP sobre veth_c)
# ==============================================================================
def capture_single_pcap_veth(
    veth: VethPair,
    port: int,
    pcap_file: Path,
    alg: str,
    ca_file: Path,
    client_profile: str,
    auth_label: str,
    mtu: int,
    initcwnd: int,
    rtt_ms: float,
    suite_tag: str,
):
    if pcap_file.exists():
        pcap_file.unlink()

    tcpdump_cmd = [
        "ip", "netns", "exec", veth.ns_c,
        "tcpdump", "--immediate-mode", "-i", veth.dev_c, "-Z", "root", "-n", "-U",
        "-w", str(pcap_file), f"tcp and port {port}",
    ]
    td_proc = subprocess.Popen(tcpdump_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.22)

    res = veth.run_client([
        "--port", str(port),
        "--ca", str(ca_file),
        "--alg", alg,
        "--provider", "default",
        "--client-profile", client_profile,
        "--auth-label", auth_label,
        "--warmup", "0",
        "--iterations", "1",
        "--csv", "/dev/null",
    ])
    time.sleep(0.18)

    if td_proc.poll() is None:
        td_proc.send_signal(signal.SIGINT)
        try:
            td_proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            td_proc.kill()

    if res.returncode != 0:
        raise RuntimeError(f"PCAP capture {pcap_file.name} falhou: {res.stderr.strip()}")
    if not pcap_file.exists() or pcap_file.stat().st_size <= 24:
        raise RuntimeError(f"PCAP vazio: {pcap_file}")

    rows = dissect_pcap(
        str(pcap_file),
        server_port=port,
        algorithm=alg,
        client_profile=client_profile,
        auth_label=auth_label,
        mtu=mtu,
        initcwnd=initcwnd,
        rtt_ms=rtt_ms,
        suite_tag=suite_tag,
    )
    if not rows:
        raise RuntimeError(f"Nenhum fluxo TLS extraido de {pcap_file}")
    return rows[0]


def run_suite_mtu_pcap(veth: VethPair, port: int, clean: bool) -> float:
    csv_out = RAW_DIR / "mtu_pcap.csv"
    if clean and csv_out.exists():
        csv_out.unlink()

    t0 = time.monotonic()
    print("[Suite 5/8] mtu_pcap (34 capturas Ethernet PCAP em veth_c: 18 MTU1500 + 8 MTU1420/1280 + 8 auth/IW)...", flush=True)
    collected = []

    cert_p256 = CERT_DIR / "chain_ecdsa_p256.pem"
    key_p256 = CERT_DIR / "server_ecdsa_p256.key"
    ca_p256 = CERT_DIR / "ca_ecdsa_p256.crt"

    # A. 9 grupos x minimal vs web em MTU=1500 (18 PCAPs)
    veth.apply_netem(mtu=1500, initcwnd=10)
    srv = veth.start_server(port, "default", cert_p256, key_p256, throughput_mode=True)
    try:
        for cprof in ("minimal", "web"):
            for alg in ALL_9_GROUPS:
                pf = PCAP_DIR / f"kem_mtu1500_{cprof}_{alg}.pcap"
                collected.append(
                    capture_single_pcap_veth(
                        veth, port, pf, alg, ca_p256, cprof, "ECDSA-P256-chain",
                        mtu=1500, initcwnd=10, rtt_ms=0.0, suite_tag="kem_mtu1500",
                    )
                )
    finally:
        stop_server(srv)

    # B. 4 grupos-chave x web em MTU=1420 e MTU=1280 (8 PCAPs)
    for mtu in (1420, 1280):
        veth.apply_netem(mtu=mtu, initcwnd=10)
        srv = veth.start_server(port, "default", cert_p256, key_p256, throughput_mode=True)
        try:
            for alg in MTU_KEY_GROUPS:
                pf = PCAP_DIR / f"kem_mtu{mtu}_web_{alg}.pcap"
                collected.append(
                    capture_single_pcap_veth(
                        veth, port, pf, alg, ca_p256, "web", "ECDSA-P256-chain",
                        mtu=mtu, initcwnd=10, rtt_ms=0.0, suite_tag=f"kem_mtu{mtu}",
                    )
                )
        finally:
            stop_server(srv)

    # C. 6 auth configs (IW10) + ML-DSA-44-chain e ML-DSA-65-chain (IW20) em RTT=10ms limpo (8 PCAPs)
    auth_pcap_plan = [(cfg, 10) for cfg in AUTH_CHAIN_CONFIGS] + [
        (next(c for c in AUTH_CHAIN_CONFIGS if c["label"] == "ML-DSA-44-chain"), 20),
        (next(c for c in AUTH_CHAIN_CONFIGS if c["label"] == "ML-DSA-65-chain"), 20),
    ]
    for cfg, iw in auth_pcap_plan:
        veth.apply_netem(mtu=1500, initcwnd=iw, up_delay=5.0, down_delay=5.0, jitter_mode="none")
        srv = veth.start_server(port, "default", CERT_DIR / cfg["cert"], CERT_DIR / cfg["key"], throughput_mode=True)
        try:
            pf = PCAP_DIR / f"auth_{cfg['label']}_iw{iw}.pcap"
            collected.append(
                capture_single_pcap_veth(
                    veth, port, pf, "X25519MLKEM768", CERT_DIR / cfg["ca"], "web", cfg["label"],
                    mtu=1500, initcwnd=iw, rtt_ms=10.0, suite_tag=f"auth_iw{iw}",
                )
            )
        finally:
            stop_server(srv)

    veth.clear_netem(mtu=1500, initcwnd=10)

    with open(csv_out, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=PCAP_FIELDNAMES)
        writer.writeheader()
        writer.writerows(collected)
    dt = time.monotonic() - t0
    print(f"  -> {csv_out.name} ({len(collected)} PCAPs dissecados) concluido em {dt:.1f}s", flush=True)
    return dt


# ==============================================================================
# Suite 6: loss_asymmetric (somente uplink: 0,1,2,5%, RTT=50ms, N=1000/celula)
# ==============================================================================
def _worker_loss_asym_block(idx: int, up_loss: float, block_id: int, n_blk: int, w_blk: int, port: int, out_csv: Path):
    vp = VethPair(idx=idx, primary=False)
    vp.up()
    try:
        vp.apply_netem(
            mtu=1500, initcwnd=10,
            up_delay=25.0, down_delay=25.0,
            up_jitter=0.0, down_jitter=0.0,
            up_loss=up_loss, down_loss=0.0,
            up_rate="100mbit", down_rate="100mbit",
            jitter_mode="none",
        )
        srv = vp.start_server(port, "default", CERT_DIR / "chain_ecdsa_p256.pem", CERT_DIR / "server_ecdsa_p256.key")
        try:
            rng = random.Random(SEED + 600 + idx)
            timeout_ms = 12000 if up_loss >= 2.0 else 6000
            order = LOSS_ASYM_CONFIGS[:]
            rng.shuffle(order)
            for alg, cprof in order:
                res = vp.run_client([
                    "--port", str(port),
                    "--ca", str(CERT_DIR / "ca_ecdsa_p256.crt"),
                    "--alg", alg,
                    "--provider", "default",
                    "--client-profile", cprof,
                    "--auth-label", "ECDSA-P256-chain",
                    "--profile", f"uploss_{up_loss}pct",
                    "--rtt-ms", "50",
                    "--loss-pct", str(up_loss),
                    "--jitter-ms", "0",
                    "--block-id", str(block_id),
                    "--warmup", str(w_blk),
                    "--iterations", str(n_blk),
                    "--timeout-ms", str(timeout_ms),
                    "--csv", str(out_csv),
                ])
                if res.returncode != 0:
                    raise RuntimeError(f"loss_asymmetric {up_loss}%/b{block_id}/{alg}/{cprof}: {res.stderr.strip()}")
        finally:
            stop_server(srv)
    finally:
        vp.down()
    return f"uploss_{up_loss}%_b{block_id}"


def run_suite_loss_asymmetric(params: dict, port: int, clean: bool) -> float:
    csv_out = RAW_DIR / "loss_asymmetric.csv"
    if clean and csv_out.exists():
        csv_out.unlink()

    t0 = time.monotonic()
    blocks = params["blocks"]
    print(f"[Suite 6/8] loss_asymmetric (uplink 0/1/2/5%, downlink 0%, RTT=50ms, N={params['loss_n']}/celula, R={blocks} blocos em paralelo)...", flush=True)
    with tempfile.TemporaryDirectory() as td:
        all_paths = []
        splits = split_blocks(params["loss_n"], blocks)
        for li, loss_v in enumerate(LOSS_ASYM_LEVELS):
            tp = time.monotonic()
            b_paths = [Path(td) / f"uploss_{loss_v}_b{b+1}.csv" for b in range(blocks)]
            all_paths.extend(b_paths)
            with ThreadPoolExecutor(max_workers=blocks) as ex:
                futs = [
                    ex.submit(
                        _worker_loss_asym_block,
                        20 + b, loss_v, b + 1, splits[b],
                        params["loss_w"] if b == 0 else 2,
                        port + li * 10 + b,
                        b_paths[b],
                    )
                    for b in range(blocks)
                ]
                for f in as_completed(futs):
                    f.result()
            print(f"    -> uploss_{loss_v}% concluido em {time.monotonic() - tp:.1f}s", flush=True)
        append_csv_files(csv_out, all_paths)
    dt = time.monotonic() - t0
    print(f"  -> {csv_out.name} concluido em {dt:.1f}s", flush=True)
    return dt


# ==============================================================================
# Suite 7: throughput (9 grupos, C=1 e C=8 sobre veth com taskset disjunto)
# ==============================================================================
def run_suite_throughput(params: dict, veth: VethPair, port: int, clean: bool) -> float:
    csv_out = RAW_DIR / "throughput.csv"
    if clean and csv_out.exists():
        csv_out.unlink()

    t0 = time.monotonic()
    print(
        f"[Suite 7/8] throughput (9 grupos sobre veth, C=1 [{params['tp_c1_runs']}x{params['tp_dur']}s] "
        f"e C=8 [{params['tp_c8_runs']}x{params['tp_dur']}s])...",
        flush=True,
    )
    veth.clear_netem(mtu=1500, initcwnd=10)

    cert_p256 = CERT_DIR / "chain_ecdsa_p256.pem"
    key_p256 = CERT_DIR / "server_ecdsa_p256.key"
    ca_p256 = CERT_DIR / "ca_ecdsa_p256.crt"

    configs = [
        {"c": 1, "srv_threads": 1, "srv_cpus": "0", "cli_cpus": "2", "runs": params["tp_c1_runs"]},
        {"c": 8, "srv_threads": 8, "srv_cpus": "0-7", "cli_cpus": "8-15", "runs": params["tp_c8_runs"]},
    ]
    for cfg in configs:
        srv = veth.start_server(
            port, "default", cert_p256, key_p256,
            threads=cfg["srv_threads"], throughput_mode=True, cpus=cfg["srv_cpus"],
        )
        try:
            rng = random.Random(SEED + 700 + cfg["c"])
            for r in range(cfg["runs"]):
                order = ALL_9_GROUPS[:]
                rng.shuffle(order)
                for alg in order:
                    res = veth.run_client(
                        [
                            "--port", str(port),
                            "--ca", str(ca_p256),
                            "--alg", alg,
                            "--provider", "default",
                            "--client-profile", "web",
                            "--auth-label", "ECDSA-P256-chain",
                            "--block-id", str(r + 1),
                            "--warmup", str(params["tp_w"]),
                            "--duration", str(params["tp_dur"]),
                            "--concurrency", str(cfg["c"]),
                            "--csv", str(csv_out),
                        ],
                        cpus=cfg["cli_cpus"],
                    )
                    if res.returncode != 0:
                        raise RuntimeError(f"throughput C={cfg['c']}/{alg}: {res.stderr.strip()}")
        finally:
            stop_server(srv)
    dt = time.monotonic() - t0
    print(f"  -> {csv_out.name} concluido em {dt:.1f}s", flush=True)
    return dt


# ==============================================================================
# Suite 8: auth_chains_iw (6 cert configs x IW10 vs IW20, R=5 blocos em paralelo)
# ==============================================================================
def _worker_auth_iw_block(idx: int, prof: dict, block_id: int, n_blk: int, w_blk: int, port: int, out_csv: Path):
    vp = VethPair(idx=idx, primary=False)
    vp.up()
    try:
        half_rtt = prof["rtt_ms"] / 2.0
        half_jit = prof["jitter_ms"] / 2.0
        timeout_ms = 15000 if prof["name"] == "degraded" else 8000
        rng = random.Random(SEED + 800 + idx)

        iw_order = [10, 20]
        rng.shuffle(iw_order)
        for iw in iw_order:
            vp.apply_netem(
                mtu=1500, initcwnd=iw,
                up_delay=half_rtt, down_delay=half_rtt,
                up_jitter=half_jit, down_jitter=half_jit,
                up_loss=prof["loss_pct"], down_loss=prof["loss_pct"],
                up_rate=prof["rate"], down_rate=prof["rate"],
                jitter_mode="none" if prof["jitter_ms"] == 0 else "normal",
            )
            cfg_order = AUTH_CHAIN_CONFIGS[:]
            rng.shuffle(cfg_order)
            for cfg in cfg_order:
                label_iw = f"{cfg['label']}_IW{iw}"
                srv = vp.start_server(port, "default", CERT_DIR / cfg["cert"], CERT_DIR / cfg["key"])
                try:
                    res = vp.run_client([
                        "--port", str(port),
                        "--ca", str(CERT_DIR / cfg["ca"]),
                        "--alg", "X25519MLKEM768",
                        "--provider", "default",
                        "--client-profile", "web",
                        "--auth-label", label_iw,
                        "--profile", prof["name"],
                        "--rtt-ms", str(prof["rtt_ms"]),
                        "--loss-pct", str(prof["loss_pct"]),
                        "--jitter-ms", str(prof["jitter_ms"]),
                        "--block-id", str(block_id),
                        "--warmup", str(w_blk),
                        "--iterations", str(n_blk),
                        "--timeout-ms", str(timeout_ms),
                        "--csv", str(out_csv),
                    ])
                    if res.returncode != 0:
                        raise RuntimeError(f"auth_chains_iw {prof['name']}/b{block_id}/{label_iw}: {res.stderr.strip()}")
                finally:
                    stop_server(srv)
    finally:
        vp.down()
    return f"{prof['name']}_b{block_id}"


def run_suite_auth_chains_iw(params: dict, port: int, clean: bool) -> float:
    csv_out = RAW_DIR / "auth_chains_iw.csv"
    if clean and csv_out.exists():
        csv_out.unlink()

    t0 = time.monotonic()
    blocks = params["blocks"]
    print(f"[Suite 8/8] auth_chains_iw (6 cert configs x IW10/IW20 em dc/wan_clean/degraded, R={blocks} blocos em paralelo)...", flush=True)
    n_map = {
        "datacenter": params["auth_dc_n"],
        "wan_clean": params["auth_wanclean_n"],
        "degraded": params["auth_deg_n"],
    }
    with tempfile.TemporaryDirectory() as td:
        all_paths = []
        for pi, prof in enumerate(AUTH_IW_PROFILES):
            tp = time.monotonic()
            splits = split_blocks(n_map[prof["name"]], blocks)
            b_paths = [Path(td) / f"{prof['name']}_b{b+1}.csv" for b in range(blocks)]
            all_paths.extend(b_paths)
            with ThreadPoolExecutor(max_workers=blocks) as ex:
                futs = [
                    ex.submit(
                        _worker_auth_iw_block,
                        30 + b, prof, b + 1, splits[b],
                        params["auth_w"] if b == 0 else 2,
                        port + pi * 10 + b,
                        b_paths[b],
                    )
                    for b in range(blocks)
                ]
                for f in as_completed(futs):
                    f.result()
            print(f"    -> Auth/IW {prof['name']} (N={n_map[prof['name']]}) concluido em {time.monotonic() - tp:.1f}s", flush=True)
        append_csv_files(csv_out, all_paths)
    dt = time.monotonic() - t0
    print(f"  -> {csv_out.name} concluido em {dt:.1f}s", flush=True)
    return dt


def main():
    parser = argparse.ArgumentParser(description="Orquestrador das 8 Suites Experimentais (TCC TLS 1.3 + ML-KEM)")
    parser.add_argument("--mode", choices=["pilot", "full"], default="pilot")
    parser.add_argument(
        "--suite",
        choices=["all", "microbench", "providers", "network_profiles", "ttfb_ttlb", "mtu_pcap", "loss_asymmetric", "throughput", "auth_chains_iw"],
        default="all",
    )
    parser.add_argument("--port", type=int, default=18443)
    parser.add_argument("--no-clean", action="store_true")
    args = parser.parse_args()

    ensure_prerequisites()
    params = get_mode_params(args.mode)
    clean = not args.no_clean
    suite_times = {}

    veth = VethPair(idx=0, primary=True)
    veth.up()
    t_all = time.monotonic()

    try:
        if args.suite in ("all", "microbench"):
            suite_times["microbench"] = run_suite_microbench(params, clean)
        if args.suite in ("all", "providers"):
            suite_times["providers"] = run_suite_providers(params, veth, args.port, clean)
        if args.suite in ("all", "network_profiles"):
            suite_times["network_profiles"] = run_suite_network_profiles(params, args.port + 20, clean)
        if args.suite in ("all", "ttfb_ttlb"):
            suite_times["ttfb_ttlb"] = run_suite_ttfb_ttlb(params, args.port + 40, clean)
        if args.suite in ("all", "mtu_pcap"):
            suite_times["mtu_pcap"] = run_suite_mtu_pcap(veth, args.port + 60, clean)
        if args.suite in ("all", "loss_asymmetric"):
            suite_times["loss_asymmetric"] = run_suite_loss_asymmetric(params, args.port + 80, clean)
        if args.suite in ("all", "throughput"):
            suite_times["throughput"] = run_suite_throughput(params, veth, args.port + 100, clean)
        if args.suite in ("all", "auth_chains_iw"):
            suite_times["auth_chains_iw"] = run_suite_auth_chains_iw(params, args.port + 120, clean)
    finally:
        veth.down()

    total_s = time.monotonic() - t_all
    record_environment(args.mode, total_seconds=total_s, suite_times=suite_times)
    print(f"[run_experiments] Modo '{args.mode}' concluido em {total_s:.1f}s ({total_s/60:.2f} min).", flush=True)


if __name__ == "__main__":
    main()
