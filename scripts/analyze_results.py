#!/usr/bin/env python3
"""
analyze_results.py - Pipeline Estatistico Nao-Parametrico (TCC BCC/UFPR)
Projeto: Avaliacao Comparativa do Handshake TLS 1.3 com ML-KEM

Saidas em dados/processed/:
  - normality_audit.csv       (Shapiro-Wilk, assimetria, curtose em excesso)
  - power_analysis.json       (Poder a priori / MDE para loss_asymmetric, N=1.000)
  - summary_microbench.csv    (9 grupos x 2 providers x KeyGen/Encaps/Decaps)
  - summary_providers.csv     (6 grupos PQC/hibridos x default vs oqsprovider)
  - summary_network.csv       (9 grupos x 4 perfis de rede)
  - summary_ttfb_ttlb.csv     (4 grupos x wan/degraded x 0B/10KB/100KB + overhead %)
  - summary_mtu_pcap.csv      (34 PCAPs Ethernet dissecados)
  - summary_loss_asymmetric.csv (4 configs x 4 niveis de perda uplink, Wilson 95% CI)
  - retransmission_tests.csv  (Newcombe-Wilson 95% CI + Qui-quadrado + Fisher exato)
  - summary_throughput.csv    (9 grupos x C=1/C=8)
  - summary_auth_chains_iw.csv (6 cert configs x IW10/IW20 x dc/wan_clean/degraded)
  - hypothesis_tests.csv      (Kruskal-Wallis, Mann-Whitney + Holm, Hodges-Lehmann BCa, Cliff's delta, Vargha-Delaney A12)
  - relatorio_estatistico.md  (Relatorio consolidado em PT-BR)
"""

import argparse
import csv
import json
import math
import warnings
from collections import defaultdict
from pathlib import Path
from statistics import NormalDist

import numpy as np
from scipy import stats

LAB_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = LAB_DIR / "dados" / "raw"
PROC_DIR = LAB_DIR / "dados" / "processed"
STD_NORM = NormalDist(0.0, 1.0)


def wilson_ci(k: int, n: int, z: float = 1.959963984540054):
    """Intervalo de confianca de Wilson 95% para proporcao k/n."""
    if n <= 0:
        return (0.0, 0.0, 0.0)
    p = k / n
    denom = 1.0 + (z * z) / n
    center = (p + (z * z) / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * n)) / n)) / denom
    return (p, max(0.0, center - half), min(1.0, center + half))


def newcombe_wilson_diff_ci(k2: int, n2: int, k1: int, n1: int):
    """Newcombe-Wilson 95% CI para diferenca de proporcoes (p2 - p1)."""
    p1, l1, u1 = wilson_ci(k1, n1)
    p2, l2, u2 = wilson_ci(k2, n2)
    diff = p2 - p1
    lo = diff - math.sqrt((p2 - l2) ** 2 + (u1 - p1) ** 2)
    hi = diff + math.sqrt((u2 - p2) ** 2 + (p1 - l1) ** 2)
    return (diff, lo, hi, p1, l1, u1, p2, l2, u2)


def bootstrap_ci(data: np.ndarray, stat_fn, n_boot: int = 2000, seed: int = 20261222):
    """IC 95% via scipy.stats.bootstrap BCa com fallback para percentile."""
    arr = np.asarray(data, dtype=np.float64)
    n = len(arr)
    if n == 0:
        return (0.0, 0.0, "empty")
    if n < 4 or np.all(arr == arr[0]):
        v = float(arr[0])
        return (v, v, "constant")
    eff_boot = min(n_boot, 4000) if n > 500 else n_boot
    batch = 500 if n <= 1000 else 250
    for method in ("BCa", "percentile"):
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                res = stats.bootstrap(
                    (arr,),
                    stat_fn,
                    n_resamples=eff_boot,
                    batch=batch,
                    method=method,
                    confidence_level=0.95,
                    rng=np.random.default_rng(seed),
                )
            lo = float(res.confidence_interval.low)
            hi = float(res.confidence_interval.high)
            if math.isfinite(lo) and math.isfinite(hi) and lo <= hi:
                return (lo, hi, method)
        except Exception:
            continue
    val = float(stat_fn(arr))
    return (val, val, "fallback")


def cliffs_delta_and_a12(x: np.ndarray, y: np.ndarray):
    """Calcula Delta de Cliff e Vargha-Delaney A12 (x vs y) usando Mann-Whitney U."""
    nx, ny = len(x), len(y)
    if nx == 0 or ny == 0:
        return (0.0, 0.5, "negligible")
    u_stat, _ = stats.mannwhitneyu(x, y, alternative="two-sided", method="auto")
    a12 = float(u_stat) / float(nx * ny)
    delta = 2.0 * a12 - 1.0
    # Limiares de Vargha & Delaney (2000): A12 = 0.56 / 0.64 / 0.71 <-> |delta| = 0.11 / 0.28 / 0.43
    ad = abs(delta)
    if ad < 0.11:
        mag = "negligible"
    elif ad < 0.28:
        mag = "small"
    elif ad < 0.43:
        mag = "medium"
    else:
        mag = "large"
    return (delta, a12, mag)


def hodges_lehmann_bca(x: np.ndarray, y: np.ndarray, n_boot: int = 1000, seed: int = 20261222):
    """Estimador de deslocamento de mediana de Hodges-Lehmann (x - y) e IC 95% bootstrap BCa."""
    rng = np.random.default_rng(seed)

    def hl_point(a: np.ndarray, b: np.ndarray) -> float:
        na, nb = len(a), len(b)
        if na * nb <= 250000:
            diffs = a[:, None] - b[None, :]
            return float(np.median(diffs))
        # Subamostragem deterministica estratificada para pares muito grandes (O(M))
        sa = rng.choice(a, size=min(na, 400), replace=False) if na > 400 else a
        sb = rng.choice(b, size=min(nb, 400), replace=False) if nb > 400 else b
        return float(np.median(sa[:, None] - sb[None, :]))

    est = hl_point(x, y)
    # Bootstrap de duas amostras (BCa via jackknife ou percentile quando muito grande)
    nx, ny = len(x), len(y)
    max_s = 300
    xb = x if nx <= max_s else rng.choice(x, size=max_s, replace=False)
    yb = y if ny <= max_s else rng.choice(y, size=max_s, replace=False)
    nxb, nyb = len(xb), len(yb)

    b_reps = min(n_boot, 600)
    boot_vals = np.empty(b_reps, dtype=np.float64)
    for i in range(b_reps):
        sx = xb[rng.integers(0, nxb, size=nxb)]
        sy = yb[rng.integers(0, nyb, size=nyb)]
        boot_vals[i] = float(np.median(sx[:, None] - sy[None, :]))

    # Tenta aceleracao BCa jackknife sobre subamostra compacta
    method = "percentile"
    lo, hi = float(np.percentile(boot_vals, 2.5)), float(np.percentile(boot_vals, 97.5))
    try:
        prop_less = np.mean(boot_vals < est)
        if 0.001 < prop_less < 0.999:
            z0 = STD_NORM.inv_cdf(float(prop_less))
            # Jackknife acelerado (somente se compacto)
            if nxb <= 120 and nyb <= 120:
                jk = []
                for i in range(nxb):
                    jk.append(float(np.median(np.delete(xb, i)[:, None] - yb[None, :])))
                for j in range(nyb):
                    jk.append(float(np.median(xb[:, None] - np.delete(yb, j)[None, :])))
                jk = np.asarray(jk)
                jk_m = np.mean(jk)
                num = np.sum((jk_m - jk) ** 3)
                den = 6.0 * (np.sum((jk_m - jk) ** 2) ** 1.5)
                acc = float(num / den) if den > 1e-18 else 0.0
                z_lo = STD_NORM.inv_cdf(0.025)
                z_hi = STD_NORM.inv_cdf(0.975)
                a1 = STD_NORM.cdf(z0 + (z0 + z_lo) / (1.0 - acc * (z0 + z_lo)))
                a2 = STD_NORM.cdf(z0 + (z0 + z_hi) / (1.0 - acc * (z0 + z_hi)))
                if 0.0 < a1 < a2 < 1.0:
                    lo = float(np.quantile(boot_vals, a1))
                    hi = float(np.quantile(boot_vals, a2))
                    method = "BCa"
    except Exception:
        pass
    return (est, lo, hi, method)


def holm_bonferroni(p_values: list) -> list:
    m = len(p_values)
    if m == 0:
        return []
    indexed = sorted(enumerate(p_values), key=lambda t: t[1])
    adj = [1.0] * m
    running_max = 0.0
    for rank, (orig_idx, pval) in enumerate(indexed):
        val = min(1.0, pval * (m - rank))
        running_max = max(running_max, val)
        adj[orig_idx] = running_max
    return adj


def descriptive(values: list, n_boot: int = 2000) -> dict:
    arr = np.asarray(values, dtype=np.float64)
    n = len(arr)
    if n == 0:
        return {}
    mean_v = float(np.mean(arr))
    sd_v = float(np.std(arr, ddof=1)) if n > 1 else 0.0
    cv_pct = (100.0 * sd_v / mean_v) if mean_v > 1e-12 else 0.0
    p25, p50, p75, p90, p95, p99 = np.percentile(arr, [25, 50, 75, 90, 95, 99])
    iqr_v = float(p75 - p25)
    skew = float(stats.skew(arr, bias=False)) if (n > 2 and sd_v > 1e-12) else 0.0
    kurt = float(stats.kurtosis(arr, fisher=True, bias=False)) if (n > 3 and sd_v > 1e-12) else 0.0

    med_lo, med_hi, med_m = bootstrap_ci(arr, np.median, n_boot=n_boot, seed=20261222)
    p95_lo, p95_hi, _ = bootstrap_ci(arr, lambda x, axis=-1: np.percentile(x, 95, axis=axis), n_boot=n_boot, seed=20261223)
    p99_lo, p99_hi, _ = bootstrap_ci(arr, lambda x, axis=-1: np.percentile(x, 99, axis=axis), n_boot=n_boot, seed=20261224)

    return {
        "n": n,
        "mean": round(mean_v, 4),
        "sd": round(sd_v, 4),
        "cv_pct": round(cv_pct, 2),
        "p25": round(float(p25), 4),
        "median": round(float(p50), 4),
        "median_ci95_low": round(med_lo, 4),
        "median_ci95_high": round(med_hi, 4),
        "median_ci_method": med_m,
        "p75": round(float(p75), 4),
        "iqr": round(iqr_v, 4),
        "p90": round(float(p90), 4),
        "p95": round(float(p95), 4),
        "p95_ci95_low": round(p95_lo, 4),
        "p95_ci95_high": round(p95_hi, 4),
        "p99": round(float(p99), 4),
        "p99_ci95_low": round(p99_lo, 4),
        "p99_ci95_high": round(p99_hi, 4),
        "skewness": round(skew, 3),
        "excess_kurtosis": round(kurt, 3),
    }


def load_csv(path: Path) -> list:
    if not path.exists():
        return []
    with open(path, "r", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def save_csv(path: Path, rows: list):
    if not rows:
        return
    fieldnames = list(rows[0].keys())
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rows)


def compute_power_analysis(n_per_cell: int = 1000, alpha: float = 0.05, power: float = 0.80) -> dict:
    """Poder estatistico a priori / MDE para duas proporcoes independentes (loss_asymmetric)."""
    z_a = STD_NORM.inv_cdf(1.0 - alpha / 2.0)
    z_b = STD_NORM.inv_cdf(power)

    def mde_from_p0(p0: float) -> float:
        # Busca binaria no delta minimo detectavel (p1 = p0 + delta) com poder = 80%
        lo, hi = 1e-5, min(0.5, 0.999 - p0)
        for _ in range(60):
            mid = (lo + hi) / 2.0
            p1 = p0 + mid
            pbar = 0.5 * (p0 + p1)
            se0 = math.sqrt(2.0 * pbar * (1.0 - pbar) / n_per_cell)
            se1 = math.sqrt((p0 * (1.0 - p0) + p1 * (1.0 - p1)) / n_per_cell)
            z_stat = (mid - z_a * se0) / se1
            if STD_NORM.cdf(z_stat) >= power:
                hi = mid
            else:
                lo = mid
        return hi

    def power_pair(p0: float, p1: float) -> float:
        diff = abs(p1 - p0)
        pbar = 0.5 * (p0 + p1)
        se0 = math.sqrt(2.0 * pbar * (1.0 - pbar) / n_per_cell)
        se1 = math.sqrt((p0 * (1.0 - p0) + p1 * (1.0 - p1)) / n_per_cell)
        return STD_NORM.cdf((diff - z_a * se0) / se1)

    mde_table = {}
    for p0 in (0.01, 0.02, 0.04, 0.05, 0.10):
        d = mde_from_p0(p0)
        mde_table[f"p0_{int(p0*100)}pct"] = {
            "baseline_p0": p0,
            "mde_abs_pp": round(d * 100.0, 2),
            "detectable_p1": round(p0 + d, 4),
        }

    # Cenarios teoricos 1 seg (p) vs 2 segs (1 - (1-p)^2) para ClientHello
    scenarios = {}
    for p in (0.01, 0.02, 0.05):
        p2 = 1.0 - (1.0 - p) ** 2
        scenarios[f"uplink_{int(p*100)}pct_1seg_vs_2seg"] = {
            "p_1seg": round(p, 4),
            "p_2seg": round(p2, 4),
            "diff_pp": round((p2 - p) * 100.0, 2),
            "power": round(power_pair(p, p2), 4),
        }

    return {
        "n_per_cell": n_per_cell,
        "alpha_two_sided": alpha,
        "target_power": power,
        "z_alpha_half": round(z_a, 5),
        "z_beta": round(z_b, 5),
        "mde_by_baseline": mde_table,
        "theoretical_1seg_vs_2seg": scenarios,
    }


def run_pairwise_suite(suite_name: str, context_label: str, groups_dict: dict, ref_group: str,
                       unit: str, n_boot: int, hypothesis_rows: list):
    """Executa Kruskal-Wallis global + comparacoes pareadas vs ref_group com Holm-Bonferroni."""
    valid = {k: np.asarray(v, dtype=np.float64) for k, v in groups_dict.items() if len(v) >= 4}
    if len(valid) < 2:
        return
    kw_stat, kw_p = stats.kruskal(*valid.values())
    pairs = []
    if ref_group in valid:
        targets = [k for k in sorted(valid.keys()) if k != ref_group]
        pairs = [(t, ref_group) for t in targets]
    else:
        keys = sorted(valid.keys())
        for i in range(len(keys)):
            for j in range(i + 1, len(keys)):
                pairs.append((keys[j], keys[i]))

    raw_ps = []
    temp = []
    for g_a, g_b in pairs:
        xa, xb = valid[g_a], valid[g_b]
        u_stat, p_val = stats.mannwhitneyu(xa, xb, alternative="two-sided", method="auto")
        delta, a12, mag = cliffs_delta_and_a12(xa, xb)
        hl_est, hl_lo, hl_hi, hl_m = hodges_lehmann_bca(xa, xb, n_boot=min(n_boot, 800))
        raw_ps.append(float(p_val))
        temp.append((g_a, g_b, float(u_stat), float(p_val), hl_est, hl_lo, hl_hi, hl_m, delta, a12, mag))

    adj_ps = holm_bonferroni(raw_ps)
    for item, p_adj in zip(temp, adj_ps):
        g_a, g_b, u_stat, p_raw, hl_est, hl_lo, hl_hi, hl_m, delta, a12, mag = item
        hypothesis_rows.append({
            "suite": suite_name,
            "context": context_label,
            "group_a": g_a,
            "group_b": g_b,
            "unit": unit,
            "kw_H": round(float(kw_stat), 3),
            "kw_p": f"{float(kw_p):.3e}",
            "mw_U": round(u_stat, 1),
            "p_raw": f"{p_raw:.3e}",
            "p_holm": f"{p_adj:.3e}",
            "significant_005": p_adj < 0.05,
            "hl_shift": round(hl_est, 4),
            "hl_ci95_low": round(hl_lo, 4),
            "hl_ci95_high": round(hl_hi, 4),
            "hl_ci_method": hl_m,
            "cliffs_delta": round(delta, 4),
            "vargha_delaney_a12": round(a12, 4),
            "effect_magnitude": mag,
        })


def main():
    parser = argparse.ArgumentParser(description="Analise Estatistica Nao-Parametrica (TCC)")
    parser.add_argument("--boot", type=int, default=2000)
    args = parser.parse_args()
    n_boot = args.boot

    PROC_DIR.mkdir(parents=True, exist_ok=True)
    normality_rows = []
    hypothesis_rows = []

    def audit_normality(suite: str, label: str, values: list):
        arr = np.asarray(values, dtype=np.float64)
        if len(arr) < 8:
            return
        sample = arr if len(arr) <= 5000 else np.random.default_rng(20261222).choice(arr, 5000, replace=False)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            sw_stat, sw_p = stats.shapiro(sample)
        sd = float(np.std(arr, ddof=1))
        normality_rows.append({
            "suite": suite,
            "cell": label,
            "n": len(arr),
            "shapiro_W": round(float(sw_stat), 5),
            "shapiro_p": f"{float(sw_p):.3e}",
            "normal_005": float(sw_p) >= 0.05,
            "skewness": round(float(stats.skew(arr, bias=False)) if sd > 1e-12 else 0.0, 3),
            "excess_kurtosis": round(float(stats.kurtosis(arr, fisher=True, bias=False)) if sd > 1e-12 else 0.0, 3),
        })

    # 1. microbench
    mb_rows = load_csv(RAW_DIR / "microbench.csv")
    mb_sum = []
    if mb_rows:
        grouped = defaultdict(list)
        meta = {}
        for r in mb_rows:
            k = (r["algorithm"], r["provider"], r["operation"])
            grouped[k].append(float(r["time_us"]))
            meta[k] = (int(r["nist_level"]), r["category"], int(r["pk_bytes"]), int(r["ct_bytes"]), int(r["ss_bytes"]))
        for (alg, prov, op), vals in sorted(grouped.items()):
            d = descriptive(vals, n_boot=n_boot)
            lvl, cat, pk, ct, ss = meta[(alg, prov, op)]
            mb_sum.append({"algorithm": alg, "provider": prov, "operation": op, "nist_level": lvl, "category": cat,
                           "pk_bytes": pk, "ct_bytes": ct, "ss_bytes": ss, **d})
            if op in ("KeyGen", "Encaps", "Decaps") and alg in ("X25519", "ML-KEM-768", "X25519MLKEM768"):
                audit_normality("microbench", f"{alg}_{prov}_{op}", vals)
        save_csv(PROC_DIR / "summary_microbench.csv", mb_sum)

        # Pairwise default vs oqsprovider por algoritmo/operacao + vs X25519 em default
        for op in ("KeyGen", "Encaps", "Decaps"):
            d_def = {alg: vals for (alg, prov, o), vals in grouped.items() if prov == "default" and o == op}
            run_pairwise_suite("microbench", f"default_{op}_vs_X25519", d_def, "X25519", "us", n_boot, hypothesis_rows)

    # 2. providers
    pr_rows = [r for r in load_csv(RAW_DIR / "providers_comparison.csv") if r["status"] == "0"]
    pr_sum = []
    if pr_rows:
        grouped = defaultdict(list)
        meta = {}
        for r in pr_rows:
            k = (r["algorithm"], r["provider"])
            grouped[k].append(float(r["tls_handshake_ms"]))
            meta[k] = (int(r["nist_level"]), r["category"], int(r["bio_bytes_tx"]), int(r["bio_bytes_rx"]),
                       float(r["client_cpu_us"]), float(r["server_cpu_us"]))
        cli_cpu = defaultdict(list)
        srv_cpu = defaultdict(list)
        for r in pr_rows:
            k = (r["algorithm"], r["provider"])
            cli_cpu[k].append(float(r["client_cpu_us"]))
            srv_cpu[k].append(float(r["server_cpu_us"]))
        for (alg, prov), vals in sorted(grouped.items()):
            d = descriptive(vals, n_boot=n_boot)
            lvl, cat, tx, rx, _, _ = meta[(alg, prov)]
            pr_sum.append({"algorithm": alg, "provider": prov, "nist_level": lvl, "category": cat,
                           "bio_bytes_tx": tx, "bio_bytes_rx": rx,
                           "client_cpu_median_us": round(float(np.median(cli_cpu[(alg, prov)])), 2),
                           "server_cpu_median_us": round(float(np.median(srv_cpu[(alg, prov)])), 2),
                           **d})
            if alg in ("ML-KEM-768", "X25519MLKEM768", "SecP256r1MLKEM768"):
                audit_normality("providers", f"{alg}_{prov}", vals)
        save_csv(PROC_DIR / "summary_providers.csv", pr_sum)

        for alg in sorted({k[0] for k in grouped.keys()}):
            pair = {p: grouped[(alg, p)] for p in ("default", "oqsprovider") if (alg, p) in grouped}
            if len(pair) == 2:
                run_pairwise_suite("providers", f"{alg}_oqs_vs_default", pair, "default", "ms", n_boot, hypothesis_rows)

    # 3. network_profiles
    np_rows = [r for r in load_csv(RAW_DIR / "network_profiles.csv") if r["status"] == "0"]
    np_sum = []
    if np_rows:
        grouped = defaultdict(list)
        retrans = defaultdict(lambda: [0, 0])
        meta = {}
        for r in np_rows:
            k = (r["profile"], r["algorithm"])
            grouped[k].append(float(r["tls_handshake_ms"]))
            retrans[k][1] += 1
            if int(r["tcp_retrans"]) > 0:
                retrans[k][0] += 1
            meta[k] = (int(r["nist_level"]), r["category"], float(r["rtt_ms"]), float(r["loss_pct"]),
                       float(r["jitter_ms"]), int(r["bio_bytes_tx"]), int(r["bio_bytes_rx"]))
        for (prof, alg), vals in sorted(grouped.items()):
            d = descriptive(vals, n_boot=n_boot)
            rt_k, rt_n = retrans[(prof, alg)]
            p_rt, lo_rt, hi_rt = wilson_ci(rt_k, rt_n)
            lvl, cat, rtt, loss, jit, tx, rx = meta[(prof, alg)]
            np_sum.append({"profile": prof, "algorithm": alg, "nist_level": lvl, "category": cat,
                           "rtt_ms": rtt, "loss_pct": loss, "jitter_ms": jit,
                           "bio_bytes_tx": tx, "bio_bytes_rx": rx,
                           "retrans_count": rt_k, "retrans_rate_pct": round(p_rt * 100, 2),
                           "retrans_ci95_low_pct": round(lo_rt * 100, 2), "retrans_ci95_high_pct": round(hi_rt * 100, 2),
                           **d})
            if alg in ("X25519", "X25519MLKEM768"):
                audit_normality("network_profiles", f"{prof}_{alg}", vals)
        save_csv(PROC_DIR / "summary_network.csv", np_sum)

        for prof in sorted({k[0] for k in grouped.keys()}):
            d_prof = {alg: vals for (p, alg), vals in grouped.items() if p == prof}
            run_pairwise_suite("network_profiles", f"{prof}_vs_X25519", d_prof, "X25519", "ms", n_boot, hypothesis_rows)

    # 4. ttfb_ttlb
    tf_rows = [r for r in load_csv(RAW_DIR / "ttfb_ttlb.csv") if r["status"] == "0"]
    tf_sum = []
    if tf_rows:
        g_ttfb = defaultdict(list)
        g_ttlb = defaultdict(list)
        for r in tf_rows:
            k = (r["profile"], int(r["payload_bytes"]), r["algorithm"])
            g_ttfb[k].append(float(r["tls_handshake_ms"]))
            g_ttlb[k].append(float(r["ttlb_ms"]))
        for (prof, pb, alg), v_ttlb in sorted(g_ttlb.items()):
            d_ttlb = descriptive(v_ttlb, n_boot=n_boot)
            med_ttfb = float(np.median(g_ttfb[(prof, pb, alg)]))
            # Overhead relativo contra X25519 no mesmo (prof, pb)
            base_k = (prof, pb, "X25519")
            base_med = float(np.median(g_ttlb[base_k])) if base_k in g_ttlb else d_ttlb["median"]
            oh_pct = ((d_ttlb["median"] - base_med) / base_med * 100.0) if base_med > 1e-9 else 0.0
            tf_sum.append({"profile": prof, "payload_bytes": pb, "algorithm": alg,
                           "ttfb_median_ms": round(med_ttfb, 4),
                           "ttlb_overhead_vs_x25519_pct": round(oh_pct, 2),
                           **d_ttlb})
        save_csv(PROC_DIR / "summary_ttfb_ttlb.csv", tf_sum)

        for prof, pb in sorted({(k[0], k[1]) for k in g_ttlb.keys()}):
            d_cell = {alg: vals for (p, b, alg), vals in g_ttlb.items() if p == prof and b == pb}
            run_pairwise_suite("ttfb_ttlb", f"{prof}_{pb}B_vs_X25519", d_cell, "X25519", "ms", n_boot, hypothesis_rows)

    # 5. mtu_pcap
    pcap_rows = load_csv(RAW_DIR / "mtu_pcap.csv")
    if pcap_rows:
        save_csv(PROC_DIR / "summary_mtu_pcap.csv", pcap_rows)

    # 6. loss_asymmetric + power_analysis + Newcombe-Wilson
    la_rows = [r for r in load_csv(RAW_DIR / "loss_asymmetric.csv") if r["status"] == "0"]
    la_sum = []
    rt_tests = []
    if la_rows:
        grouped = defaultdict(list)
        retrans = defaultdict(lambda: [0, 0])
        for r in la_rows:
            k = (float(r["loss_pct"]), r["algorithm"], r["client_profile"])
            grouped[k].append(float(r["tls_handshake_ms"]))
            retrans[k][1] += 1
            if int(r["tcp_retrans"]) > 0:
                retrans[k][0] += 1
        for (loss_v, alg, cprof), vals in sorted(grouped.items()):
            d = descriptive(vals, n_boot=n_boot)
            rt_k, rt_n = retrans[(loss_v, alg, cprof)]
            p_rt, lo_rt, hi_rt = wilson_ci(rt_k, rt_n)
            la_sum.append({"up_loss_pct": loss_v, "algorithm": alg, "client_profile": cprof,
                           "retrans_count": rt_k, "total_n": rt_n,
                           "retrans_rate_pct": round(p_rt * 100, 2),
                           "retrans_ci95_low_pct": round(lo_rt * 100, 2),
                           "retrans_ci95_high_pct": round(hi_rt * 100, 2),
                           **d})
        save_csv(PROC_DIR / "summary_loss_asymmetric.csv", la_sum)

        # Compara 2 segs vs 1 seg em cada nivel de perda usando Newcombe-Wilson + Chi2 + Fisher
        comparisons = [
            (("X25519MLKEM768", "web"), ("X25519", "web")),
            (("X25519MLKEM768", "web"), ("X25519MLKEM768", "minimal")),
            (("SecP384r1MLKEM1024", "web"), ("X25519", "web")),
        ]
        for loss_v in sorted({k[0] for k in retrans.keys()}):
            for (alg2, cp2), (alg1, cp1) in comparisons:
                k2_key = (loss_v, alg2, cp2)
                k1_key = (loss_v, alg1, cp1)
                if k2_key not in retrans or k1_key not in retrans:
                    continue
                k2, n2 = retrans[k2_key]
                k1, n1 = retrans[k1_key]
                diff, nw_lo, nw_hi, p1, l1, u1, p2, l2, u2 = newcombe_wilson_diff_ci(k2, n2, k1, n1)
                table = [[k2, n2 - k2], [k1, n1 - k1]]
                try:
                    chi2, chi2_p, _, _ = stats.chi2_contingency(table, correction=False)
                except ValueError:
                    chi2, chi2_p = 0.0, 1.0
                _, fisher_p = stats.fisher_exact(table)
                rt_tests.append({
                    "up_loss_pct": loss_v,
                    "group_2seg": f"{alg2}({cp2})",
                    "group_1seg": f"{alg1}({cp1})",
                    "k2": k2, "n2": n2, "rate2_pct": round(p2 * 100, 2),
                    "ci2_low_pct": round(l2 * 100, 2), "ci2_high_pct": round(u2 * 100, 2),
                    "k1": k1, "n1": n1, "rate1_pct": round(p1 * 100, 2),
                    "ci1_low_pct": round(l1 * 100, 2), "ci1_high_pct": round(u1 * 100, 2),
                    "diff_pp": round(diff * 100, 2),
                    "newcombe_ci95_low_pp": round(nw_lo * 100, 2),
                    "newcombe_ci95_high_pp": round(nw_hi * 100, 2),
                    "chi2": round(float(chi2), 3),
                    "chi2_p": f"{float(chi2_p):.3e}",
                    "fisher_p": f"{float(fisher_p):.3e}",
                    "significant_fisher_005": float(fisher_p) < 0.05,
                })
        save_csv(PROC_DIR / "retransmission_tests.csv", rt_tests)

    power_info = compute_power_analysis(n_per_cell=1000, alpha=0.05, power=0.80)
    (PROC_DIR / "power_analysis.json").write_text(json.dumps(power_info, indent=2) + "\n", encoding="utf-8")

    # 7. throughput
    tp_rows = load_csv(RAW_DIR / "throughput.csv")
    tp_sum = []
    if tp_rows:
        grouped = defaultdict(list)
        for r in tp_rows:
            k = (int(r["concurrency"]), r["algorithm"])
            grouped[k].append(float(r["handshakes_per_sec"]))
        for (c, alg), vals in sorted(grouped.items()):
            d = descriptive(vals, n_boot=n_boot)
            tp_sum.append({"concurrency": c, "algorithm": alg, **d})
        save_csv(PROC_DIR / "summary_throughput.csv", tp_sum)
        for c in sorted({k[0] for k in grouped.keys()}):
            d_c = {alg: vals for (cc, alg), vals in grouped.items() if cc == c}
            run_pairwise_suite("throughput", f"C{c}_vs_X25519", d_c, "X25519", "hs/s", n_boot, hypothesis_rows)

    # 8. auth_chains_iw
    au_rows = [r for r in load_csv(RAW_DIR / "auth_chains_iw.csv") if r["status"] == "0"]
    au_sum = []
    if au_rows:
        grouped = defaultdict(list)
        retrans = defaultdict(lambda: [0, 0])
        bytes_rx = {}
        for r in au_rows:
            label = r["auth_label"]  # e.g. ML-DSA-65-chain_IW10
            cert_cfg, iw_tag = label.rsplit("_IW", 1)
            k = (r["profile"], cert_cfg, int(iw_tag))
            grouped[k].append(float(r["tls_handshake_ms"]))
            retrans[k][1] += 1
            if int(r["tcp_retrans"]) > 0:
                retrans[k][0] += 1
            bytes_rx[k] = int(r["bio_bytes_rx"])
        for (prof, cert_cfg, iw), vals in sorted(grouped.items()):
            d = descriptive(vals, n_boot=n_boot)
            rt_k, rt_n = retrans[(prof, cert_cfg, iw)]
            p_rt, lo_rt, hi_rt = wilson_ci(rt_k, rt_n)
            au_sum.append({"profile": prof, "cert_config": cert_cfg, "initcwnd": iw,
                           "bio_bytes_rx": bytes_rx[(prof, cert_cfg, iw)],
                           "retrans_count": rt_k, "retrans_rate_pct": round(p_rt * 100, 2),
                           "retrans_ci95_low_pct": round(lo_rt * 100, 2), "retrans_ci95_high_pct": round(hi_rt * 100, 2),
                           **d})
        save_csv(PROC_DIR / "summary_auth_chains_iw.csv", au_sum)

        # Pareado IW10 vs IW20 por (profile, cert_config)
        for prof, cert_cfg in sorted({(k[0], k[1]) for k in grouped.keys()}):
            pair = {f"IW{iw}": grouped[(prof, cert_cfg, iw)] for iw in (10, 20) if (prof, cert_cfg, iw) in grouped}
            if len(pair) == 2:
                run_pairwise_suite("auth_chains_iw", f"{prof}_{cert_cfg}_IW10_vs_IW20", pair, "IW20", "ms", n_boot, hypothesis_rows)

    save_csv(PROC_DIR / "normality_audit.csv", normality_rows)
    save_csv(PROC_DIR / "hypothesis_tests.csv", hypothesis_rows)

    # Relatorio Markdown resumido em PT-BR
    total_raw = sum([
        len(mb_rows), len(pr_rows), len(np_rows), len(tf_rows),
        len(pcap_rows), len(la_rows), len(tp_rows), len(au_rows),
    ])
    lines = [
        "# Relatorio Estatistico Consolidado — TLS 1.3 + ML-KEM",
        "",
        f"- Total de registros validos processados: **{total_raw:,}**".replace(",", "."),
        f"- Reamostragens bootstrap (BCa/percentile): **{n_boot}**",
        f"- Testes de normalidade (Shapiro-Wilk) auditados: **{len(normality_rows)}** celulas",
        f"- Comparacoes de hipoteses (Kruskal-Wallis + Mann-Whitney Holm + HL + Cliff/A12): **{len(hypothesis_rows)}**",
        "",
        "## Poder Estatistico a Priori (Suite 6: Perda Uplink, N = 1.000/celula)",
        "",
        "| Cenario teorico (1 seg vs 2 segs) | p (1 seg) | p (2 segs) | Diferenca (p.p.) | Poder (alpha=0,05) |",
        "| :--- | ---: | ---: | ---: | ---: |",
    ]
    for name, sc in power_info["theoretical_1seg_vs_2seg"].items():
        lines.append(f"| `{name}` | {sc['p_1seg']*100:.2f}% | {sc['p_2seg']*100:.2f}% | +{sc['diff_pp']:.2f} | {sc['power']*100:.1f}% |")
    lines.extend(["", "## Destaques de Retransmissao (Newcombe-Wilson 95% CI, Suite 6)", ""])
    if rt_tests:
        lines.append("| Perda Uplink | 2 segs vs 1 seg | Taxa 2 segs | Taxa 1 seg | Diff (IC 95% Newcombe) | p (Fisher) |")
        lines.append("| ---: | :--- | ---: | ---: | ---: | ---: |")
        for rt in rt_tests:
            lines.append(
                f"| {rt['up_loss_pct']:.1f}% | `{rt['group_2seg']}` vs `{rt['group_1seg']}` | "
                f"{rt['rate2_pct']:.2f}% | {rt['rate1_pct']:.2f}% | "
                f"{rt['diff_pp']:+.2f} p.p. [{rt['newcombe_ci95_low_pp']:+.2f}, {rt['newcombe_ci95_high_pp']:+.2f}] | {rt['fisher_p']} |"
            )
    if au_sum:
        lines.extend(["", "## Cliff IW10 vs IW20 em `wan_clean` (60 ms, 0% perda, Suite 8)", ""])
        lines.append("| Configuracao Cert | IW | Bytes RX | Mediana (ms) | P95 (ms) | Retrans (%) |")
        lines.append("| :--- | ---: | ---: | ---: | ---: | ---: |")
        for r in au_sum:
            if r["profile"] == "wan_clean":
                lines.append(f"| `{r['cert_config']}` | {r['initcwnd']} | {r['bio_bytes_rx']} | {r['median']:.2f} | {r['p95']:.2f} | {r['retrans_rate_pct']:.2f}% |")

    (PROC_DIR / "relatorio_estatistico.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[analyze_results] Concluido: {total_raw} registros validos processados em {PROC_DIR}.", flush=True)


if __name__ == "__main__":
    main()
