#!/usr/bin/env python3
"""
generate_plots.py - 7 Figuras de Tese (PDF + PNG 300 DPI) + 7 Versoes Slide (16:9)
Projeto de TCC (BCC - UFPR): Avaliacao Comparativa do Handshake TLS 1.3 com ML-KEM
"""

from pathlib import Path
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch

LAB_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = LAB_DIR / "dados" / "raw"
PROC_DIR = LAB_DIR / "dados" / "processed"
FIG_DIR = PROC_DIR / "figuras"
SLIDE_DIR = FIG_DIR / "slides"

GROUP_ORDER = [
    "X25519", "P-256", "P-384",
    "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024",
    "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024",
]

PQC_6_ORDER = [
    "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024",
    "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024",
]

CAT_COLORS = {
    "Classical": "#0072B2",
    "PQC_Pure": "#009E73",
    "Hybrid": "#D55E00",
}

SHORT_LABELS = {
    "X25519": "X25519",
    "P-256": "P-256",
    "P-384": "P-384",
    "ML-KEM-512": "ML-KEM-512",
    "ML-KEM-768": "ML-KEM-768",
    "ML-KEM-1024": "ML-KEM-1024",
    "X25519MLKEM768": "X25519MLKEM768",
    "SecP256r1MLKEM768": "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024": "SecP384r1MLKEM1024",
}


def fmt_pt(v: float, dec: int = 1) -> str:
    return f"{v:,.{dec}f}".replace(",", "X").replace(".", ",").replace("X", ".")


def set_thesis_rc():
    plt.rcParams.update({
        "font.family": "serif",
        "font.size": 11,
        "axes.titlesize": 12.5,
        "axes.titleweight": "bold",
        "axes.labelsize": 11,
        "xtick.labelsize": 10,
        "ytick.labelsize": 10,
        "legend.fontsize": 9.5,
        "figure.dpi": 300,
        "savefig.dpi": 300,
        "savefig.bbox": "tight",
        "axes.grid": True,
        "grid.alpha": 0.28,
        "grid.linestyle": "--",
        "axes.spines.top": False,
        "axes.spines.right": False,
    })


def set_slide_rc():
    plt.rcParams.update({
        "font.family": "sans-serif",
        "font.size": 14,
        "axes.titlesize": 16,
        "axes.titleweight": "bold",
        "axes.labelsize": 14,
        "xtick.labelsize": 13,
        "ytick.labelsize": 13,
        "legend.fontsize": 12.5,
        "figure.dpi": 300,
        "savefig.dpi": 300,
        "savefig.bbox": "tight",
        "axes.grid": True,
        "grid.alpha": 0.25,
        "grid.linestyle": "--",
        "axes.spines.top": False,
        "axes.spines.right": False,
    })


def save_thesis(fig, name: str):
    fig.savefig(FIG_DIR / f"{name}.pdf", format="pdf")
    fig.savefig(FIG_DIR / f"{name}.png", format="png", dpi=300)
    plt.close(fig)
    print(f"[plots] Tese: {name}.pdf / .png")


def save_slide(fig, name: str):
    fig.savefig(SLIDE_DIR / f"{name}.png", format="png", dpi=300)
    plt.close(fig)
    print(f"[plots] Slide: {name}.png")


# ==============================================================================
# Fig 1: CPU Primitivas (KeyGen / Encaps / Decaps + default vs oqsprovider)
# ==============================================================================
def make_fig1(slide: bool = False):
    df = pd.read_csv(PROC_DIR / "summary_microbench.csv")
    df_def = df[df["provider"] == "default"]
    algs = [a for a in GROUP_ORDER if a in df_def["algorithm"].values]
    y = np.arange(len(algs))

    if slide:
        set_slide_rc()
        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.5, 5.2), gridspec_kw={"width_ratios": [1.25, 1.0]})
    else:
        set_thesis_rc()
        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.2, 5.6), gridspec_kw={"width_ratios": [1.25, 1.0]})

    op_colors = {"KeyGen": "#0072B2", "Encaps": "#009E73", "Decaps": "#D55E00"}
    left = np.zeros(len(algs))
    for op in ("KeyGen", "Encaps", "Decaps"):
        sub = df_def[df_def["operation"] == op].set_index("algorithm").reindex(algs)
        vals = sub["median"].values
        ax1.barh(y, vals, left=left, height=0.62, color=op_colors[op], label=op, edgecolor="white", linewidth=0.5)
        left += vals
    ax1.set_yticks(y)
    ax1.set_yticklabels(algs, fontweight="bold" if slide else "normal")
    ax1.invert_yaxis()
    ax1.set_xlabel("Tempo mediano de CPU (µs) — soma das 3 fases")
    ax1.set_title("(a) Decomposição de CPU (OpenSSL default)", pad=26 if slide else 10)
    max_x1 = float(np.max(left))
    ax1.set_xlim(0, max_x1 * 1.24)
    for yi, tot in enumerate(left):
        ax1.text(tot + max_x1 * 0.02, yi, f"{fmt_pt(tot, 1)} µs", va="center", fontsize=10 if not slide else 11.5, fontweight="bold")
    if slide:
        ax1.legend(loc="lower center", bbox_to_anchor=(0.5, 1.005), ncol=3, frameon=True, framealpha=0.94, fontsize=10.5)
    else:
        ax1.legend(loc="upper right", frameon=True, framealpha=0.94)

    # Painel (b): Total default vs oqsprovider (6 grupos PQC/híbridos)
    pqc_algs = [a for a in PQC_6_ORDER if a in df["algorithm"].values]
    yp = np.arange(len(pqc_algs))
    h = 0.36
    def_tot = df[df["provider"] == "default"].groupby("algorithm")["median"].sum().reindex(pqc_algs).values
    oqs_tot = df[df["provider"] == "oqsprovider"].groupby("algorithm")["median"].sum().reindex(pqc_algs).values
    ax2.barh(yp - h / 2, def_tot, height=h, color="#0072B2", label="default (OpenSSL 3.5)")
    ax2.barh(yp + h / 2, oqs_tot, height=h, color="#E69F00", label="oqsprovider (0.11)")
    ax2.set_yticks(yp)
    ax2.set_yticklabels(pqc_algs, fontweight="bold" if slide else "normal")
    ax2.invert_yaxis()
    ax2.set_xlabel("CPU total (µs)" if slide else "CPU total (µs): KeyGen + Encaps + Decaps")
    ax2.set_title("(b) default vs oqsprovider" if slide else "(b) Provedor default vs oqsprovider", pad=26 if slide else 10)
    max_x2 = float(np.nanmax(np.concatenate([def_tot, oqs_tot])))
    ax2.set_xlim(0, max_x2 * 1.30)
    for yi, (vd, vo) in enumerate(zip(def_tot, oqs_tot)):
        ax2.text(vd + max_x2 * 0.02, yi - h / 2, fmt_pt(vd, 1), va="center", fontsize=8.5 if not slide else 10.5)
        ax2.text(vo + max_x2 * 0.02, yi + h / 2, fmt_pt(vo, 1), va="center", fontsize=8.5 if not slide else 10.5)
    if slide:
        ax2.legend(loc="lower center", bbox_to_anchor=(0.5, 1.005), ncol=2, frameon=True, framealpha=0.94, fontsize=9.8)
    else:
        ax2.legend(loc="upper right", frameon=True, framealpha=0.94)

    fig.tight_layout(w_pad=2.8 if slide else 2.4)
    if slide:
        save_slide(fig, "slide_fig1")
    else:
        save_thesis(fig, "fig1_cpu_primitivas")


# ==============================================================================
# Fig 2: Providers Gargalo (default vs oqsprovider no handshake TLS 1.3 veth)
# ==============================================================================
def make_fig2(slide: bool = False):
    df = pd.read_csv(PROC_DIR / "summary_providers.csv")
    algs = [a for a in PQC_6_ORDER if a in df["algorithm"].values]
    y = np.arange(len(algs))
    h = 0.36

    set_slide_rc() if slide else set_thesis_rc()
    fig, ax = plt.subplots(figsize=(10.5, 5.2) if slide else (10.2, 5.0))

    d_sub = df[df["provider"] == "default"].set_index("algorithm").reindex(algs)
    o_sub = df[df["provider"] == "oqsprovider"].set_index("algorithm").reindex(algs)

    ax.barh(y - h / 2, d_sub["median"].values, height=h, color="#0072B2", label="OpenSSL 3.5 (default)")
    ax.barh(y + h / 2, o_sub["median"].values, height=h, color="#D55E00", label="oqsprovider (0.11)")

    max_v = float(np.nanmax(np.concatenate([d_sub["median"].values, o_sub["median"].values])))
    ax.set_xlim(0, max_v * 1.28)
    for yi, alg in enumerate(algs):
        vd = d_sub.loc[alg, "median"]
        vo = o_sub.loc[alg, "median"]
        ax.text(vd + max_v * 0.015, yi - h / 2, f"{fmt_pt(vd, 2)} ms", va="center", fontsize=11 if slide else 9.5, color="#004D80", fontweight="bold")
        ratio = vo / vd if vd > 0 else 1.0
        extra = f" ({fmt_pt(ratio, 1)}×)" if ratio >= 1.5 else ""
        ax.text(vo + max_v * 0.015, yi + h / 2, f"{fmt_pt(vo, 2)} ms{extra}", va="center", fontsize=11 if slide else 9.5, color="#8C2D04", fontweight="bold")

    ax.set_yticks(y)
    ax.set_yticklabels(algs, fontweight="bold" if slide else "normal")
    ax.invert_yaxis()
    ax.set_xlabel("Latência mediana do handshake TLS 1.3 (ms) sobre veth (0 ms RTT, 0% perda)")
    ax.set_title("Sobrecusto do oqsprovider nos híbridos NIST (ECDHE sem otimização nativa)")
    ax.legend(loc="center right", frameon=True, framealpha=0.95)
    fig.tight_layout()
    save_slide(fig, "slide_fig2") if slide else save_thesis(fig, "fig2_providers_gargalo")


# ==============================================================================
# Fig 3: MTU & Segmentacao (ClientHello record bytes across MTU 1500/1420/1280)
# ==============================================================================
def make_fig3(slide: bool = False):
    df = pd.read_csv(PROC_DIR / "summary_mtu_pcap.csv")
    set_slide_rc() if slide else set_thesis_rc()
    fig, (ax1, ax2) = plt.subplots(
        1, 2,
        figsize=(10.5, 5.2) if slide else (13.0, 5.4),
        gridspec_kw={"width_ratios": [1.3, 1.0]},
    )

    # Painel (a): ClientHello record bytes em MTU=1500 (minimal vs web) vs limiares MSS
    d1500 = df[df["suite_tag"] == "kem_mtu1500"]
    algs = [a for a in GROUP_ORDER if a in d1500["algorithm"].values]
    x = np.arange(len(algs))
    w = 0.37
    min_b = d1500[d1500["client_profile"] == "minimal"].set_index("algorithm").reindex(algs)["ch_record_bytes"].values
    web_b = d1500[d1500["client_profile"] == "web"].set_index("algorithm").reindex(algs)["ch_record_bytes"].values

    ax1.bar(x - w / 2, min_b, width=w, color="#56B4E9", label="Perfil minimal")
    ax1.bar(x + w / 2, web_b, width=w, color="#D55E00", label="Perfil web (SNI+ALPN+OCSP)")
    ax1.axhline(1448, color="#111111", linestyle="--", linewidth=1.4, label="MSS MTU 1500 (1.448 B)")
    ax1.axhline(1368, color="#009E73", linestyle=":", linewidth=1.4, label="MSS MTU 1420 (1.368 B)")
    ax1.axhline(1228, color="#CC79A7", linestyle="-.", linewidth=1.4, label="MSS MTU 1280 (1.228 B)")

    short_x = [a.replace("SecP256r1", "P256+").replace("SecP384r1", "P384+").replace("MLKEM", "MLK") for a in algs]
    ax1.set_xticks(x)
    ax1.set_xticklabels(short_x, rotation=32, ha="right", fontsize=10 if slide else 8.8)
    ax1.set_ylabel("Tamanho do registro TLS ClientHello (bytes)")
    ax1.set_title("(a) ClientHello vs limiares de MSS")
    ax1.set_ylim(0, 2650 if slide else 2450)
    ax1.legend(loc="upper left", frameon=True, framealpha=0.94, fontsize=9.2 if slide else 8.2)

    # Painel (b): Segmentos TCP reais no voo 1 do cliente em MTU 1500 / 1420 / 1280
    key_algs = ["X25519", "ML-KEM-768", "X25519MLKEM768", "SecP384r1MLKEM1024"]
    dw = df[df["client_profile"] == "web"]
    mat = np.zeros((len(key_algs), 3), dtype=int)
    mtus = [1500, 1420, 1280]
    for i, alg in enumerate(key_algs):
        for j, m in enumerate(mtus):
            sub = dw[(dw["algorithm"] == alg) & (dw["mtu"] == m) & (dw["suite_tag"].str.startswith("kem_mtu"))]
            if len(sub) > 0:
                mat[i, j] = int(sub["ch_tcp_segments"].iloc[0])

    im = ax2.imshow(mat, cmap="YlOrRd", vmin=1, vmax=3, aspect="auto")
    ax2.set_xticks(np.arange(3))
    ax2.set_xticklabels(["1500\nEthernet", "1420\nVPN", "1280\nIPv6 mín."], fontweight="bold", fontsize=11.5 if slide else 10)
    ax2.set_yticks(np.arange(len(key_algs)))
    ax2.set_yticklabels([a.replace("SecP384r1MLKEM1024", "SecP384r1\nMLKEM1024") for a in key_algs], fontweight="bold" if slide else "normal")
    for i in range(len(key_algs)):
        for j in range(3):
            v = mat[i, j]
            txt = f"{v} seg" if v == 1 else f"{v} segs"
            ax2.text(j, i, txt, ha="center", va="center", fontsize=13 if slide else 11.5, fontweight="bold",
                     color="white" if v >= 2 else "#111111")
    ax2.set_title("(b) Segmentos TCP (perfil web)" if slide else "(b) Segmentos TCP do ClientHello (web)")
    ax2.grid(False)

    fig.tight_layout(w_pad=2.8 if slide else 2.4)
    save_slide(fig, "slide_fig3") if slide else save_thesis(fig, "fig3_mtu_segmentacao")


# ==============================================================================
# Fig 4: Latencia WAN/Degraded + TTFB vs TTLB Amortization
# ==============================================================================
def make_fig4(slide: bool = False):
    dn = pd.read_csv(PROC_DIR / "summary_network.csv")
    dt = pd.read_csv(PROC_DIR / "summary_ttfb_ttlb.csv")
    set_slide_rc() if slide else set_thesis_rc()
    fig, (ax1, ax2) = plt.subplots(
        1, 2,
        figsize=(10.5, 5.2) if slide else (13.2, 5.4),
        gridspec_kw={"width_ratios": [1.15, 1.0]},
    )

    algs = [a for a in GROUP_ORDER if a in dn["algorithm"].values]
    y = np.arange(len(algs))
    h = 0.36
    wan = dn[dn["profile"] == "wan"].set_index("algorithm").reindex(algs)
    deg = dn[dn["profile"] == "degraded"].set_index("algorithm").reindex(algs)

    ax1.barh(y - h / 2, wan["median"].values, height=h, color="#0072B2", label="WAN (60 ms, 0,5%)")
    ax1.barh(y + h / 2, deg["median"].values, height=h, color="#D55E00", label="Degradado (150 ms, 3%)")
    ax1.set_yticks(y)
    ax1.set_yticklabels(algs, fontweight="bold" if slide else "normal")
    ax1.invert_yaxis()
    ax1.set_xlabel("Mediana do handshake (ms)" if slide else "Latência mediana do handshake TLS 1.3 (ms)")
    ax1.set_title("(a) WAN vs Degradado" if slide else "(a) Mediana em WAN vs Degradado", pad=26)
    max_x = float(np.nanmax(deg["median"].values))
    ax1.set_xlim(0, max_x * 1.25)
    for yi in range(len(algs)):
        vw = wan["median"].iloc[yi]
        vd = deg["median"].iloc[yi]
        ax1.text(vw + max_x * 0.015, yi - h / 2, fmt_pt(vw, 1), va="center", fontsize=8.5 if not slide else 10)
        ax1.text(vd + max_x * 0.015, yi + h / 2, fmt_pt(vd, 1), va="center", fontsize=8.5 if not slide else 10)
    ax1.legend(loc="lower center", bbox_to_anchor=(0.5, 1.005), ncol=2, frameon=True, framealpha=0.95, fontsize=9.5 if slide else 9.0)

    # Painel (b): Overhead relativo (%) do TTLB vs X25519 em wan (0 B / 10 KB / 100 KB)
    sub_w = dt[dt["profile"] == "wan"]
    payloads = [0, 10240, 102400]
    px = np.arange(len(payloads))
    line_algs = [
        ("P-384", "#56B4E9", "s"),
        ("ML-KEM-768", "#009E73", "D"),
        ("X25519MLKEM768", "#D55E00", "o"),
    ]
    # Offsets verticais fixos para impedir qualquer sobreposicao de rotulos
    offsets = {
        "P-384": [0.22, -0.34, 0.72],
        "ML-KEM-768": [-0.30, 0.56, -0.36],
        "X25519MLKEM768": [-0.28, 0.24, 0.34],
    }
    for alg, col, mk in line_algs:
        vals = []
        for pb in payloads:
            row = sub_w[(sub_w["algorithm"] == alg) & (sub_w["payload_bytes"] == pb)]
            vals.append(float(row["ttlb_overhead_vs_x25519_pct"].iloc[0]) if len(row) else 0.0)
        ax2.plot(px, vals, marker=mk, linewidth=2.4, markersize=8, color=col, label=alg)
        for idx_p, (xi, yi_v) in enumerate(zip(px, vals)):
            dy = offsets[alg][idx_p]
            ax2.text(xi, yi_v + dy, f"{fmt_pt(yi_v, 2)}%", ha="center", va="center",
                     fontsize=9.2 if not slide else 10.5, color=col, fontweight="bold")
    ax2.axhline(0.0, color="#333333", linestyle="--", linewidth=1.0)
    ax2.set_xticks(px)
    ax2.set_xticklabels(["0 B\n(TTFB puro)", "10 KB\n(API JSON)", "100 KB\n(Página web)"], fontweight="bold", fontsize=11 if slide else 10)
    ax2.set_ylabel("Overhead TTLB vs X25519 (%)")
    ax2.set_title("(b) TTFB vs TTLB (WAN 60 ms)" if slide else "(b) Amortização TTFB vs TTLB (WAN 60 ms)", pad=26)
    ax2.set_ylim(-1.0, 2.3)
    ax2.legend(loc="lower center", bbox_to_anchor=(0.5, 1.005), ncol=3, frameon=True, framealpha=0.95, fontsize=9.0 if slide else 8.8)

    fig.tight_layout(w_pad=3.0 if slide else 2.6)
    save_slide(fig, "slide_fig4") if slide else save_thesis(fig, "fig4_latencia_ttlb")


# ==============================================================================
# Fig 5: Perda Uplink Assimetrica (Wilson 95% CI, N=1000) + ECDF Degradado
# ==============================================================================
def make_fig5(slide: bool = False):
    dl = pd.read_csv(PROC_DIR / "summary_loss_asymmetric.csv")
    dn_raw = pd.read_csv(RAW_DIR / "network_profiles.csv")
    dn_raw = dn_raw[(dn_raw["profile"] == "degraded") & (dn_raw["status"] == 0)]

    set_slide_rc() if slide else set_thesis_rc()
    fig, (ax1, ax2) = plt.subplots(
        1, 2,
        figsize=(10.5, 5.2) if slide else (13.2, 5.4),
        gridspec_kw={"width_ratios": [1.05, 1.0]},
    )

    series = [
        ("X25519", "web", "X25519 web (1 seg)", "#0072B2", "o", "-"),
        ("X25519MLKEM768", "minimal", "X25519MLKEM768 minimal (1 seg)", "#009E73", "s", "--"),
        ("X25519MLKEM768", "web", "X25519MLKEM768 web (2 segs)", "#D55E00", "D", "-"),
        ("SecP384r1MLKEM1024", "web", "SecP384r1MLKEM1024 web (2 segs)", "#8C2D04", "^", "-"),
    ]
    for alg, cp, lbl, col, mk, ls in series:
        sub = dl[(dl["algorithm"] == alg) & (dl["client_profile"] == cp)].sort_values("up_loss_pct")
        if sub.empty:
            continue
        xs = sub["up_loss_pct"].values
        ys = sub["retrans_rate_pct"].values
        el = np.maximum(0, ys - sub["retrans_ci95_low_pct"].values)
        eh = np.maximum(0, sub["retrans_ci95_high_pct"].values - ys)
        ax1.errorbar(xs, ys, yerr=[el, eh], marker=mk, linestyle=ls, linewidth=2.1,
                     markersize=7, capsize=3.5, color=col, label=lbl)

    ax1.set_xticks([0, 1, 2, 5])
    ax1.set_xlabel("Perda uplink (%) — down 0%" if slide else "Perda unidirecional no uplink (%) — downlink = 0%")
    ax1.set_ylabel("Handshakes com retransmissão TCP (%)")
    ax1.set_title("(a) Retransmissões uplink (Wilson 95%)" if slide else "(a) Retransmissões no uplink (IC 95% Wilson)")
    ax1.legend(loc="upper left", frameon=True, framealpha=0.92, fontsize=9.0 if slide else 8.4)

    # Painel (b): ECDF completa do perfil degraded (sem corte de cauda)
    ecdf_algs = [
        ("X25519", "#0072B2", "-"),
        ("ML-KEM-768", "#009E73", "--"),
        ("X25519MLKEM768", "#D55E00", "-"),
        ("SecP384r1MLKEM1024", "#8C2D04", ":"),
    ]
    for alg, col, ls in ecdf_algs:
        vals = np.sort(dn_raw[dn_raw["algorithm"] == alg]["tls_handshake_ms"].values)
        if len(vals) == 0:
            continue
        ys = np.arange(1, len(vals) + 1) / len(vals)
        ax2.step(vals, ys, where="post", color=col, linestyle=ls, linewidth=2.1, label=alg)
    ax2.set_xlabel("Latência TLS 1.3 (ms) — Degradado" if slide else "Latência do handshake TLS 1.3 (ms) — perfil Degradado")
    ax2.set_ylabel("Probabilidade acumulada (ECDF)")
    ax2.set_title("(b) ECDF Degradado (150 ms, 3%)" if slide else "(b) ECDF completa (150 ms RTT, 3% perda)")
    ax2.set_ylim(0, 1.03)
    ax2.legend(loc="lower right", frameon=True, framealpha=0.92, fontsize=10.5 if slide else 9.5)

    fig.tight_layout(w_pad=3.0 if slide else 2.4)
    save_slide(fig, "slide_fig5") if slide else save_thesis(fig, "fig5_perda_uplink_cauda")


# ==============================================================================
# Fig 6: Vazao Concorrente (C=1 vs C=8 sobre veth)
# ==============================================================================
def make_fig6(slide: bool = False):
    df = pd.read_csv(PROC_DIR / "summary_throughput.csv")
    algs = [a for a in GROUP_ORDER if a in df["algorithm"].values]
    y = np.arange(len(algs))
    h = 0.37

    set_slide_rc() if slide else set_thesis_rc()
    fig, ax = plt.subplots(figsize=(10.5, 5.2) if slide else (10.6, 5.2))

    c1 = df[df["concurrency"] == 1].set_index("algorithm").reindex(algs)
    c8 = df[df["concurrency"] == 8].set_index("algorithm").reindex(algs)

    ax.barh(y - h / 2, c1["median"].values, height=h, color="#56B4E9", label="C=1 (1 srv / 1 cli)")
    ax.barh(y + h / 2, c8["median"].values, height=h, color="#0072B2", label="C=8 (8 srv / 8 cli, CPUs disjuntas)")
    max_v = float(np.nanmax(c8["median"].values))
    ax.set_xlim(0, max_v * 1.24)
    for yi in range(len(algs)):
        v1 = c1["median"].iloc[yi]
        v8 = c8["median"].iloc[yi]
        ax.text(v1 + max_v * 0.012, yi - h / 2, fmt_pt(v1, 0), va="center", fontsize=8.8 if not slide else 10.5)
        ax.text(v8 + max_v * 0.012, yi + h / 2, f"{fmt_pt(v8, 0)} hs/s", va="center", fontsize=8.8 if not slide else 10.5, fontweight="bold")

    ax.set_yticks(y)
    ax.set_yticklabels(algs, fontweight="bold" if slide else "normal")
    ax.invert_yaxis()
    ax.set_xlabel("Vazão sustentada mediana (handshakes/s)")
    ax.set_title("Vazão TLS 1.3 sustentada sobre veth (ECDSA-P256 chain, perfil web)")
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.17), ncol=2, frameon=True, framealpha=0.95)
    fig.tight_layout()
    save_slide(fig, "slide_fig6") if slide else save_thesis(fig, "fig6_vazao_concorrente")


# ==============================================================================
# Fig 7: Showstopper 2027 — Cadeias ML-DSA & Cliff IW10 vs IW20!
# ==============================================================================
def make_fig7(slide: bool = False):
    dp = pd.read_csv(PROC_DIR / "summary_mtu_pcap.csv")
    da = pd.read_csv(PROC_DIR / "summary_auth_chains_iw.csv")

    set_slide_rc() if slide else set_thesis_rc()
    fig, (ax1, ax2) = plt.subplots(
        1, 2,
        figsize=(10.5, 5.2) if slide else (13.4, 5.5),
        gridspec_kw={"width_ratios": [1.05, 1.1]},
    )

    # Painel (a): Voo TLS do servidor (bytes) vs linha IW10 = 14.480 B
    order_a = [
        ("ECDSA-P256-chain", "ECDSA\nP-256\n(cad.)" if slide else "ECDSA-P256\n(cadeia)", "#0072B2"),
        ("ECDSA-P384-chain", "ECDSA\nP-384\n(cad.)" if slide else "ECDSA-P384\n(cadeia)", "#56B4E9"),
        ("ML-DSA-44-leaf", "ML-DSA\n44\n(folha)" if slide else "ML-DSA-44\n(folha)", "#45C49B"),
        ("ML-DSA-44-chain", "ML-DSA\n44\n(cad.)" if slide else "ML-DSA-44\n(cadeia)", "#009E73"),
        ("ML-DSA-65-leaf", "ML-DSA\n65\n(folha)" if slide else "ML-DSA-65\n(folha)", "#E69F00"),
        ("ML-DSA-65-chain", "ML-DSA\n65\n(cad.)" if slide else "ML-DSA-65\n(cadeia)", "#D55E00"),
    ]
    sub_iw10 = dp[dp["suite_tag"] == "auth_iw10"].set_index("auth_label")
    xa = np.arange(len(order_a))
    vals_a = [int(sub_iw10.loc[k, "srv_tls_bytes"]) for k, _, _ in order_a]
    cols_a = [c for _, _, c in order_a]

    bars = ax1.bar(xa, vals_a, width=0.62, color=cols_a, edgecolor="white", linewidth=0.6)
    ax1.axhline(14480, color="#B2182B", linestyle="--", linewidth=2.2, label="Limite IW10 (14.480 B)")
    ax1.set_xticks(xa)
    ax1.set_xticklabels([l for _, l, _ in order_a], fontsize=9.8 if slide else 8.8, fontweight="bold" if slide else "normal")
    ax1.set_ylabel("Voo TLS inicial do servidor (bytes)")
    ax1.set_title("(a) Voo TLS vs IW10" if slide else "(a) Tamanho do voo TLS vs IW10")
    ax1.set_ylim(0, max(vals_a) * 1.22)
    for bar, v in zip(bars, vals_a):
        ax1.text(bar.get_x() + bar.get_width() / 2, v + 320, f"{v:,}".replace(",", "."),
                 ha="center", va="bottom", fontsize=9.2 if not slide else 10.2, fontweight="bold",
                 color="#B2182B" if v > 14480 else "#222222")
    ax1.legend(loc="upper left", frameon=True, framealpha=0.94, fontsize=10.5 if slide else 9.5)

    # Painel (b): Latencia em wan_clean (60 ms, 0% perda) sob IW10 vs IW20
    sub_wc = da[da["profile"] == "wan_clean"]
    order_b = [k for k, _, _ in order_a]
    xb = np.arange(len(order_b))
    w = 0.37
    iw10_v = [float(sub_wc[(sub_wc["cert_config"] == k) & (sub_wc["initcwnd"] == 10)]["median"].iloc[0]) for k in order_b]
    iw20_v = [float(sub_wc[(sub_wc["cert_config"] == k) & (sub_wc["initcwnd"] == 20)]["median"].iloc[0]) for k in order_b]

    ax2.bar(xb - w / 2, iw10_v, width=w, color="#D55E00", label="IW10 (padrão Linux)")
    ax2.bar(xb + w / 2, iw20_v, width=w, color="#0072B2", label="IW20 (RFC 6928+)")
    ax2.set_xticks(xb)
    ax2.set_xticklabels([l for _, l, _ in order_a], fontsize=9.8 if slide else 8.8, fontweight="bold" if slide else "normal")
    ax2.set_ylabel("Latência mediana (ms)" if slide else "Latência mediana do handshake (ms)")
    ax2.set_title("(b) wan_clean: IW10 vs IW20" if slide else "(b) Salto 1-RTT → 2-RTT em wan_clean (60 ms, 0%)")
    max_b = max(max(iw10_v), max(iw20_v))
    ax2.set_ylim(0, max_b * 1.24)
    for xi, (v10, v20) in enumerate(zip(iw10_v, iw20_v)):
        ax2.text(xi - w / 2, v10 + max_b * 0.018, fmt_pt(v10, 0), ha="center", va="bottom",
                 fontsize=8.8 if not slide else 10, fontweight="bold", color="#8C2D04" if v10 > 90 else "#333333")
        ax2.text(xi + w / 2, v20 + max_b * 0.018, fmt_pt(v20, 0), ha="center", va="bottom",
                 fontsize=8.8 if not slide else 10, color="#004D80")
    ax2.legend(loc="upper left", frameon=True, framealpha=0.94, fontsize=10.5 if slide else 9.5)

    fig.tight_layout(w_pad=3.0 if slide else 2.4)
    save_slide(fig, "slide_fig7") if slide else save_thesis(fig, "fig7_cadeias_mldsa_iw10")


def main():
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    SLIDE_DIR.mkdir(parents=True, exist_ok=True)
    for fn in (make_fig1, make_fig2, make_fig3, make_fig4, make_fig5, make_fig6, make_fig7):
        fn(slide=False)
        fn(slide=True)
    print(f"[plots] Todas as 7 figuras de tese e 7 figuras de slide geradas em {FIG_DIR}.")


if __name__ == "__main__":
    main()
