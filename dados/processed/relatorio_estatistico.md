# Relatorio Estatistico Consolidado — TLS 1.3 + ML-KEM

- Total de registros validos processados: **104.719**
- Reamostragens bootstrap (BCa/percentile): **4000**
- Testes de normalidade (Shapiro-Wilk) auditados: **32** celulas
- Comparacoes de hipoteses (Kruskal-Wallis + Mann-Whitney Holm + HL + Cliff/A12): **114**

## Poder Estatistico a Priori (Suite 6: Perda Uplink, N = 1.000/celula)

| Cenario teorico (1 seg vs 2 segs) | p (1 seg) | p (2 segs) | Diferenca (p.p.) | Poder (alpha=0,05) |
| :--- | ---: | ---: | ---: | ---: |
| `uplink_1pct_1seg_vs_2seg` | 1.00% | 1.99% | +0.99 | 44.6% |
| `uplink_2pct_1seg_vs_2seg` | 2.00% | 3.96% | +1.96 | 73.2% |
| `uplink_5pct_1seg_vs_2seg` | 5.00% | 9.75% | +4.75 | 98.3% |

## Destaques de Retransmissao (Newcombe-Wilson 95% CI, Suite 6)

| Perda Uplink | 2 segs vs 1 seg | Taxa 2 segs | Taxa 1 seg | Diff (IC 95% Newcombe) | p (Fisher) |
| ---: | :--- | ---: | ---: | ---: | ---: |
| 0.0% | `X25519MLKEM768(web)` vs `X25519(web)` | 0.00% | 0.00% | +0.00 p.p. [-0.38, +0.38] | 1.000e+00 |
| 0.0% | `X25519MLKEM768(web)` vs `X25519MLKEM768(minimal)` | 0.00% | 0.00% | +0.00 p.p. [-0.38, +0.38] | 1.000e+00 |
| 0.0% | `SecP384r1MLKEM1024(web)` vs `X25519(web)` | 0.00% | 0.00% | +0.00 p.p. [-0.38, +0.38] | 1.000e+00 |
| 1.0% | `X25519MLKEM768(web)` vs `X25519(web)` | 2.30% | 3.10% | -0.80 p.p. [-2.28, +0.65] | 3.343e-01 |
| 1.0% | `X25519MLKEM768(web)` vs `X25519MLKEM768(minimal)` | 2.30% | 2.80% | -0.50 p.p. [-1.94, +0.92] | 5.709e-01 |
| 1.0% | `SecP384r1MLKEM1024(web)` vs `X25519(web)` | 3.60% | 3.10% | +0.50 p.p. [-1.11, +2.12] | 6.195e-01 |
| 2.0% | `X25519MLKEM768(web)` vs `X25519(web)` | 5.60% | 6.40% | -0.80 p.p. [-2.91, +1.30] | 5.100e-01 |
| 2.0% | `X25519MLKEM768(web)` vs `X25519MLKEM768(minimal)` | 5.60% | 5.80% | -0.20 p.p. [-2.26, +1.85] | 9.232e-01 |
| 2.0% | `SecP384r1MLKEM1024(web)` vs `X25519(web)` | 4.80% | 6.40% | -1.60 p.p. [-3.65, +0.43] | 1.443e-01 |
| 5.0% | `X25519MLKEM768(web)` vs `X25519(web)` | 12.50% | 14.80% | -2.30 p.p. [-5.32, +0.71] | 1.518e-01 |
| 5.0% | `X25519MLKEM768(web)` vs `X25519MLKEM768(minimal)` | 12.50% | 14.00% | -1.50 p.p. [-4.48, +1.48] | 3.558e-01 |
| 5.0% | `SecP384r1MLKEM1024(web)` vs `X25519(web)` | 15.30% | 14.80% | +0.50 p.p. [-2.64, +3.64] | 8.025e-01 |

## Cliff IW10 vs IW20 em `wan_clean` (60 ms, 0% perda, Suite 8)

| Configuracao Cert | IW | Bytes RX | Mediana (ms) | P95 (ms) | Retrans (%) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `ECDSA-P256-chain` | 10 | 2798 | 62.28 | 62.79 | 0.00% |
| `ECDSA-P256-chain` | 20 | 2798 | 62.24 | 62.64 | 0.00% |
| `ECDSA-P384-chain` | 10 | 2954 | 63.42 | 64.52 | 0.00% |
| `ECDSA-P384-chain` | 20 | 2954 | 63.45 | 64.45 | 0.00% |
| `ML-DSA-44-chain` | 10 | 12337 | 63.29 | 63.82 | 0.00% |
| `ML-DSA-44-chain` | 20 | 12337 | 63.26 | 63.81 | 0.00% |
| `ML-DSA-44-leaf` | 10 | 8123 | 62.78 | 63.84 | 0.00% |
| `ML-DSA-44-leaf` | 20 | 8123 | 62.81 | 63.80 | 0.00% |
| `ML-DSA-65-chain` | 10 | 16284 | 122.50 | 122.87 | 0.00% |
| `ML-DSA-65-chain` | 20 | 16284 | 64.00 | 64.53 | 0.00% |
| `ML-DSA-65-leaf` | 10 | 10541 | 63.37 | 65.13 | 0.00% |
| `ML-DSA-65-leaf` | 20 | 10541 | 63.24 | 64.68 | 0.00% |
