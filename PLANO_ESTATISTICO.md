# Plano Estatístico e Protocolo Experimental (v2.0)

**Projeto de TCC (BCC/UFPR):** Avaliação Comparativa de Desempenho do Handshake TLS 1.3 com ML-KEM: Criptografia Pós-Quântica versus Clássica e Híbrida  
**Autor:** Daniel C. de Lins Neto | **Orientador:** Prof. Dr. Luiz Carlos Pessoa Albini

## 1. Desenho Experimental e Controle de Viés

Todas as 8 suítes utilizam **blocos aleatorizados intercalados (`R = 5`, semente `20261222`)**, com identificador `block_id` gravado em cada linha CSV. Isso evita que variações térmicas ou de escalonamento da CPU favoreçam ou prejudiquem grupos específicos.

Nas suítes de rede com atraso/perda (`network_profiles`, `ttfb_ttlb`, `loss_asymmetric`, `auth_chains_iw`), cada bloco `b ∈ {1..5}` opera em um par isolado `ip netns + veth` com sua própria fila `tc/netem`, enquanto os algoritmos/configurações concorrentes dentro do mesmo bloco rodam sequencialmente em ordem embaralhada.

## 2. Fatores Controlados e Invariantes

- **Grupos de troca de chaves (9 padronizados):**
  - Clássicos: `X25519` (I), `P-256` (I), `P-384` (III);
  - PQC puros (FIPS 203): `ML-KEM-512` (I), `ML-KEM-768` (III), `ML-KEM-1024` (V);
  - Híbridos: `X25519MLKEM768` (III), `SecP256r1MLKEM768` (III), `SecP384r1MLKEM1024` (V).
- **Provedores:** `default` (OpenSSL 3.5.5) vs `oqsprovider` (`liboqs 0.15.0` com `AVX2`/`BMI2`/`ADX`).
- **PKI de 3 níveis:** `Root CA -> Intermediate CA -> Server Leaf` para `ECDSA-P256`, `ECDSA-P384`, `ML-DSA-44` e `ML-DSA-65`.
- **Perfis de cliente:** `minimal` (sem extensões extras) e `web` (`SNI`, `ALPN`, `OCSP`, `supported_groups`).
- **Invariantes TLS/TCP:** TLS 1.3 estrito sem tickets nem retomada de sessão, `TCP_NODELAY = 1`, `TSO/GSO/GRO/LRO = off`, `net.ipv4.tcp_no_metrics_save = 1`, flush de `ip tcp_metrics` antes de cada cenário.

## 3. Matriz das 8 Suítes (`--mode full`)

| Suíte | Escopo | Amostra (`N`) | Objetivo principal |
| :--- | :--- | :--- | :--- |
| 1. `microbench` | 9 grupos × 2 providers × 3 ops | `R=5 × 200 = 1.000`/op (54.000 linhas) | Decomposição de CPU e ciclos (`__rdtscp`) |
| 2. `providers` | 6 grupos PQC/híbridos × 2 providers (`veth`, 0 ms) | `N=500` rápidos; `N=150` híbridos NIST `oqs` | Gargalo de integração no `oqsprovider` |
| 3. `network_profiles` | 9 grupos × 4 perfis (`datacenter`, `regional`, `wan`, `degraded`) | `N=500` (dc/reg/wan); `N=350` (degraded) | Latência e amortização sob condições realistas |
| 4. `ttfb_ttlb` | 4 grupos × `wan`/`degraded` × `0 B`/`10 KB`/`100 KB` | `N=200`/célula | Amortização do overhead de handshake no TTLB |
| 5. `mtu_pcap` | 18 (`MTU 1500`) + 8 (`MTU 1420/1280`) + 8 (`auth` `IW10`/`IW20`) | 34 PCAPs Ethernet | Segmentação TCP e prova de pausa `IW10` |
| 6. `loss_asymmetric` | Perda exclusiva no uplink `{0, 1, 2, 5}%`, RTT=50 ms | `N=1.000`/célula (16.000 handshakes) | Impacto de 1 vs 2 segmentos com poder estatístico alto |
| 7. `throughput` | 9 grupos, `C=1` e `C=8` com `taskset` disjunto | `C=1`: 5×5 s; `C=8`: 10×5 s | Escalabilidade sustentada em handshakes/s |
| 8. `auth_chains_iw` | `X25519MLKEM768` + 6 configs cert × `IW10`/`IW20` | `N=250` (dc/`wan_clean`); `N=150` (degraded) | Salto 1-RTT para 2-RTT de cadeias `ML-DSA-65` |

## 4. Métodos Estatísticos (`scripts/analyze_results.py`)

1. **Normalidade:** Shapiro-Wilk, assimetria e curtose em excesso (`normality_audit.csv`).
2. **Poder a priori / MDE:** cálculo bicaudal para duas proporções independentes na suíte `loss_asymmetric` (`N=1.000`, `α=0,05`, poder `0,80`), salvo em `power_analysis.json`.
3. **Descritiva e cauda:** média, DP, CV%, mediana (`P50`), IIQ, `P90`, `P95` e `P99` com IC 95% via `scipy.stats.bootstrap(..., method='BCa')` (fallback gracioso para `percentile`).
4. **Comparações pareadas:** teste global **Kruskal-Wallis**, comparações **Mann-Whitney U** com ajuste **Holm-Bonferroni**, deslocamento de mediana de **Hodges-Lehmann** (IC 95% bootstrap BCa), **Delta de Cliff (`δ`)** e **Vargha-Delaney (`A12`)**. Limiares de Vargha & Delaney (2000): `A12 = 0,56 / 0,64 / 0,71` (equivalentes a `|δ| = 0,11 / 0,28 / 0,43`).
5. **Retransmissões:** IC 95% de **Wilson** por célula, IC 95% de **Newcombe-Wilson** para diferenças de proporções (`p2 - p1`), teste **Qui-quadrado** e teste **Exato de Fisher**.
6. **Política de cauda:** sem descarte de *outliers*. Eventos TLP/RTO fazem parte do comportamento TCP medido; apenas conexões com `status != 0` são excluídas da distribuição de latência e contabilizadas separadamente.
