# tls13-mlkem-lab

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![OpenSSL 3.5.5](https://img.shields.io/badge/OpenSSL-3.5.5-green.svg)](https://www.openssl.org/)
[![liboqs 0.15.0](https://img.shields.io/badge/liboqs-0.15.0%20(AVX2)-orange.svg)](https://github.com/open-quantum-safe/liboqs)
[![oqs-provider 0.11.0](https://img.shields.io/badge/oqs--provider-0.11.0-orange.svg)](https://github.com/open-quantum-safe/oqs-provider)
[![Docker Reproducible](https://img.shields.io/badge/Reprodutibilidade-Docker%20Autocontido-2496ED.svg)](docker/Dockerfile)

Laboratório experimental reprodutível em Docker para avaliação de desempenho do handshake **TLS 1.3 (RFC 8446)** com **ML-KEM (FIPS 203)**, esquemas híbridos pós-quânticos (**RFC 9954 / RFC 10024**) e cadeias completas de certificados **ML-DSA (FIPS 204)**.

> **Avaliação Comparativa de Desempenho do Handshake TLS 1.3 com ML-KEM: Criptografia Pós-Quântica versus Clássica e Híbrida**  
> **Autor:** Daniel C. de Lins Neto | **Orientador:** Prof. Dr. Luiz Carlos Pessoa Albini  
> **Instituição:** Bacharelado em Ciência da Computação (DInf), Universidade Federal do Paraná (UFPR), 2026-2027

---

## Sumário

1. [O que é este repositório](#1-o-que-é-este-repositório)
2. [Matriz de Algoritmos e as 8 Suítes](#2-matriz-de-algoritmos-e-as-8-suítes)
3. [Mapa de Diretórios](#3-mapa-de-diretórios)
4. [Pré-requisitos](#4-pré-requisitos)
5. [Como rodar (Passo a Passo)](#5-como-rodar-passo-a-passo)
6. [Principais Resultados e Galeria de Figuras](#6-principais-resultados-e-galeria-de-figuras)
7. [Ambiente de Referência](#7-ambiente-de-referência)
8. [Documentação Adicional e Citação](#8-documentação-adicional-e-citação)

---

## 1. O que é este repositório

Este repositório reúne todo o *testbed* containerizado, coletores em **C11**, scripts de emulação de rede, pipeline estatístico não paramétrico e conjunto de dados do TCC (**104.719 registros válidos**, **34 capturas Ethernet PCAP**, **0 falhas** e **14 figuras** vetoriais/PNG).

### Diferenciais metodológicos (v2.0)

- **Topologia isolada (`veth` + `ip netns`):** pares Ethernet virtuais conectam `ns_client` (`10.200.1.1/24`) e `ns_server` (`10.200.1.2/24`), com offloads `TSO/GSO/GRO/LRO` desativados, `net.ipv4.tcp_no_metrics_save=1` e `ip tcp_metrics flush all` entre cenários.
- **Emulação direcional (`tc/netem`):** atraso, jitter, perda e taxa aplicados separadamente no uplink (`veth_c`) e no downlink (`veth_s`), além de controle explícito de `MTU` (`1500`, `1420`, `1280`) e `initcwnd` (`10`, `20`).
- **Coexistência real `default` vs. `oqs-provider`:** [`docker/patch_oqsprovider.py`](docker/patch_oqsprovider.py) elimina conflitos de OID e atribui pontos de código TLS exclusivos para evitar *fallback* silencioso.
- **PKI de três níveis:** cadeias `Root CA -> Intermediate CA -> Server Leaf` para `ECDSA-P256`, `ECDSA-P384`, `ML-DSA-44` e `ML-DSA-65`, carregadas via `SSL_CTX_use_certificate_chain_file`.
- **Instrumentação rigorosa em C11:** TLS 1.3 estrito sem retomada nem tickets, separação entre `connect()` TCP e `SSL_connect()`, medição de `TTFB` e `TTLB`, `TCP_INFO` do kernel e telemetria pós-handshake de 16 bytes.
- **Delineamento estatístico:** `R = 5` blocos aleatorizados intercalados (semente `20261222`) com `block_id` em cada linha, Shapiro-Wilk, poder a priori/MDE, Kruskal-Wallis, Mann-Whitney com ajuste Holm-Bonferroni, deslocamento de Hodges-Lehmann (BCa), Delta de Cliff, Vargha-Delaney `A12`, IC 95% de Wilson e Newcombe-Wilson, Qui-quadrado e Exato de Fisher.

---

## 2. Matriz de Algoritmos e as 8 Suítes

### 2.1. Os 9 Grupos Padronizados

| Categoria | Grupo Canônico | Nível NIST | Identificador TLS (`default` / `oqs`) | `pk` (B) | `ct` (B) |
| :--- | :--- | :---: | :--- | ---: | ---: |
| Clássico | `X25519` | I | `X25519` / `x25519` | 32 | 32 |
| Clássico | `P-256` | I | `secp256r1` / `secp256r1` | 65 | 65 |
| Clássico | `P-384` | III | `secp384r1` / `secp384r1` | 97 | 97 |
| PQC Puro | `ML-KEM-512` | I | `MLKEM512` / `oqs_mlkem512` | 800 | 768 |
| PQC Puro | `ML-KEM-768` | III | `MLKEM768` / `oqs_mlkem768` | 1.184 | 1.088 |
| PQC Puro | `ML-KEM-1024` | V | `MLKEM1024` / `oqs_mlkem1024` | 1.568 | 1.568 |
| Híbrido | `X25519MLKEM768` | III | `X25519MLKEM768` / `x25519_mlkem768` | 1.216 | 1.120 |
| Híbrido | `SecP256r1MLKEM768` | III | `SecP256r1MLKEM768` / `p256_mlkem768` | 1.249 | 1.153 |
| Híbrido | `SecP384r1MLKEM1024` | V | `SecP384r1MLKEM1024` / `p384_mlkem1024` | 1.665 | 1.665 |

### 2.2. As 8 Suítes Experimentais

| Suíte | Escopo | Amostra (`--mode full`) | Pergunta respondida |
| :--- | :--- | :--- | :--- |
| 1. `microbench` | 9 grupos × 2 provedores × 3 operações | 54.000 linhas (`1.000`/op) | Qual o custo isolado de CPU de KeyGen, Encaps e Decaps? |
| 2. `providers` | 6 grupos PQC/híbridos (`default` vs `oqsprovider`) | 5.300 handshakes | Qual o impacto de usar `oqsprovider` em vez do suporte nativo do OpenSSL 3.5? |
| 3. `network_profiles` | 9 grupos × `datacenter`, `regional`, `wan`, `degraded` | 16.650 handshakes | Quanto do custo criptográfico sobrevive sob RTT, jitter e perda realistas? |
| 4. `ttfb_ttlb` | 4 grupos × `wan`/`degraded` × `0 B`, `10 KB`, `100 KB` | 4.800 handshakes | Como o overhead do handshake é amortizado em APIs e páginas web? |
| 5. `mtu_pcap` | `MTU 1500/1420/1280` e cadeias `IW10`/`IW20` | 34 PCAPs Ethernet | Quando o `ClientHello` quebra em 2 segmentos e quando o servidor pausa por `IW10`? |
| 6. `loss_asymmetric` | Perda exclusiva no uplink (`0`, `1`, `2`, `5%`), RTT=50 ms | 16.000 handshakes (`1.000`/célula) | O segundo segmento TCP no uplink aumenta retransmissões de forma detectável? |
| 7. `throughput` | 9 grupos, `C=1` (5×5 s) e `C=8` (10×5 s), CPUs disjuntas | 135 janelas | Qual a vazão sustentada de handshakes/s em servidor single e multi-thread? |
| 8. `auth_chains_iw` | `X25519MLKEM768` + 6 configs cert × `IW10`/`IW20` | 7.800 handshakes | Quando uma cadeia `ML-DSA-65` cruza o limite de `IW10` e paga 1 RTT extra sem perda? |

---

## 3. Mapa de Diretórios

```text
tls13-mlkem-lab/
  docker/                 # Dockerfile, entrypoint.sh, openssl-oqs.cnf e patch_oqsprovider.py
  src/                    # Coletores C11 (common.h, kem_microbench.c, tls_server.c, tls_client.c)
  scripts/                # gen_certs.sh, netns_setup.sh, netem_ctl.sh, dissect_pcap.py,
                          # run_experiments.py, analyze_results.py e generate_plots.py
  certs/                  # Cadeias PKI de 3 níveis e cert_sizes.json
  dados/raw/              # CSVs brutos e 34 capturas PCAP Ethernet
  dados/processed/        # Resumos CSV, ambiente_execucao.json, power_analysis.json,
                          # relatorio_estatistico.md e figuras/ (+ slides/)
  docs/ARQUITETURA.md     # Documentação técnica detalhada e dicionário de colunas CSV
  PLANO_ESTATISTICO.md    # Protocolo experimental e métodos estatísticos
  CITATION.cff            # Metadados de citação acadêmica
```

---

## 4. Pré-requisitos

- **Docker** com suporte a `--privileged` (necessário para `ip netns`, pares `veth`, `ethtool` e `tc/netem` em kernel Linux 6.x).
- **Make** (opcional; todos os comandos também podem ser executados diretamente com `docker run`).
- Em Windows, recomenda-se **Docker Desktop** com backend **WSL2**.

---

## 5. Como rodar (Passo a Passo)

```bash
# 1. Construir a imagem (OpenSSL 3.5.5, liboqs 0.15.0, oqs-provider 0.11.0)
make docker-build

# 2. Executar o piloto rápido das 8 suítes + análise + 14 figuras
make docker-pilot

# 3. Executar a campanha completa (cerca de 52 min em CPU 16 threads)
make docker-full

# 4. Reprocessar estatísticas ou regerar gráficos sobre dados/raw/
make analyze BOOT=4000
make plots
```

---

## 6. Principais Resultados e Galeria de Figuras

### Resumo dos achados (`104.719` registros válidos)

- **CPU (`microbench`):** `ML-KEM-768` (`121,3 µs` totais no `default`) e `X25519MLKEM768` (`281,6 µs`) superam com folga o `P-384` (`971,3 µs`). No `oqsprovider`, os `ML-KEM` puros ficam cerca de 2× mais rápidos via AVX2, mas os híbridos NIST disparam para `7.697,3 µs` (`SecP256r1MLKEM768`) e `10.006,0 µs` (`SecP384r1MLKEM1024`).
- **Provedores (`providers`, `veth` 0 ms):** `SecP256r1MLKEM768` sobe de `1,53 ms` (`default`) para `17,56 ms` (`oqsprovider`, `11,5×`), e `SecP384r1MLKEM1024` sobe de `2,55 ms` para `18,91 ms` (`7,4×`).
- **Segmentação (`mtu_pcap`):** no perfil `web` (`SNI`, `ALPN`, `OCSP`), `ML-KEM-768` (`1.443 B`) cabe em `1 seg` com `MTU 1500` (payload útil `1.448 B`), mas quebra em `2 segs` sob `MTU 1420` (VPN) e `MTU 1280` (IPv6 mínimo). `X25519MLKEM768` (`1.475 B`) e `SecP256r1MLKEM768` (`1.508 B`) enviam `2 segs` já em `MTU 1500`.
- **Latência e TTFB/TTLB:** em `wan` (60 ms, 0,5% perda), as medianas ficam entre `64,3 ms` (`X25519`) e `66,6 ms` (`SecP384r1MLKEM1024`). Com payload de `100 KB`, o overhead relativo de `X25519MLKEM768` no TTLB cai para `0,58%` em relação ao `X25519`.
- **Perda no uplink (`loss_asymmetric`, `N=1.000`/célula):** zero retransmissões em `0%`; entre `1%` e `5%` de perda unidirecional, todas as comparações 2 segs vs 1 seg apresentaram `p > 0,14` (Exato de Fisher).
- **Vazão (`throughput`, `C=8`):** `ML-KEM-768` atinge `3.106 hs/s` e `X25519` `3.055 hs/s`; `X25519MLKEM768` sustenta `2.523 hs/s` contra `1.372 hs/s` do `P-384`.
- **Cadeias `ML-DSA` e `IW10` (`auth_chains_iw` + PCAP):** a cadeia real `ML-DSA-65` gera um voo TLS inicial de `16.308 B`, ultrapassando `IW10 = 14.480 B`. No PCAP a `10 ms` RTT, o servidor pausa `10,107 ms` após o 10º segmento aguardando ACK; em `wan_clean` (`60 ms`, `0%` perda), a mediana salta de `64,00 ms` (`IW20`) para `122,50 ms` (`IW10`), um acréscimo de `58,50 ms` sem nenhuma perda de pacote.

### Galeria das 7 Figuras (`dados/processed/figuras/`)

| Figura | Descrição | Arquivos |
| :--- | :--- | :--- |
| **Figura 1** | Decomposição de primitivas na CPU (`default`) e comparação com `oqsprovider` (AVX2) | [PDF](dados/processed/figuras/fig1_cpu_primitivas.pdf) · [PNG](dados/processed/figuras/fig1_cpu_primitivas.png) |
| **Figura 2** | Latência de handshake TLS 1.3 entre `default` e `oqsprovider` (gargalo nos híbridos NIST) | [PDF](dados/processed/figuras/fig2_providers_gargalo.pdf) · [PNG](dados/processed/figuras/fig2_providers_gargalo.png) |
| **Figura 3** | Segmentação TCP do `ClientHello` sob `MTU 1500`, `1420` (VPN) e `1280` (IPv6 mínimo) | [PDF](dados/processed/figuras/fig3_mtu_segmentacao.pdf) · [PNG](dados/processed/figuras/fig3_mtu_segmentacao.png) |
| **Figura 4** | Latência em perfis de rede e amortização do overhead entre `TTFB` e `TTLB` | [PDF](dados/processed/figuras/fig4_latencia_ttlb.pdf) · [PNG](dados/processed/figuras/fig4_latencia_ttlb.png) |
| **Figura 5** | Perda unidirecional no uplink (`N=1.000`/célula, IC Wilson) e ECDF no cenário degradado | [PDF](dados/processed/figuras/fig5_perda_uplink_cauda.pdf) · [PNG](dados/processed/figuras/fig5_perda_uplink_cauda.png) |
| **Figura 6** | Vazão concorrente sustentada (`C=1` vs. `C=8`, perfil `web`) | [PDF](dados/processed/figuras/fig6_vazao_concorrente.pdf) · [PNG](dados/processed/figuras/fig6_vazao_concorrente.png) |
| **Figura 7** | Cadeias `ML-DSA` frente à janela `IW10` e impacto de `IW10` vs. `IW20` sem perda | [PDF](dados/processed/figuras/fig7_cadeias_mldsa_iw10.pdf) · [PNG](dados/processed/figuras/fig7_cadeias_mldsa_iw10.png) |

---

## 7. Ambiente de Referência

| Componente | Especificação Registrada (`dados/processed/ambiente_execucao.json`) |
| :--- | :--- |
| **CPU** | `Intel(R) Core(TM) i5-14450HX` (16 threads lógicas; `cpufreq_available: false`) |
| **OS / Kernel** | Linux `6.18.58.1-microsoft-standard-WSL2` (`x86_64`) |
| **Pilha Criptográfica** | OpenSSL `3.5.5` · `liboqs 0.15.0` (AVX2) · `oqs-provider 0.11.0` |
| **Compilador C** | `gcc 15.2.0` (`-O3 -march=native -std=c11 -Wall -Wextra -Werror`) |
| **Pilha Python / Rede** | Python `3.14.4` (`numpy 2.3.5`, `scipy 1.16.3`, `pandas 2.3.3`, `matplotlib 3.10.7`) · `tcpdump 4.99.6` |
| **Delineamento** | `R = 5` blocos aleatorizados intercalados (`seed = 20261222`), `veth` + `ip netns` |

---

## 8. Documentação Adicional e Citação

- **[`docs/ARQUITETURA.md`](docs/ARQUITETURA.md):** arquitetura detalhada arquivo por arquivo, flags CLI, patch OQS e esquema de colunas CSV.
- **[`PLANO_ESTATISTICO.md`](PLANO_ESTATISTICO.md):** protocolo estatístico das 8 suítes (`Shapiro-Wilk`, poder a priori, `BCa`, `Hodges-Lehmann`, `Wilson`, `Newcombe-Wilson`, `KW`, `MW Holm`, `Cliff's δ`, `Vargha-Delaney A12`).
- **[`dados/processed/relatorio_estatistico.md`](dados/processed/relatorio_estatistico.md):** relatório consolidado com todas as tabelas e testes de hipótese.
- **[`CITATION.cff`](CITATION.cff):** metadados estruturados para citação no GitHub.

```bibtex
@misc{linsneto2027tls13mlkemlab,
  author       = {Daniel C. de Lins Neto},
  title        = {tls13-mlkem-lab: Laboratório Experimental para Avaliação de Desempenho do Handshake TLS 1.3 com ML-KEM e ML-DSA},
  year         = {2027},
  howpublished = {\url{https://github.com/denielzzz/tls13-mlkem-lab}},
  note         = {Trabalho de Conclusão de Curso, Bacharelado em Ciência da Computação, Universidade Federal do Paraná (UFPR)}
}
```

Licença [MIT](LICENSE).
