# Documentação Técnica e Arquitetura do Laboratório

Este documento descreve os componentes, scripts, parâmetros de linha de comando e esquemas CSV do laboratório `tls13-mlkem-lab`. A versão 2.0 executa todas as medições de rede sobre uma topologia isolada com `ip netns` e pares `veth`, utiliza PKI completa de três níveis e aplica blocos aleatorizados intercalados (`R = 5`, semente `20261222`).

## 1. Infraestrutura Docker (`docker/`)

- **`docker/Dockerfile`**: constrói `tcc-pqc-lab:latest` sobre `ubuntu:26.04` com:
  - OpenSSL `3.5.5` (suporte nativo a `ML-KEM-512/768/1024`, híbridos `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` e assinaturas `ML-DSA-44/65` no provedor `default`);
  - `liboqs 0.15.0` compilado em modo `Release` com `AVX2`, `BMI2` e `ADX`;
  - `oqs-provider 0.11.0` com o patch de coexistência `docker/patch_oqsprovider.py`;
  - `iproute2` (`ip netns`, `tc/netem`), `ethtool`, `tcpdump`, `tshark` e pilha científica Python (`numpy`, `scipy`, `pandas`, `matplotlib`, `seaborn`).
- **`docker/patch_oqsprovider.py`**: remove colisões de OIDs e *codepoints* TLS entre `default` e `oqsprovider`, registrando aliases exclusivos (`oqs_mlkem512`, `oqs_mlkem768`, `oqs_mlkem1024`, `x25519_mlkem768`, `p256_mlkem768`, `p384_mlkem1024`) para impedir *fallback* silencioso entre provedores.
- **`docker/entrypoint.sh`**: limpa regras residuais apenas quando `IFACE` é explicitamente definida; no modo padrão com `ip netns`, o controle de transporte fica exclusivamente a cargo de `netns_setup.sh` e `netem_ctl.sh`.

## 2. Coletores em C11 (`src/`)

Compilados via `src/Makefile` com `gcc -O3 -march=native -Wall -Wextra -Werror -std=c11`:

- **`src/common.h`**:
  - Define os 9 grupos padronizados (`X25519`, `P-256`, `P-384`, `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`, `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), removendo o antigo grupo composto `p256_mlkem512`.
  - Temporizadores: `CLOCK_MONOTONIC_RAW` (latência ponta a ponta), `CLOCK_THREAD_CPUTIME_ID` (CPU da thread) e `__rdtscp` (apenas em `kem_microbench.c`, sem I/O de rede).
  - Estrutura de telemetria pós-handshake `tls_telemetry_msg_t` (16 bytes: `magic` + `server_cpu_ns`).
  - Caminhos de busca de `oqsprovider` atualizados para `/workspace/lib/ossl-modules` e diretórios padrão do sistema.
- **`src/kem_microbench.c`**: mede `KeyGen`, `Encaps` e `Decaps` via API `EVP_PKEY` com `--rounds <R>` e embaralhamento Fisher-Yates determinístico (`--seed`).
- **`src/tls_server.c`**: força TLS 1.3 estrito (sem tickets nem cache de sessão), carrega cadeias completas via `SSL_CTX_use_certificate_chain_file`, oferece callback ALPN (`h2`/`http/1.1`), suporta `--threads` (`SO_REUSEPORT`) e transmite `--payload-bytes <N>` determinísticos após a telemetria de 16 bytes.
- **`src/tls_client.c`**: separa `connect()` TCP de `SSL_connect()`, mede `tls_handshake_ms` (TTFB) e `ttlb_ms` (até o último byte recebido quando `--payload-bytes > 0`), registra `block_id`, coleta `TCP_INFO` (`tcpi_total_retrans`, `tcpi_reordering`) e valida o grupo negociado via `SSL_get0_group_name`.

## 3. Rede Isolada, PKI e Dissecação (`scripts/`)

- **`scripts/gen_certs.sh`**: gera cadeias PKI de 3 níveis (`Root CA -> Intermediate CA -> Server Leaf`) para `ECDSA-P256`, `ECDSA-P384`, `ML-DSA-44` e `ML-DSA-65`, com SANs `localhost`, `servicos.portal.ufpr.br`, `127.0.0.1` e `10.200.1.2`. Publica também `certs/cert_sizes.json` com os tamanhos DER exatos.
  - `ca_<alg>.crt`: âncora Root CA (usada quando o servidor envia `chain_<alg>.pem`).
  - `ca_bundle_<alg>.crt`: Intermediate + Root (usada apenas no controle `leaf-only` para manter `SSL_VERIFY_PEER`).
- **`scripts/netns_setup.sh`**: cria de forma idempotente `ns_client` (`10.200.1.1/24`, `veth_c`) e `ns_server` (`10.200.1.2/24`, `veth_s`), habilita `lo`, desativa `TSO/GSO/GRO/LRO` via `ethtool -K`, ativa `net.ipv4.tcp_no_metrics_save=1` e limpa `ip tcp_metrics`.
- **`scripts/netem_ctl.sh`**: aplica atraso, jitter, perda e taxa de forma independente no uplink (`veth_c`) e downlink (`veth_s`), além de `--mtu <1500|1420|1280>` e `--initcwnd <10|20>` (validado com `ip route show`).
- **`scripts/dissect_pcap.py`**: processa quadros Ethernet (`DLT_EN10MB`, 14 bytes, incluindo 802.1Q), `DLT_LINUX_SLL/SLL2`, `DLT_NULL` e `DLT_RAW`. Extrai `mss_negotiated` da opção TCP SYN, bytes TLS e L2, segmentos do primeiro voo e `srv_flight_pauses` / `srv_max_gap_ms` (evidência direta de pausa por `IW10`).

## 4. Orquestração, Análise e Gráficos

- **`scripts/run_experiments.py`**: coordena as 8 suítes com `R = 5` blocos aleatorizados intercalados (seed `20261222`). Para suítes limitadas por RTT/perda (`network_profiles`, `ttfb_ttlb`, `loss_asymmetric`, `auth_chains_iw`), cada bloco roda em seu próprio par isolado `ip netns + veth`, mantendo todos os algoritmos concorrentes sequenciais e intercalados dentro do mesmo enlace sem compartilhar fila `tc/netem`.
- **`scripts/analyze_results.py`**: gera resumos CSV em `dados/processed/`, auditoria Shapiro-Wilk, poder a priori/MDE, testes Kruskal-Wallis, Mann-Whitney com correção Holm-Bonferroni, deslocamento de Hodges-Lehmann (BCa), Delta de Cliff, Vargha-Delaney `A12`, IC 95% de Wilson e Newcombe-Wilson, Qui-quadrado/Fisher e `relatorio_estatistico.md`.
- **`scripts/generate_plots.py`**: gera 7 figuras da tese (PDF + PNG 300 DPI) em `dados/processed/figuras/` e 7 versões 16:9 para slides em `dados/processed/figuras/slides/`.

## 5. Esquema de Dados (`dados/raw/`)

| Arquivo | Descrição | Colunas principais |
| :--- | :--- | :--- |
| `microbench.csv` | Suite 1 (9 grupos × 2 providers × 3 ops) | `block_id, iteration, algorithm, provider, operation, time_us, cpu_cycles, pk_bytes, ct_bytes, ss_bytes` |
| `providers_comparison.csv` | Suite 2 (6 grupos PQC/híbridos × 2 providers) | `block_id, iteration, algorithm, provider, tls_handshake_ms, client_cpu_us, server_cpu_us, bio_bytes_tx, bio_bytes_rx, tcp_retrans, tls_group_negotiated, status` |
| `network_profiles.csv` | Suite 3 (9 grupos × 4 perfis de rede) | Idem + `profile, rtt_ms, loss_pct, jitter_ms` |
| `ttfb_ttlb.csv` | Suite 4 (4 grupos × `wan`/`degraded` × 0/10K/100K) | Idem + `payload_bytes, ttlb_ms` |
| `mtu_pcap.csv` | Suite 5 (34 PCAPs Ethernet) | `suite_tag, algorithm, client_profile, auth_label, mtu, mss_negotiated, initcwnd, ch_record_bytes, ch_tcp_segments, srv_tls_bytes, srv_flight1_segments, srv_flight_pauses, srv_max_gap_ms, retransmissions` |
| `loss_asymmetric.csv` | Suite 6 (perda exclusiva no uplink, N=1.000/célula) | Mesmo esquema de `network_profiles.csv` |
| `throughput.csv` | Suite 7 (9 grupos, `C=1` e `C=8`) | `block_id, algorithm, concurrency, duration_s, handshakes_completed, handshakes_failed, handshakes_per_sec, mean_handshake_ms` |
| `auth_chains_iw.csv` | Suite 8 (6 configs cert × `IW10`/`IW20` em 3 perfis) | Mesmo esquema de `network_profiles.csv` (`auth_label` inclui `_IW10` / `_IW20`) |
