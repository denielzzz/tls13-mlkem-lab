# tls13-mlkem-lab

Laboratório experimental reprodutível para avaliação de desempenho do handshake **TLS 1.3** com **ML-KEM** (FIPS 203), grupos híbridos pós-quânticos (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) e cadeias completas de certificados **ML-DSA** (FIPS 204).

Desenvolvido como artefato experimental do Trabalho de Conclusão de Curso (BCC, UFPR): *Avaliação Comparativa de Desempenho do Handshake TLS 1.3 com ML-KEM: Criptografia Pós-Quântica versus Clássica e Híbrida*.

## Arquitetura do Testbed (v2.0)

- **Topologia isolada de rede:** pares `veth` ligando namespaces Linux separados (`ns_client` em `10.200.1.1/24` e `ns_server` em `10.200.1.2/24`), com offloads `TSO/GSO/GRO/LRO` desativados, `net.ipv4.tcp_no_metrics_save=1` e `ip tcp_metrics flush all` entre cenários.
- **Emulação direcional (`tc/netem`):** atraso, jitter, perda e taxa controlados separadamente no uplink (`veth_c`) e no downlink (`veth_s`), além de controle explícito de `MTU` (`1500`, `1420`, `1280`) e `initcwnd` (`10`, `20`).
- **PKI de três níveis:** `Root CA -> Intermediate CA -> Server Leaf` para `ECDSA-P256`, `ECDSA-P384`, `ML-DSA-44` e `ML-DSA-65`, com carregamento via `SSL_CTX_use_certificate_chain_file`.
- **Protocolo e instrumentação:** coletores C11 (`-O3 -march=native -std=c11 -Wall -Wextra -Werror`) com TLS 1.3 estrito sem retomada de sessão nem tickets, separação entre `connect()` TCP e `SSL_connect()`, medição de `TTFB` e `TTLB`, `TCP_INFO` do kernel e telemetria pós-handshake de 16 bytes.
- **Delineamento estatístico:** todas as 8 suítes executam `R = 5` blocos aleatorizados intercalados (semente `20261222`), gravando `block_id` em cada observação. A análise usa Shapiro-Wilk, poder a priori/MDE, Kruskal-Wallis, Mann-Whitney com ajuste Holm-Bonferroni, deslocamento de Hodges-Lehmann (BCa), Delta de Cliff, Vargha-Delaney `A12`, IC 95% de Wilson e Newcombe-Wilson, Qui-quadrado e Exato de Fisher.

## As 8 Suítes Experimentais

| Suíte | Escopo | Amostra (`--mode full`) | Pergunta respondida |
| :--- | :--- | :--- | :--- |
| 1. `microbench` | 9 grupos × 2 provedores × 3 operações | 54.000 linhas (`1.000`/op) | Qual o custo isolado de CPU de KeyGen, Encaps e Decaps? |
| 2. `providers` | 6 grupos PQC/híbridos (`default` vs `oqsprovider`) | 5.300 handshakes | Qual o impacto de usar `oqsprovider` em vez do suporte nativo do OpenSSL 3.5? |
| 3. `network_profiles` | 9 grupos × `datacenter`, `regional`, `wan`, `degraded` | 16.650 handshakes | Quanto do custo criptográfico sobrevive sob RTT, jitter e perda realistas? |
| 4. `ttfb_ttlb` | 4 grupos × `wan`/`degraded` × `0 B`, `10 KB`, `100 KB` | 4.800 handshakes | Como o overhead do handshake é amortizado em requisições de API e páginas web? |
| 5. `mtu_pcap` | `MTU 1500/1420/1280` e cadeias `IW10`/`IW20` | 34 PCAPs Ethernet | Quando o `ClientHello` quebra em 2 segmentos e quando o servidor sofre pausa por `IW10`? |
| 6. `loss_asymmetric` | Perda exclusiva no uplink (`0`, `1`, `2`, `5%`), RTT=50 ms | 16.000 handshakes (`1.000`/célula) | O segundo segmento TCP no uplink aumenta retransmissões de forma detectável? |
| 7. `throughput` | 9 grupos, `C=1` (5×5 s) e `C=8` (10×5 s), CPUs disjuntas | 135 janelas | Qual a vazão sustentada de handshakes/s em servidor single e multi-thread? |
| 8. `auth_chains_iw` | `X25519MLKEM768` + 6 configs cert × `IW10`/`IW20` | 7.800 handshakes | Quando uma cadeia `ML-DSA-65` cruza o limite de `IW10` e paga 1 RTT extra sem perda? |

## Principais Resultados da Campanha (`104.719` registros válidos)

- **CPU (`microbench`):** `ML-KEM-768` (`121,3 µs` totais no `default`) e `X25519MLKEM768` (`281,6 µs`) superam com folga o `P-384` (`971,3 µs`). No `oqsprovider`, os `ML-KEM` puros ficam cerca de 2× mais rápidos via AVX2, mas os híbridos NIST disparam para `7.697,3 µs` (`SecP256r1MLKEM768`) e `10.006,0 µs` (`SecP384r1MLKEM1024`).
- **Provedores (`providers`, `veth` 0 ms):** `SecP256r1MLKEM768` sobe de `1,53 ms` (`default`) para `17,56 ms` (`oqsprovider`, `11,5×`), e `SecP384r1MLKEM1024` sobe de `2,55 ms` para `18,91 ms` (`7,4×`).
- **Segmentação (`mtu_pcap`):** no perfil `web` (`SNI`, `ALPN`, `OCSP`), `ML-KEM-768` (`1.443 B`) cabe em `1 seg` com `MTU 1500` (payload útil `1.448 B`), mas quebra em `2 segs` sob `MTU 1420` (VPN) e `MTU 1280` (IPv6 mínimo). `X25519MLKEM768` (`1.475 B`) e `SecP256r1MLKEM768` (`1.508 B`) enviam `2 segs` já em `MTU 1500`.
- **Latência e TTFB/TTLB:** em `wan` (60 ms, 0,5% perda), as medianas ficam entre `64,3 ms` (`X25519`) e `66,6 ms` (`SecP384r1MLKEM1024`). Com payload de `100 KB`, o overhead relativo de `X25519MLKEM768` no TTLB cai para `0,58%` em relação ao `X25519`.
- **Perda no uplink (`loss_asymmetric`, `N=1.000`/célula):** zero retransmissões em `0%`; entre `1%` e `5%` de perda unidirecional, todas as comparações 2 segs vs 1 seg apresentaram `p > 0,14` (teste Exato de Fisher).
- **Vazão (`throughput`, `C=8`):** `ML-KEM-768` atinge `3.106 hs/s` e `X25519` `3.055 hs/s`; `X25519MLKEM768` sustenta `2.523 hs/s` contra `1.372 hs/s` do `P-384`.
- **Cadeias `ML-DSA` e `IW10` (`auth_chains_iw` + PCAP):** a cadeia real `ML-DSA-65` gera um voo TLS inicial de `16.308 B`, ultrapassando `IW10 = 14.480 B`. No PCAP a `10 ms` RTT, o servidor pausa `10,107 ms` após o 10º segmento aguardando ACK; em `wan_clean` (`60 ms`, `0%` perda), a mediana salta de `64,00 ms` (`IW20`) para `122,50 ms` (`IW10`), um acréscimo de `58,50 ms` sem nenhuma perda de pacote.

## Requisitos e Reprodução

Requer **Docker** com suporte a `--privileged` (necessário para `ip netns`, pares `veth` e `tc/netem` em kernel Linux 6.x).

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

## Mapa de Diretórios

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
  docs/ARQUITETURA.md     # Documentação técnica detalhada e esquema de colunas
  PLANO_ESTATISTICO.md    # Protocolo experimental e métodos estatísticos
  CITATION.cff            # Metadados de citação acadêmica
```

## Citação

Consulte [CITATION.cff](CITATION.cff) para referenciar este repositório (`https://github.com/denielzzz/tls13-mlkem-lab`). Licença MIT.
