/*
 * tls_client.c - Cliente TLS 1.3 Instrumentado (Latencia, TTFB/TTLB, CPU, TCP_INFO, Vazao)
 * Projeto de TCC (BCC - UFPR): Avaliacao Comparativa do Handshake TLS 1.3 com ML-KEM
 *
 * Instrumentacao por conexao:
 *   1. Separa estritamente o 3-way handshake TCP (tcp_connect_us) do handshake TLS 1.3
 *   2. Mede tls_handshake_ms (TTFB) com CLOCK_MONOTONIC_RAW ao redor de SSL_connect()
 *   3. Quando --payload-bytes > 0, le todos os N bytes de aplicacao e mede ttlb_ms
 *   4. Mede client_cpu_us com CLOCK_THREAD_CPUTIME_ID ao redor de SSL_connect()
 *   5. Captura bio_bytes_tx e bio_bytes_rx do BIO imediatamente apos SSL_connect()
 *   6. Coleta TCP_INFO (tcpi_total_retrans, tcpi_reordering) antes de fechar o socket
 *   7. Recebe telemetria de 16 B do servidor (server_cpu_ns)
 *   8. Verifica estritamente o grupo negociado via SSL_get0_group_name(ssl)
 *   9. Registra block_id em cada linha para blocos aleatorizados intercalados
 *  10. Suporta --client-profile <minimal|web> e --concurrency <C>
 */

#include "common.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/time.h>

static const char *WEB_SNI_HOST = "servicos.portal.ufpr.br";
static const unsigned char WEB_ALPN_PROTOS[] = {
    2, 'h', '2',
    8, 'h', 't', 't', 'p', '/', '1', '.', '1'
};

static int ssl_read_all(SSL *ssl, unsigned char *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        int chunk = (len - got > 16384U) ? 16384 : (int)(len - got);
        int r = SSL_read(ssl, buf + got, chunk);
        if (r <= 0) {
            return -1;
        }
        got += (size_t)r;
    }
    return 0;
}

static int connect_tcp(const char *host, int port, int timeout_ms, uint64_t *tcp_connect_ns) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;

    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    if (timeout_ms > 0) {
        struct timeval tv;
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &addr.sin_addr) <= 0) {
        close(fd);
        return -1;
    }

    uint64_t t0 = now_monotonic_ns();
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }
    uint64_t t1 = now_monotonic_ns();
    if (tcp_connect_ns) *tcp_connect_ns = (t1 - t0);
    return fd;
}

static void read_tcp_info(int fd, uint32_t *out_retrans, uint32_t *out_reordering) {
    *out_retrans = 0;
    *out_reordering = 0;
#ifdef TCP_INFO
    struct tcp_info ti;
    socklen_t len = sizeof(ti);
    memset(&ti, 0, sizeof(ti));
    if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &ti, &len) == 0) {
        *out_retrans = ti.tcpi_total_retrans;
        *out_reordering = ti.tcpi_reordering;
    }
#else
    (void)fd;
#endif
}

static void build_web_groups_list(const char *target, int prefer_oqs, char *buf, size_t buf_sz) {
    /* Prefixo '*' do OpenSSL 3.5+: envia key_share apenas do grupo alvo,
     * mas anuncia os demais grupos em supported_groups como um navegador real. */
    const char *extra_default[] = {
        "X25519", "secp256r1", "secp384r1",
        "MLKEM768", "X25519MLKEM768", "SecP256r1MLKEM768",
        NULL
    };
    const char *extra_oqs[] = {
        "x25519", "secp256r1", "secp384r1",
        "oqs_mlkem768", "x25519_mlkem768",
        NULL
    };
    const char **extras = prefer_oqs ? extra_oqs : extra_default;

    size_t pos = (size_t)snprintf(buf, buf_sz, "*%s", target);
    for (int i = 0; extras[i] != NULL && pos + 2 < buf_sz; i++) {
        if (strcasecmp(target, extras[i]) == 0) continue;
        int n = snprintf(buf + pos, buf_sz - pos, ":%s", extras[i]);
        if (n < 0 || (size_t)n >= buf_sz - pos) break;
        pos += (size_t)n;
    }
}

static SSL_CTX *create_client_ctx(const provider_env_t *penv,
                                  const kem_group_info_t *grp,
                                  const char *ca_file,
                                  const char *client_profile,
                                  const char **out_target_group)
{
    SSL_CTX *ctx = SSL_CTX_new_ex(NULL, penv->propquery, TLS_client_method());
    if (!ctx) return NULL;

    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET | SSL_OP_NO_COMPRESSION);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);

    if (ca_file && access(ca_file, R_OK) == 0) {
        if (SSL_CTX_load_verify_locations(ctx, ca_file, NULL) <= 0) {
            fprintf(stderr, "[ERRO] Falha ao carregar CA: %s\n", ca_file);
            ERR_print_errors_fp(stderr);
            SSL_CTX_free(ctx);
            return NULL;
        }
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    }

    int is_web = (strcmp(client_profile, "web") == 0);
    if (is_web) {
        if (SSL_CTX_set_alpn_protos(ctx, WEB_ALPN_PROTOS, sizeof(WEB_ALPN_PROTOS)) != 0) {
            fprintf(stderr, "[ERRO] Falha ao configurar ALPN no perfil web.\n");
            ERR_print_errors_fp(stderr);
            SSL_CTX_free(ctx);
            return NULL;
        }
    }

    const char *tls_group_str = penv->prefer_oqs ? grp->tls_group_oqs : grp->tls_group_default;
    if (out_target_group) *out_target_group = tls_group_str;

    if (is_web) {
        char group_list[512];
        build_web_groups_list(tls_group_str, penv->prefer_oqs, group_list, sizeof(group_list));
        if (SSL_CTX_set1_groups_list(ctx, group_list) <= 0) {
            ERR_clear_error();
            char star_only[128];
            snprintf(star_only, sizeof(star_only), "*%s", tls_group_str);
            if (SSL_CTX_set1_groups_list(ctx, star_only) <= 0) {
                ERR_clear_error();
                if (SSL_CTX_set1_groups_list(ctx, tls_group_str) <= 0) {
                    fprintf(stderr, "[ERRO] Grupo TLS '%s' nao suportado (provider=%s).\n",
                            tls_group_str, penv->prefer_oqs ? "oqsprovider" : "default");
                    ERR_print_errors_fp(stderr);
                    SSL_CTX_free(ctx);
                    return NULL;
                }
            }
        }
    } else {
        if (SSL_CTX_set1_groups_list(ctx, tls_group_str) <= 0) {
            fprintf(stderr, "[ERRO] Grupo TLS '%s' nao suportado (provider=%s).\n",
                    tls_group_str, penv->prefer_oqs ? "oqsprovider" : "default");
            ERR_print_errors_fp(stderr);
            SSL_CTX_free(ctx);
            return NULL;
        }
    }

    return ctx;
}

static void configure_ssl_extensions(SSL *ssl, int is_web) {
    if (is_web) {
        SSL_set_tlsext_host_name(ssl, WEB_SNI_HOST);
        SSL_set_tlsext_status_type(ssl, TLSEXT_STATUSTYPE_ocsp);
    }
}

typedef struct {
    int thread_id;
    const char *host;
    int port;
    int timeout_ms;
    int is_web;
    int warmup_per_thread;
    int duration_sec;
    const provider_env_t *penv;
    const kem_group_info_t *grp;
    const char *ca_file;
    const char *client_profile;
    pthread_barrier_t *barrier;
    uint64_t hs_sum_ns;
    long completed;
    long failed;
    uint64_t start_ns;
    uint64_t end_ns;
    int init_err;
} tp_worker_t;

static void *tp_worker_main(void *arg) {
    tp_worker_t *w = (tp_worker_t *)arg;
    const char *target_group = NULL;
    SSL_CTX *ctx = create_client_ctx(w->penv, w->grp, w->ca_file, w->client_profile, &target_group);
    if (!ctx) {
        w->init_err = 1;
        pthread_barrier_wait(w->barrier);
        return NULL;
    }

    for (int i = 0; i < w->warmup_per_thread; i++) {
        uint64_t dummy_tcp = 0;
        int fd = connect_tcp(w->host, w->port, w->timeout_ms, &dummy_tcp);
        if (fd < 0) continue;
        SSL *ssl = SSL_new(ctx);
        if (ssl) {
            configure_ssl_extensions(ssl, w->is_web);
            SSL_set_fd(ssl, fd);
            if (SSL_connect(ssl) == 1) {
                SSL_shutdown(ssl);
            } else {
                ERR_clear_error();
            }
            SSL_free(ssl);
        }
        close(fd);
    }

    pthread_barrier_wait(w->barrier);

    uint64_t start_ns = now_monotonic_ns();
    uint64_t limit_ns = (uint64_t)w->duration_sec * 1000000000ULL;
    uint64_t hs_sum_ns = 0;
    long completed = 0;
    long failed = 0;

    while ((now_monotonic_ns() - start_ns) < limit_ns) {
        uint64_t tcp_ns = 0;
        int fd = connect_tcp(w->host, w->port, w->timeout_ms, &tcp_ns);
        if (fd < 0) {
            failed++;
            continue;
        }
        SSL *ssl = SSL_new(ctx);
        if (!ssl) {
            close(fd);
            failed++;
            continue;
        }
        configure_ssl_extensions(ssl, w->is_web);
        SSL_set_fd(ssl, fd);

        uint64_t t0 = now_monotonic_ns();
        int ret = SSL_connect(ssl);
        uint64_t t1 = now_monotonic_ns();

        if (ret == 1) {
            hs_sum_ns += (t1 - t0);
            completed++;
            SSL_shutdown(ssl);
        } else {
            failed++;
            ERR_clear_error();
        }
        SSL_free(ssl);
        close(fd);
    }

    w->start_ns = start_ns;
    w->end_ns = now_monotonic_ns();
    w->hs_sum_ns = hs_sum_ns;
    w->completed = completed;
    w->failed = failed;

    SSL_CTX_free(ctx);
    return NULL;
}

static void print_usage(const char *prog) {
    fprintf(stderr,
            "Uso: %s [--host <ip>] [--port <porta>] [--ca <certs/ca.crt>] "
            "[--alg <nome_grupo>] [--provider <default|oqsprovider>] "
            "[--client-profile <minimal|web>] [--auth-label <label>] "
            "[--profile <nome_perfil>] [--rtt-ms <val>] [--loss-pct <val>] [--jitter-ms <val>] "
            "[--block-id <B>] [--payload-bytes <N>] "
            "[--warmup <W>] [--iterations <N>] [--duration <seg_throughput>] "
            "[--concurrency <C>] [--timeout-ms <ms>] [--csv <arquivo_saida>]\n",
            prog);
}

int main(int argc, char **argv) {
    const char *host = "127.0.0.1";
    int port = 8443;
    const char *ca_file = "certs/ca_ecdsa_p256.crt";
    const char *alg_arg = "X25519MLKEM768";
    const char *provider_arg = "default";
    const char *client_profile = "web";
    const char *auth_label = "ECDSA-P256";
    const char *profile = "datacenter";
    double rtt_ms = 0.0;
    double loss_pct = 0.0;
    double jitter_ms = 0.0;
    int block_id = 0;
    size_t payload_bytes = 0;
    int warmup = 50;
    int iterations = 1000;
    int duration_sec = 0;
    int concurrency = 1;
    int timeout_ms = 15000;
    const char *csv_path = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--host") == 0 && i + 1 < argc) {
            host = argv[++i];
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            port = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--ca") == 0 && i + 1 < argc) {
            ca_file = argv[++i];
        } else if (strcmp(argv[i], "--alg") == 0 && i + 1 < argc) {
            alg_arg = argv[++i];
        } else if (strcmp(argv[i], "--provider") == 0 && i + 1 < argc) {
            provider_arg = argv[++i];
        } else if (strcmp(argv[i], "--client-profile") == 0 && i + 1 < argc) {
            client_profile = argv[++i];
        } else if (strcmp(argv[i], "--auth-label") == 0 && i + 1 < argc) {
            auth_label = argv[++i];
        } else if (strcmp(argv[i], "--profile") == 0 && i + 1 < argc) {
            profile = argv[++i];
        } else if (strcmp(argv[i], "--rtt-ms") == 0 && i + 1 < argc) {
            rtt_ms = atof(argv[++i]);
        } else if (strcmp(argv[i], "--loss-pct") == 0 && i + 1 < argc) {
            loss_pct = atof(argv[++i]);
        } else if (strcmp(argv[i], "--jitter-ms") == 0 && i + 1 < argc) {
            jitter_ms = atof(argv[++i]);
        } else if (strcmp(argv[i], "--block-id") == 0 && i + 1 < argc) {
            block_id = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--payload-bytes") == 0 && i + 1 < argc) {
            long val = atol(argv[++i]);
            payload_bytes = (val > 0) ? (size_t)val : 0;
        } else if (strcmp(argv[i], "--warmup") == 0 && i + 1 < argc) {
            warmup = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--iterations") == 0 && i + 1 < argc) {
            iterations = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--duration") == 0 && i + 1 < argc) {
            duration_sec = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--concurrency") == 0 && i + 1 < argc) {
            concurrency = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--timeout-ms") == 0 && i + 1 < argc) {
            timeout_ms = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--csv") == 0 && i + 1 < argc) {
            csv_path = argv[++i];
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage(argv[0]);
            return 0;
        } else {
            print_usage(argv[0]);
            return 1;
        }
    }

    if (strcmp(client_profile, "minimal") != 0 && strcmp(client_profile, "web") != 0) {
        fprintf(stderr, "[ERRO] --client-profile deve ser 'minimal' ou 'web'.\n");
        return 1;
    }
    if (concurrency < 1) concurrency = 1;
    if (concurrency > 64) concurrency = 64;

    signal(SIGPIPE, SIG_IGN);

    const kem_group_info_t *grp = find_kem_group(alg_arg);
    if (!grp) {
        fprintf(stderr, "[ERRO] Grupo KEM '%s' desconhecido.\n", alg_arg);
        return 1;
    }

    provider_env_t penv;
    if (init_openssl_providers(provider_arg, &penv) != 0) {
        return 1;
    }
    const char *effective_prov = penv.prefer_oqs ? "oqsprovider" : "default";
    int is_web = (strcmp(client_profile, "web") == 0);

    FILE *csv_fp = stdout;
    int need_header = 1;
    if (csv_path) {
        FILE *check = fopen(csv_path, "r");
        if (check) {
            need_header = 0;
            fclose(check);
        }
        csv_fp = fopen(csv_path, "a");
        if (!csv_fp) {
            perror("fopen csv");
            cleanup_openssl_providers(&penv);
            return 1;
        }
    }

    int rc = 0;

    if (duration_sec > 0) {
        if (need_header) {
            fprintf(csv_fp,
                    "block_id,algorithm,provider,nist_level,category,client_profile,auth_label,"
                    "concurrency,duration_s,handshakes_completed,handshakes_failed,"
                    "handshakes_per_sec,mean_handshake_ms\n");
        }

        pthread_t *tids = calloc((size_t)concurrency, sizeof(pthread_t));
        tp_worker_t *wargs = calloc((size_t)concurrency, sizeof(tp_worker_t));
        pthread_barrier_t barrier;
        pthread_barrier_init(&barrier, NULL, (unsigned int)concurrency);

        int warmup_per_t = (warmup + concurrency - 1) / concurrency;
        for (int t = 0; t < concurrency; t++) {
            wargs[t].thread_id = t;
            wargs[t].host = host;
            wargs[t].port = port;
            wargs[t].timeout_ms = timeout_ms;
            wargs[t].is_web = is_web;
            wargs[t].warmup_per_thread = warmup_per_t;
            wargs[t].duration_sec = duration_sec;
            wargs[t].penv = &penv;
            wargs[t].grp = grp;
            wargs[t].ca_file = ca_file;
            wargs[t].client_profile = client_profile;
            wargs[t].barrier = &barrier;
            pthread_create(&tids[t], NULL, tp_worker_main, &wargs[t]);
        }

        long total_completed = 0;
        long total_failed = 0;
        uint64_t total_hs_ns = 0;
        uint64_t min_start = UINT64_MAX;
        uint64_t max_end = 0;
        int init_errors = 0;

        for (int t = 0; t < concurrency; t++) {
            pthread_join(tids[t], NULL);
            if (wargs[t].init_err) {
                init_errors++;
                continue;
            }
            total_completed += wargs[t].completed;
            total_failed += wargs[t].failed;
            total_hs_ns += wargs[t].hs_sum_ns;
            if (wargs[t].start_ns < min_start) min_start = wargs[t].start_ns;
            if (wargs[t].end_ns > max_end) max_end = wargs[t].end_ns;
        }

        pthread_barrier_destroy(&barrier);
        free(tids);
        free(wargs);

        if (init_errors > 0 || max_end <= min_start) {
            rc = 1;
        } else {
            double elapsed_s = (double)(max_end - min_start) / 1e9;
            double rate = (elapsed_s > 0.0) ? ((double)total_completed / elapsed_s) : 0.0;
            double mean_ms = (total_completed > 0) ? ((double)total_hs_ns / (double)total_completed / 1e6) : 0.0;

            fprintf(csv_fp, "%d,%s,%s,%d,%s,%s,%s,%d,%.3f,%ld,%ld,%.2f,%.4f\n",
                    block_id, grp->canonical_name, effective_prov, grp->nist_level, grp->category,
                    client_profile, auth_label, concurrency,
                    elapsed_s, total_completed, total_failed, rate, mean_ms);
        }

    } else {
        const char *target_group = NULL;
        SSL_CTX *ctx = create_client_ctx(&penv, grp, ca_file, client_profile, &target_group);
        if (!ctx) {
            if (csv_fp != stdout) fclose(csv_fp);
            cleanup_openssl_providers(&penv);
            return 1;
        }

        unsigned char *payload_buf = NULL;
        if (payload_bytes > 0) {
            payload_buf = malloc(payload_bytes);
            if (!payload_buf) {
                perror("malloc payload_buf");
                SSL_CTX_free(ctx);
                if (csv_fp != stdout) fclose(csv_fp);
                cleanup_openssl_providers(&penv);
                return 1;
            }
        }

        if (need_header) {
            fprintf(csv_fp,
                    "block_id,iteration,algorithm,provider,nist_level,category,profile,"
                    "client_profile,auth_label,rtt_ms,loss_pct,jitter_ms,payload_bytes,"
                    "tcp_connect_us,tls_handshake_ms,ttlb_ms,client_cpu_us,server_cpu_us,"
                    "bio_bytes_tx,bio_bytes_rx,tcp_retrans,tcp_reordering,"
                    "tls_group_negotiated,status\n");
        }

        int total_runs = warmup + iterations;
        for (int i = 0; i < total_runs; i++) {
            uint64_t tcp_ns = 0;
            int fd = connect_tcp(host, port, timeout_ms, &tcp_ns);
            if (fd < 0) {
                if (i >= warmup) {
                    fprintf(csv_fp,
                            "%d,%d,%s,%s,%d,%s,%s,%s,%s,%.2f,%.2f,%.2f,%zu,0.0,0.0,0.0,0.0,0.0,0,0,0,0,NONE,-1\n",
                            block_id, (i - warmup) + 1, grp->canonical_name, effective_prov,
                            grp->nist_level, grp->category, profile, client_profile, auth_label,
                            rtt_ms, loss_pct, jitter_ms, payload_bytes);
                }
                continue;
            }

            SSL *ssl = SSL_new(ctx);
            configure_ssl_extensions(ssl, is_web);
            SSL_set_fd(ssl, fd);

            BIO *rbio = SSL_get_rbio(ssl);
            BIO *wbio = SSL_get_wbio(ssl);
            uint64_t rx0 = rbio ? BIO_number_read(rbio) : 0;
            uint64_t tx0 = wbio ? BIO_number_written(wbio) : 0;

            uint64_t wall_t0 = now_monotonic_ns();
            uint64_t cpu_t0 = now_thread_cpu_ns();

            int ret = SSL_connect(ssl);

            uint64_t cpu_t1 = now_thread_cpu_ns();
            uint64_t wall_t1 = now_monotonic_ns();
            uint64_t wall_t2 = wall_t1;

            uint64_t rx1 = rbio ? BIO_number_read(rbio) : 0;
            uint64_t tx1 = wbio ? BIO_number_written(wbio) : 0;

            uint64_t srv_cpu_ns = 0;
            int status = (ret == 1) ? 0 : -2;
            const char *neg_group = "UNKNOWN";

            if (ret == 1) {
                const char *gname = SSL_get0_group_name(ssl);
                if (gname) neg_group = gname;

                tls_telemetry_msg_t tmsg;
                memset(&tmsg, 0, sizeof(tmsg));
                if (ssl_read_all(ssl, (unsigned char *)&tmsg, sizeof(tmsg)) == 0 &&
                    tmsg.magic == TELEMETRY_MAGIC) {
                    srv_cpu_ns = tmsg.server_cpu_ns;
                }

                if (payload_bytes > 0 && payload_buf != NULL) {
                    if (ssl_read_all(ssl, payload_buf, payload_bytes) != 0) {
                        status = -3;
                    }
                    wall_t2 = now_monotonic_ns();
                }

                SSL_shutdown(ssl);
            } else {
                ERR_clear_error();
            }

            uint32_t tcp_retrans = 0;
            uint32_t tcp_reordering = 0;
            read_tcp_info(fd, &tcp_retrans, &tcp_reordering);

            if (i >= warmup) {
                int iter_idx = (i - warmup) + 1;
                double ttfb_ms = (double)(wall_t1 - wall_t0) / 1000000.0;
                double ttlb_ms = (payload_bytes > 0) ? ((double)(wall_t2 - wall_t0) / 1000000.0) : ttfb_ms;
                fprintf(csv_fp,
                        "%d,%d,%s,%s,%d,%s,%s,%s,%s,%.2f,%.2f,%.2f,%zu,%.3f,%.4f,%.4f,%.3f,%.3f,"
                        "%" PRIu64 ",%" PRIu64 ",%" PRIu32 ",%" PRIu32 ",%s,%d\n",
                        block_id,
                        iter_idx,
                        grp->canonical_name,
                        effective_prov,
                        grp->nist_level,
                        grp->category,
                        profile,
                        client_profile,
                        auth_label,
                        rtt_ms,
                        loss_pct,
                        jitter_ms,
                        payload_bytes,
                        (double)tcp_ns / 1000.0,
                        ttfb_ms,
                        ttlb_ms,
                        (double)(cpu_t1 - cpu_t0) / 1000.0,
                        (double)srv_cpu_ns / 1000.0,
                        (tx1 - tx0),
                        (rx1 - rx0),
                        tcp_retrans,
                        tcp_reordering,
                        neg_group,
                        status);
            }

            SSL_free(ssl);
            close(fd);
        }

        free(payload_buf);
        SSL_CTX_free(ctx);
    }

    if (csv_fp != stdout) {
        fclose(csv_fp);
    }
    cleanup_openssl_providers(&penv);
    return rc;
}
