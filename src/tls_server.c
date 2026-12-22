/*
 * tls_server.c - Servidor TLS 1.3 Instrumentado (Single/Multi-Thread)
 * Projeto de TCC (BCC - UFPR): Avaliacao Comparativa do Handshake TLS 1.3 com ML-KEM
 *
 * Controles experimentais:
 *   - Forca estritamente TLS 1.3 (sem fallback, sem Session Tickets, sem cache de sessao)
 *   - Carrega cadeia completa (Leaf + Intermediate CA) via SSL_CTX_use_certificate_chain_file
 *   - Suporta certificados ECDSA (P-256/P-384) e ML-DSA (44/65) via OpenSSL 3.5+
 *   - Callback ALPN aceitando h2 e http/1.1 (pareado com --client-profile web)
 *   - TCP_NODELAY = 1 em todas as conexoes
 *   - Suporte multi-thread real (--threads <T>) com SO_REUSEPORT
 *   - Telemetria pos-handshake de 16 B (magic + server_cpu_ns) quando !throughput_mode
 *   - Streaming deterministico de --payload-bytes <N> para medicao TTFB vs TTLB
 */

#include "common.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <sys/socket.h>

static volatile sig_atomic_t g_stop = 0;
static atomic_long g_served = 0;

static void handle_sig(int sig) {
    (void)sig;
    g_stop = 1;
}

/* Lista ALPN em formato wire-length: "h2" e "http/1.1" */
static const unsigned char SERVER_ALPN_PROTOS[] = {
    2, 'h', '2',
    8, 'h', 't', 't', 'p', '/', '1', '.', '1'
};

static int alpn_select_cb(SSL *ssl,
                          const unsigned char **out,
                          unsigned char *outlen,
                          const unsigned char *in,
                          unsigned int inlen,
                          void *arg)
{
    (void)ssl;
    (void)arg;
    if (SSL_select_next_proto((unsigned char **)out, outlen,
                              SERVER_ALPN_PROTOS, sizeof(SERVER_ALPN_PROTOS),
                              in, inlen) == OPENSSL_NPN_NEGOTIATED) {
        return SSL_TLSEXT_ERR_OK;
    }
    return SSL_TLSEXT_ERR_NOACK;
}

static int ssl_write_all(SSL *ssl, const unsigned char *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int chunk = (len - sent > 16384U) ? 16384 : (int)(len - sent);
        int w = SSL_write(ssl, buf + sent, chunk);
        if (w <= 0) {
            return -1;
        }
        sent += (size_t)w;
    }
    return 0;
}

typedef struct {
    int thread_id;
    const char *bind_ip;
    int port;
    SSL_CTX *ctx;
    int throughput_mode;
    long max_conns;
    size_t payload_bytes;
    const unsigned char *payload_buf;
} worker_arg_t;

static int create_listen_socket(const char *bind_ip, int port) {
    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) {
        perror("socket");
        return -1;
    }

    int one = 1;
    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#endif

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, bind_ip, &addr.sin_addr) <= 0) {
        perror("inet_pton");
        close(listen_fd);
        return -1;
    }

    if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(listen_fd);
        return -1;
    }

    if (listen(listen_fd, 4096) < 0) {
        perror("listen");
        close(listen_fd);
        return -1;
    }
    return listen_fd;
}

static void *worker_main(void *arg) {
    worker_arg_t *wa = (worker_arg_t *)arg;
    int listen_fd = create_listen_socket(wa->bind_ip, wa->port);
    if (listen_fd < 0) {
        return NULL;
    }

    int one = 1;
    struct pollfd pfd;
    pfd.fd = listen_fd;
    pfd.events = POLLIN;

    while (!g_stop && (wa->max_conns == 0 || atomic_load_explicit(&g_served, memory_order_relaxed) < wa->max_conns)) {
        int prc = poll(&pfd, 1, 100);
        if (prc <= 0) {
            if (prc < 0 && errno != EINTR) {
                perror("poll");
                break;
            }
            continue;
        }

        struct sockaddr_in cli_addr;
        socklen_t cli_len = sizeof(cli_addr);
        int cli_fd = accept(listen_fd, (struct sockaddr *)&cli_addr, &cli_len);
        if (cli_fd < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            perror("accept");
            break;
        }

        setsockopt(cli_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

        SSL *ssl = SSL_new(wa->ctx);
        if (!ssl) {
            close(cli_fd);
            continue;
        }
        SSL_set_fd(ssl, cli_fd);

        uint64_t cpu_t0 = now_thread_cpu_ns();
        int ret = SSL_accept(ssl);
        uint64_t cpu_t1 = now_thread_cpu_ns();

        if (ret == 1) {
            if (!wa->throughput_mode) {
                tls_telemetry_msg_t msg;
                msg.magic = TELEMETRY_MAGIC;
                msg.server_cpu_ns = cpu_t1 - cpu_t0;
                if (ssl_write_all(ssl, (const unsigned char *)&msg, sizeof(msg)) == 0 &&
                    wa->payload_bytes > 0 && wa->payload_buf != NULL) {
                    (void)ssl_write_all(ssl, wa->payload_buf, wa->payload_bytes);
                }
            }
            SSL_shutdown(ssl);
            atomic_fetch_add_explicit(&g_served, 1, memory_order_relaxed);
        } else {
            ERR_clear_error();
        }

        SSL_free(ssl);
        close(cli_fd);
    }

    close(listen_fd);
    return NULL;
}

static void print_usage(const char *prog) {
    fprintf(stderr,
            "Uso: %s [--bind <ip>] [--port <porta>] [--cert <chain_ou_server.pem>] "
            "[--key <server.key>] [--groups <lista_grupos>] "
            "[--provider <default|oqsprovider>] [--threads <T>] "
            "[--payload-bytes <N>] [--throughput-mode] [--max-conns <M>]\n",
            prog);
}

int main(int argc, char **argv) {
    const char *bind_ip = "0.0.0.0";
    int port = 8443;
    const char *cert_file = "certs/chain_ecdsa_p256.pem";
    const char *key_file = "certs/server_ecdsa_p256.key";
    const char *groups_list = NULL;
    const char *provider_arg = "default";
    int threads = 1;
    int throughput_mode = 0;
    long max_conns = 0;
    size_t payload_bytes = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--bind") == 0 && i + 1 < argc) {
            bind_ip = argv[++i];
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            port = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--cert") == 0 && i + 1 < argc) {
            cert_file = argv[++i];
        } else if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) {
            key_file = argv[++i];
        } else if (strcmp(argv[i], "--groups") == 0 && i + 1 < argc) {
            groups_list = argv[++i];
        } else if (strcmp(argv[i], "--provider") == 0 && i + 1 < argc) {
            provider_arg = argv[++i];
        } else if (strcmp(argv[i], "--threads") == 0 && i + 1 < argc) {
            threads = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--payload-bytes") == 0 && i + 1 < argc) {
            long val = atol(argv[++i]);
            payload_bytes = (val > 0) ? (size_t)val : 0;
        } else if (strcmp(argv[i], "--throughput-mode") == 0) {
            throughput_mode = 1;
        } else if (strcmp(argv[i], "--max-conns") == 0 && i + 1 < argc) {
            max_conns = atol(argv[++i]);
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage(argv[0]);
            return 0;
        } else {
            print_usage(argv[0]);
            return 1;
        }
    }

    if (threads < 1) threads = 1;
    if (threads > 64) threads = 64;

    unsigned char *payload_buf = NULL;
    if (payload_bytes > 0) {
        payload_buf = malloc(payload_bytes);
        if (!payload_buf) {
            perror("malloc payload_buf");
            return 1;
        }
        /* Padrao deterministico nao-nulo (evita otimizacoes artificiais de compressao) */
        for (size_t i = 0; i < payload_bytes; i++) {
            payload_buf[i] = (unsigned char)((i * 37U + 17U) & 0xFFU);
        }
    }

    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_sig;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    provider_env_t penv;
    if (init_openssl_providers(provider_arg, &penv) != 0) {
        free(payload_buf);
        return 1;
    }

    SSL_CTX *ctx = SSL_CTX_new_ex(NULL, penv.propquery, TLS_server_method());
    if (!ctx) {
        fprintf(stderr, "[ERRO] Falha em SSL_CTX_new_ex.\n");
        ERR_print_errors_fp(stderr);
        cleanup_openssl_providers(&penv);
        free(payload_buf);
        return 1;
    }

    /* Forca exclusivamente TLS 1.3 e desativa Session Tickets e cache */
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET | SSL_OP_NO_COMPRESSION);
    SSL_CTX_set_num_tickets(ctx, 0);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_alpn_select_cb(ctx, alpn_select_cb, NULL);

    /* Carrega folha + intermediaria quando fornecido chain_*.pem (ou apenas folha se leaf-only) */
    if (SSL_CTX_use_certificate_chain_file(ctx, cert_file) <= 0 ||
        SSL_CTX_use_PrivateKey_file(ctx, key_file, SSL_FILETYPE_PEM) <= 0 ||
        SSL_CTX_check_private_key(ctx) <= 0) {
        fprintf(stderr, "[ERRO] Falha ao carregar cadeia/chave (%s / %s).\n",
                cert_file, key_file);
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        cleanup_openssl_providers(&penv);
        free(payload_buf);
        return 1;
    }

    const char *default_all_groups = penv.oqs_loaded
        ? "X25519:secp256r1:secp384r1:"
          "oqs_mlkem512:oqs_mlkem768:oqs_mlkem1024:"
          "x25519_mlkem768:p256_mlkem768:p384_mlkem1024:"
          "MLKEM512:MLKEM768:MLKEM1024:"
          "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024"
        : "X25519:secp256r1:secp384r1:MLKEM512:MLKEM768:MLKEM1024:"
          "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024";

    const char *effective_groups = groups_list ? groups_list : default_all_groups;
    if (SSL_CTX_set1_groups_list(ctx, effective_groups) <= 0) {
        fprintf(stderr, "[ERRO] Falha ao configurar grupos TLS: %s\n", effective_groups);
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        cleanup_openssl_providers(&penv);
        free(payload_buf);
        return 1;
    }

    fprintf(stderr,
            "[TLS_SERVER] Escutando em %s:%d (provider=%s, oqs_loaded=%d, threads=%d, "
            "throughput=%d, payload=%zu, cert=%s)\n",
            bind_ip, port, provider_arg, penv.oqs_loaded, threads,
            throughput_mode, payload_bytes, cert_file);
    fflush(stderr);

    if (threads == 1) {
        worker_arg_t wa = {
            .thread_id = 0,
            .bind_ip = bind_ip,
            .port = port,
            .ctx = ctx,
            .throughput_mode = throughput_mode,
            .max_conns = max_conns,
            .payload_bytes = payload_bytes,
            .payload_buf = payload_buf
        };
        worker_main(&wa);
    } else {
        pthread_t *tids = calloc((size_t)threads, sizeof(pthread_t));
        worker_arg_t *wargs = calloc((size_t)threads, sizeof(worker_arg_t));
        if (!tids || !wargs) {
            perror("calloc");
            free(tids);
            free(wargs);
            SSL_CTX_free(ctx);
            cleanup_openssl_providers(&penv);
            free(payload_buf);
            return 1;
        }
        for (int t = 0; t < threads; t++) {
            wargs[t].thread_id = t;
            wargs[t].bind_ip = bind_ip;
            wargs[t].port = port;
            wargs[t].ctx = ctx;
            wargs[t].throughput_mode = throughput_mode;
            wargs[t].max_conns = max_conns;
            wargs[t].payload_bytes = payload_bytes;
            wargs[t].payload_buf = payload_buf;
            if (pthread_create(&tids[t], NULL, worker_main, &wargs[t]) != 0) {
                perror("pthread_create");
                g_stop = 1;
                for (int j = 0; j < t; j++) pthread_join(tids[j], NULL);
                free(tids);
                free(wargs);
                SSL_CTX_free(ctx);
                cleanup_openssl_providers(&penv);
                free(payload_buf);
                return 1;
            }
        }
        for (int t = 0; t < threads; t++) {
            pthread_join(tids[t], NULL);
        }
        free(tids);
        free(wargs);
    }

    SSL_CTX_free(ctx);
    cleanup_openssl_providers(&penv);
    free(payload_buf);
    return 0;
}
