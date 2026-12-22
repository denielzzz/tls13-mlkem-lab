/*
 * kem_microbench.c - Camada 1: Microbenchmark Criptografico White-Box (CPU / Ciclos)
 * Projeto de TCC (BCC - UFPR): Avaliacao Comparativa do Handshake TLS 1.3 com ML-KEM
 *
 * Mede com resolucao de nanossegundos (CLOCK_THREAD_CPUTIME_ID) e ciclos de clock
 * serializados (__rdtscp) as tres fases criptograficas isomorficas ao TLS 1.3:
 *   1. KeyGen (Geracao de par de chaves efemero do cliente para o ClientHello)
 *   2. Encaps (Encapsulamento KEM ou KeyGen+Derive ECDHE do servidor para o ServerHello)
 *   3. Decaps (Decapsulamento KEM ou Derive ECDHE do cliente apos o ServerHello)
 *
 * Suporta --rounds <R> com embaralhamento deterministico por rodada (blocos
 * aleatorizados intercalados), mitigando deriva termica e variacoes de DVFS.
 */

#include "common.h"

static EVP_PKEY *generate_single_key(const char *alg_name, const char *curve_name, const char *propq) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, alg_name, propq);
    if (!ctx) return NULL;

    EVP_PKEY *pkey = NULL;
    if (EVP_PKEY_keygen_init(ctx) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        return NULL;
    }

    if (curve_name) {
        OSSL_PARAM params[2];
        params[0] = OSSL_PARAM_construct_utf8_string(
            OSSL_PKEY_PARAM_GROUP_NAME, (char *)curve_name, 0);
        params[1] = OSSL_PARAM_construct_end();
        if (EVP_PKEY_CTX_set_params(ctx, params) <= 0) {
            EVP_PKEY_CTX_free(ctx);
            return NULL;
        }
    }

    if (EVP_PKEY_keygen(ctx, &pkey) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        return NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

static size_t get_pubkey_size(EVP_PKEY *pkey, size_t fallback) {
    size_t len = 0;
    if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, NULL, 0, &len) == 1 && len > 0) {
        return len;
    }
    if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0, &len) == 1 && len > 0) {
        return len;
    }
    return fallback;
}

static int run_group_benchmark(
    const kem_group_info_t *grp,
    const provider_env_t *penv,
    const char *provider_label,
    int round_id,
    int iter_offset,
    int warmup,
    int iterations,
    FILE *csv_fp)
{
    /* Property query estrita para KEMs (sem fallback silencioso entre provedores). */
    const char *propq = penv->propquery;
    if (grp->mech_type == MECH_KEM_NATIVE) {
        propq = penv->prefer_oqs ? "provider=oqsprovider" : "provider=default";
    }
    const char *evp_name = penv->prefer_oqs ? grp->evp_name_oqs : grp->evp_name_default;

    if (grp->mech_type == MECH_KEM_NATIVE) {
        EVP_PKEY_CTX *test_ctx = EVP_PKEY_CTX_new_from_name(NULL, evp_name, propq);
        if (!test_ctx) {
            ERR_clear_error();
            fprintf(stderr, "[AVISO] Algoritmo %s (%s) indisponivel em %s.\n",
                    grp->canonical_name, evp_name, propq);
            return -1;
        }
        EVP_PKEY_CTX_free(test_ctx);
    }

    int total_runs = warmup + iterations;
    unsigned char ct_buf[8192];
    unsigned char ss_srv[256];
    unsigned char ss_cli[256];

    for (int i = 0; i < total_runs; i++) {
        uint64_t t0_ns, t1_ns, c0, c1;
        uint64_t keygen_ns = 0, encaps_ns = 0, decaps_ns = 0;
        uint64_t keygen_cyc = 0, encaps_cyc = 0, decaps_cyc = 0;
        size_t pk_len = grp->expected_pk_bytes;
        size_t ct_len = grp->expected_ct_bytes;
        size_t ss_len = grp->expected_ss_bytes;

        if (grp->mech_type == MECH_ECDH_RAW || grp->mech_type == MECH_ECDH_CURVE) {
            const char *curve = (grp->mech_type == MECH_ECDH_CURVE) ? grp->ec_curve_name : NULL;

            t0_ns = now_thread_cpu_ns();
            c0 = read_tsc_serialized();
            EVP_PKEY *cli_key = generate_single_key(evp_name, curve, propq);
            c1 = read_tsc_serialized();
            t1_ns = now_thread_cpu_ns();
            if (!cli_key) return -1;
            keygen_ns = t1_ns - t0_ns;
            keygen_cyc = c1 - c0;
            pk_len = get_pubkey_size(cli_key, grp->expected_pk_bytes);

            t0_ns = now_thread_cpu_ns();
            c0 = read_tsc_serialized();
            EVP_PKEY *srv_key = generate_single_key(evp_name, curve, propq);
            if (!srv_key) {
                EVP_PKEY_free(cli_key);
                return -1;
            }
            EVP_PKEY_CTX *dctx_srv = EVP_PKEY_CTX_new_from_pkey(NULL, srv_key, propq);
            size_t srv_ss_len = sizeof(ss_srv);
            if (!dctx_srv ||
                EVP_PKEY_derive_init(dctx_srv) <= 0 ||
                EVP_PKEY_derive_set_peer(dctx_srv, cli_key) <= 0 ||
                EVP_PKEY_derive(dctx_srv, ss_srv, &srv_ss_len) <= 0) {
                EVP_PKEY_CTX_free(dctx_srv);
                EVP_PKEY_free(srv_key);
                EVP_PKEY_free(cli_key);
                return -1;
            }
            EVP_PKEY_CTX_free(dctx_srv);
            c1 = read_tsc_serialized();
            t1_ns = now_thread_cpu_ns();
            encaps_ns = t1_ns - t0_ns;
            encaps_cyc = c1 - c0;
            ct_len = get_pubkey_size(srv_key, grp->expected_ct_bytes);
            ss_len = srv_ss_len;

            t0_ns = now_thread_cpu_ns();
            c0 = read_tsc_serialized();
            EVP_PKEY_CTX *dctx_cli = EVP_PKEY_CTX_new_from_pkey(NULL, cli_key, propq);
            size_t cli_ss_len = sizeof(ss_cli);
            if (!dctx_cli ||
                EVP_PKEY_derive_init(dctx_cli) <= 0 ||
                EVP_PKEY_derive_set_peer(dctx_cli, srv_key) <= 0 ||
                EVP_PKEY_derive(dctx_cli, ss_cli, &cli_ss_len) <= 0) {
                EVP_PKEY_CTX_free(dctx_cli);
                EVP_PKEY_free(srv_key);
                EVP_PKEY_free(cli_key);
                return -1;
            }
            EVP_PKEY_CTX_free(dctx_cli);
            c1 = read_tsc_serialized();
            t1_ns = now_thread_cpu_ns();
            decaps_ns = t1_ns - t0_ns;
            decaps_cyc = c1 - c0;

            if (srv_ss_len != cli_ss_len || memcmp(ss_srv, ss_cli, srv_ss_len) != 0) {
                fprintf(stderr, "[ERRO] Divergencia de segredo compartilhado em %s!\n",
                        grp->canonical_name);
                EVP_PKEY_free(srv_key);
                EVP_PKEY_free(cli_key);
                return -1;
            }
            EVP_PKEY_free(srv_key);
            EVP_PKEY_free(cli_key);

        } else {
            t0_ns = now_thread_cpu_ns();
            c0 = read_tsc_serialized();
            EVP_PKEY *kem_key = generate_single_key(evp_name, NULL, propq);
            c1 = read_tsc_serialized();
            t1_ns = now_thread_cpu_ns();
            if (!kem_key) {
                fprintf(stderr, "[ERRO] Falha em KeyGen para %s (%s)\n",
                        grp->canonical_name, evp_name);
                ERR_print_errors_fp(stderr);
                return -1;
            }
            keygen_ns = t1_ns - t0_ns;
            keygen_cyc = c1 - c0;
            pk_len = get_pubkey_size(kem_key, grp->expected_pk_bytes);

            t0_ns = now_thread_cpu_ns();
            c0 = read_tsc_serialized();
            EVP_PKEY_CTX *ectx = EVP_PKEY_CTX_new_from_pkey(NULL, kem_key, propq);
            size_t out_ct_len = sizeof(ct_buf);
            size_t out_ss_len = sizeof(ss_srv);
            if (!ectx ||
                EVP_PKEY_encapsulate_init(ectx, NULL) <= 0 ||
                EVP_PKEY_encapsulate(ectx, ct_buf, &out_ct_len, ss_srv, &out_ss_len) <= 0) {
                fprintf(stderr, "[ERRO] Falha em Encaps para %s\n", grp->canonical_name);
                ERR_print_errors_fp(stderr);
                EVP_PKEY_CTX_free(ectx);
                EVP_PKEY_free(kem_key);
                return -1;
            }
            EVP_PKEY_CTX_free(ectx);
            c1 = read_tsc_serialized();
            t1_ns = now_thread_cpu_ns();
            encaps_ns = t1_ns - t0_ns;
            encaps_cyc = c1 - c0;
            ct_len = out_ct_len;
            ss_len = out_ss_len;

            t0_ns = now_thread_cpu_ns();
            c0 = read_tsc_serialized();
            EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new_from_pkey(NULL, kem_key, propq);
            size_t cli_ss_len = sizeof(ss_cli);
            if (!dctx ||
                EVP_PKEY_decapsulate_init(dctx, NULL) <= 0 ||
                EVP_PKEY_decapsulate(dctx, ss_cli, &cli_ss_len, ct_buf, out_ct_len) <= 0) {
                fprintf(stderr, "[ERRO] Falha em Decaps para %s\n", grp->canonical_name);
                ERR_print_errors_fp(stderr);
                EVP_PKEY_CTX_free(dctx);
                EVP_PKEY_free(kem_key);
                return -1;
            }
            EVP_PKEY_CTX_free(dctx);
            c1 = read_tsc_serialized();
            t1_ns = now_thread_cpu_ns();
            decaps_ns = t1_ns - t0_ns;
            decaps_cyc = c1 - c0;

            if (out_ss_len != cli_ss_len || memcmp(ss_srv, ss_cli, out_ss_len) != 0) {
                fprintf(stderr, "[ERRO] Divergencia de segredo compartilhado KEM em %s!\n",
                        grp->canonical_name);
                EVP_PKEY_free(kem_key);
                return -1;
            }
            EVP_PKEY_free(kem_key);
        }

        if (i >= warmup) {
            int iter_idx = iter_offset + (i - warmup) + 1;
            fprintf(csv_fp, "%d,%d,%s,%s,%d,%s,KeyGen,%.3f,%" PRIu64 ",%zu,%zu,%zu\n",
                    round_id, iter_idx, grp->canonical_name, provider_label, grp->nist_level,
                    grp->category, (double)keygen_ns / 1000.0, keygen_cyc, pk_len, ct_len, ss_len);
            fprintf(csv_fp, "%d,%d,%s,%s,%d,%s,Encaps,%.3f,%" PRIu64 ",%zu,%zu,%zu\n",
                    round_id, iter_idx, grp->canonical_name, provider_label, grp->nist_level,
                    grp->category, (double)encaps_ns / 1000.0, encaps_cyc, pk_len, ct_len, ss_len);
            fprintf(csv_fp, "%d,%d,%s,%s,%d,%s,Decaps,%.3f,%" PRIu64 ",%zu,%zu,%zu\n",
                    round_id, iter_idx, grp->canonical_name, provider_label, grp->nist_level,
                    grp->category, (double)decaps_ns / 1000.0, decaps_cyc, pk_len, ct_len, ss_len);
        }
    }
    return 0;
}

static uint32_t xorshift32(uint32_t *state) {
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

static void print_usage(const char *prog) {
    fprintf(stderr,
            "Uso: %s [--alg <nome|all>] [--provider <default|oqsprovider>] "
            "[--warmup <W>] [--iterations <N>] [--rounds <R>] [--seed <S>] [--csv <arquivo>]\n",
            prog);
}

int main(int argc, char **argv) {
    const char *alg_arg = "all";
    const char *provider_arg = "default";
    const char *csv_path = NULL;
    int warmup = 100;
    int iterations = 1000;
    int rounds = 5;
    uint32_t seed = 20261222U;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--alg") == 0 && i + 1 < argc) {
            alg_arg = argv[++i];
        } else if (strcmp(argv[i], "--provider") == 0 && i + 1 < argc) {
            provider_arg = argv[++i];
        } else if (strcmp(argv[i], "--warmup") == 0 && i + 1 < argc) {
            warmup = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--iterations") == 0 && i + 1 < argc) {
            iterations = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--rounds") == 0 && i + 1 < argc) {
            rounds = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--seed") == 0 && i + 1 < argc) {
            seed = (uint32_t)strtoul(argv[++i], NULL, 10);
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

    if (rounds < 1) rounds = 1;
    if (iterations < rounds) rounds = iterations > 0 ? iterations : 1;

    provider_env_t penv;
    if (init_openssl_providers(provider_arg, &penv) != 0) {
        return 1;
    }
    const char *effective_prov = penv.prefer_oqs ? "oqsprovider" : "default";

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

    if (need_header) {
        fprintf(csv_fp,
                "block_id,iteration,algorithm,provider,nist_level,category,operation,"
                "time_us,cpu_cycles,pk_bytes,ct_bytes,ss_bytes\n");
    }

    int rc = 0;
    int base_iters = iterations / rounds;
    int rem_iters = iterations % rounds;
    uint32_t rng_state = seed ? seed : 20261222U;

    for (int r = 0; r < rounds; r++) {
        int r_iters = base_iters + (r == rounds - 1 ? rem_iters : 0);
        int r_offset = r * base_iters;
        int r_warmup = (r == 0) ? warmup : (warmup > 20 ? 20 : warmup);

        if (strcasecmp(alg_arg, "all") == 0) {
            size_t order[NUM_KEM_GROUPS];
            for (size_t k = 0; k < NUM_KEM_GROUPS; k++) order[k] = k;
            /* Fisher-Yates para blocos aleatorizados intercalados */
            for (size_t k = NUM_KEM_GROUPS - 1; k > 0; k--) {
                size_t j = xorshift32(&rng_state) % (k + 1);
                size_t tmp = order[k];
                order[k] = order[j];
                order[j] = tmp;
            }
            for (size_t k = 0; k < NUM_KEM_GROUPS; k++) {
                if (run_group_benchmark(&KEM_GROUPS[order[k]], &penv, effective_prov,
                                        r + 1, r_offset, r_warmup, r_iters, csv_fp) != 0) {
                    rc = 1;
                }
            }
        } else {
            const kem_group_info_t *grp = find_kem_group(alg_arg);
            if (!grp) {
                fprintf(stderr, "[ERRO] Algoritmo '%s' nao encontrado na matriz.\n", alg_arg);
                rc = 1;
                break;
            }
            if (run_group_benchmark(grp, &penv, effective_prov,
                                    r + 1, r_offset, r_warmup, r_iters, csv_fp) != 0) {
                rc = 1;
            }
        }
    }

    if (csv_fp != stdout) {
        fclose(csv_fp);
    }
    cleanup_openssl_providers(&penv);
    return rc;
}
