#ifndef TCC_LAB_COMMON_H
#define TCC_LAB_COMMON_H

#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#if defined(__x86_64__) || defined(_M_X64)
#include <x86intrin.h>
#endif

#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <openssl/ssl.h>

/* =========================================================================
 * Medicao de Tempo e Ciclos de Clock de Alta Precisao
 * ========================================================================= */

static inline uint64_t now_monotonic_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static inline uint64_t now_thread_cpu_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/* Usado exclusivamente em kem_microbench.c (execucao continua sem I/O). */
static inline uint64_t read_tsc_serialized(void) {
#if defined(__x86_64__) || defined(_M_X64)
    unsigned int aux = 0;
    return (uint64_t)__rdtscp(&aux);
#else
    return now_thread_cpu_ns();
#endif
}

/* =========================================================================
 * Tabela Simetrica dos 9 Grupos Padronizados de Troca de Chaves
 * (Classicos, ML-KEM FIPS 203 e Hibridos IETF/RFC)
 * ========================================================================= */

typedef enum {
    MECH_ECDH_RAW = 0,   /* X25519 via EVP_PKEY_derive */
    MECH_ECDH_CURVE = 1, /* EC (P-256, P-384) via EVP_PKEY_derive */
    MECH_KEM_NATIVE = 2  /* ML-KEM / Hybrid KEM via EVP_PKEY_encapsulate */
} kem_mech_type_t;

typedef struct {
    const char *canonical_name;    /* Nome canonico nos relatorios do TCC */
    const char *category;          /* Classical | PQC_Pure | Hybrid */
    int nist_level;                /* 1, 3 ou 5 */
    kem_mech_type_t mech_type;
    const char *evp_name_default;  /* Nome EVP no OpenSSL 3.5+ default provider */
    const char *evp_name_oqs;      /* Nome EVP no oqs-provider */
    const char *ec_curve_name;     /* Curva EC (quando aplicavel: P-256, P-384) */
    const char *tls_group_default; /* Nome do grupo TLS no OpenSSL 3.5+ default */
    const char *tls_group_oqs;     /* Nome do grupo TLS no oqs-provider */
    size_t expected_pk_bytes;
    size_t expected_ct_bytes;
    size_t expected_ss_bytes;
} kem_group_info_t;

static const kem_group_info_t KEM_GROUPS[] = {
    /* 1. Classicos (ECDHE Baseline) */
    {
        "X25519", "Classical", 1, MECH_ECDH_RAW,
        "X25519", "X25519", NULL,
        "X25519", "x25519",
        32, 32, 32
    },
    {
        "P-256", "Classical", 1, MECH_ECDH_CURVE,
        "EC", "EC", "P-256",
        "secp256r1", "secp256r1",
        65, 65, 32
    },
    {
        "P-384", "Classical", 3, MECH_ECDH_CURVE,
        "EC", "EC", "P-384",
        "secp384r1", "secp384r1",
        97, 97, 48
    },
    /* 2. Pos-Quanticos Puros (FIPS 203 - ML-KEM) */
    {
        "ML-KEM-512", "PQC_Pure", 1, MECH_KEM_NATIVE,
        "ML-KEM-512", "mlkem512", NULL,
        "MLKEM512", "oqs_mlkem512",
        800, 768, 32
    },
    {
        "ML-KEM-768", "PQC_Pure", 3, MECH_KEM_NATIVE,
        "ML-KEM-768", "mlkem768", NULL,
        "MLKEM768", "oqs_mlkem768",
        1184, 1088, 32
    },
    {
        "ML-KEM-1024", "PQC_Pure", 5, MECH_KEM_NATIVE,
        "ML-KEM-1024", "mlkem1024", NULL,
        "MLKEM1024", "oqs_mlkem1024",
        1568, 1568, 32
    },
    /* 3. Hibridos Padronizados */
    {
        "X25519MLKEM768", "Hybrid", 3, MECH_KEM_NATIVE,
        "X25519MLKEM768", "X25519MLKEM768", "X25519",
        "X25519MLKEM768", "x25519_mlkem768",
        1216, 1120, 64
    },
    {
        "SecP256r1MLKEM768", "Hybrid", 3, MECH_KEM_NATIVE,
        "SecP256r1MLKEM768", "SecP256r1MLKEM768", "P-256",
        "SecP256r1MLKEM768", "p256_mlkem768",
        1249, 1153, 64
    },
    {
        "SecP384r1MLKEM1024", "Hybrid", 5, MECH_KEM_NATIVE,
        "SecP384r1MLKEM1024", "SecP384r1MLKEM1024", "P-384",
        "SecP384r1MLKEM1024", "p384_mlkem1024",
        1665, 1665, 80
    }
};

#define NUM_KEM_GROUPS (sizeof(KEM_GROUPS) / sizeof(KEM_GROUPS[0]))

static inline const kem_group_info_t *find_kem_group(const char *name) {
    if (!name) return NULL;
    for (size_t i = 0; i < NUM_KEM_GROUPS; i++) {
        if (strcasecmp(name, KEM_GROUPS[i].canonical_name) == 0 ||
            strcasecmp(name, KEM_GROUPS[i].evp_name_default) == 0 ||
            strcasecmp(name, KEM_GROUPS[i].evp_name_oqs) == 0 ||
            strcasecmp(name, KEM_GROUPS[i].tls_group_default) == 0 ||
            strcasecmp(name, KEM_GROUPS[i].tls_group_oqs) == 0) {
            return &KEM_GROUPS[i];
        }
    }
    return NULL;
}

/* =========================================================================
 * Gerenciamento de Providers OpenSSL 3.5+ (default vs oqsprovider)
 * ========================================================================= */

typedef struct {
    OSSL_PROVIDER *prov_default;
    OSSL_PROVIDER *prov_oqs;
    int oqs_loaded;
    int prefer_oqs;
    const char *propquery;
} provider_env_t;

static inline int init_openssl_providers(const char *provider_mode, provider_env_t *env) {
    memset(env, 0, sizeof(*env));
    env->prov_default = OSSL_PROVIDER_load(NULL, "default");
    if (!env->prov_default) {
        fprintf(stderr, "[ERRO] Falha ao carregar OpenSSL 'default' provider.\n");
        ERR_print_errors_fp(stderr);
        return -1;
    }

    if (provider_mode && (strcasecmp(provider_mode, "oqsprovider") == 0 ||
                          strcasecmp(provider_mode, "oqs") == 0)) {
        env->prov_oqs = OSSL_PROVIDER_load(NULL, "oqsprovider");
        if (!env->prov_oqs) {
            ERR_clear_error();
            const char *alt_paths[] = {
                "/workspace/lib/ossl-modules",
                "lib/ossl-modules",
                "/usr/lib/x86_64-linux-gnu/ossl-modules",
                "/usr/local/lib64/ossl-modules",
                "/usr/local/lib/ossl-modules",
                NULL
            };
            for (int i = 0; alt_paths[i] != NULL; i++) {
                if (access(alt_paths[i], R_OK) == 0) {
                    OSSL_PROVIDER_set_default_search_path(NULL, alt_paths[i]);
                    env->prov_oqs = OSSL_PROVIDER_load(NULL, "oqsprovider");
                    if (env->prov_oqs) break;
                    ERR_clear_error();
                }
            }
        }
        env->oqs_loaded = (env->prov_oqs != NULL) ? 1 : 0;
        env->prefer_oqs = env->oqs_loaded;
        env->propquery = env->oqs_loaded ? "?provider=oqsprovider" : "?provider=default";
    } else {
        env->oqs_loaded = 0;
        env->prefer_oqs = 0;
        env->propquery = "?provider=default";
    }
    return 0;
}

static inline void cleanup_openssl_providers(provider_env_t *env) {
    if (env->prov_oqs) {
        OSSL_PROVIDER_unload(env->prov_oqs);
        env->prov_oqs = NULL;
    }
    if (env->prov_default) {
        OSSL_PROVIDER_unload(env->prov_default);
        env->prov_default = NULL;
    }
}

/* =========================================================================
 * Protocolo de Telemetria Pos-Handshake (Servidor -> Cliente): 16 bytes
 * ========================================================================= */

typedef struct {
    uint64_t magic;          /* 0x5443435546505231ULL ("TCCUFPR1") */
    uint64_t server_cpu_ns;  /* Tempo de CPU da thread do servidor no SSL_accept() */
} __attribute__((packed)) tls_telemetry_msg_t;

_Static_assert(sizeof(tls_telemetry_msg_t) == 16, "tls_telemetry_msg_t deve ter 16 bytes");

#define TELEMETRY_MAGIC 0x5443435546505231ULL

#endif /* TCC_LAB_COMMON_H */
