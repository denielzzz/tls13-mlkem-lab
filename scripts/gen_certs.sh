#!/usr/bin/env bash
# ==============================================================================
# gen_certs.sh - PKI de 3 Niveis (Root CA -> Intermediate CA -> Server Leaf)
# Projeto de TCC (BCC - UFPR): Avaliacao Comparativa do Handshake TLS 1.3 com ML-KEM
#
# Gera cadeias completas para 4 algoritmos (compativel com OpenSSL 3.5+):
#   1. ecdsa_p256: prime256v1 + SHA-256
#   2. ecdsa_p384: secp384r1 + SHA-384
#   3. mldsa44:    ML-DSA-44 (FIPS 204)
#   4. mldsa65:    ML-DSA-65 (FIPS 204)
#
# Arquivos produzidos por algoritmo <alg>:
#   ca_<alg>.crt / ca_<alg>.key         - Root CA (ancora de confianca)
#   int_<alg>.crt / int_<alg>.key       - Intermediate CA (CA:TRUE, pathlen:0)
#   ca_bundle_<alg>.crt                 - Intermediate + Root (somente para teste leaf-only)
#   server_<alg>.crt / server_<alg>.key - Certificado folha do servidor
#   chain_<alg>.pem                     - Folha + Intermediaria (implantacao HTTPS real)
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
CERT_DIR="${1:-${LAB_DIR}/certs}"
FORCE="${FORCE:-0}"
IW10_BYTES=14480

mkdir -p "${CERT_DIR}"

write_ca_ext() {
    local ext_file="$1"
    cat > "${ext_file}" <<EOF
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
EOF
}

write_int_ext() {
    local ext_file="$1"
    cat > "${ext_file}" <<EOF
authorityKeyIdentifier = keyid,issuer
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
EOF
}

write_leaf_ext() {
    local ext_file="$1"
    cat > "${ext_file}" <<EOF
authorityKeyIdentifier = keyid,issuer
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
subjectAltName = @alt_names

[alt_names]
DNS.1 = localhost
DNS.2 = servicos.portal.ufpr.br
IP.1 = 127.0.0.1
IP.2 = 10.200.1.2
EOF
}

print_and_record_sizes() {
    local label="$1"
    local slug="$2"
    local ca_crt="${CERT_DIR}/ca_${slug}.crt"
    local int_crt="${CERT_DIR}/int_${slug}.crt"
    local srv_crt="${CERT_DIR}/server_${slug}.crt"
    local chain_pem="${CERT_DIR}/chain_${slug}.pem"

    local ca_der int_der srv_der chain_der srv_pem int_pem chain_pem_sz exceeds_iw10
    ca_der=$(openssl x509 -in "${ca_crt}" -outform DER | wc -c)
    int_der=$(openssl x509 -in "${int_crt}" -outform DER | wc -c)
    srv_der=$(openssl x509 -in "${srv_crt}" -outform DER | wc -c)
    chain_der=$((srv_der + int_der))
    srv_pem=$(wc -c < "${srv_crt}")
    int_pem=$(wc -c < "${int_crt}")
    chain_pem_sz=$(wc -c < "${chain_pem}")
    if (( chain_der > IW10_BYTES )); then
        exceeds_iw10="SIM (> ${IW10_BYTES} B)"
    else
        exceeds_iw10="nao (<= ${IW10_BYTES} B)"
    fi
    echo "  [${label}] Leaf DER: ${srv_der} B | Int DER: ${int_der} B | Root DER: ${ca_der} B | Chain(L+I) DER: ${chain_der} B | IW10: ${exceeds_iw10} | Chain PEM: ${chain_pem_sz} B"

    python3 -c "
import json, pathlib
p = pathlib.Path('${CERT_DIR}/cert_sizes.json')
data = json.loads(p.read_text()) if p.exists() else {}
data['${label}'] = {
    'slug': '${slug}',
    'root_der_bytes': ${ca_der},
    'intermediate_der_bytes': ${int_der},
    'leaf_der_bytes': ${srv_der},
    'chain_der_bytes': ${chain_der},
    'leaf_pem_bytes': ${srv_pem},
    'intermediate_pem_bytes': ${int_pem},
    'chain_pem_bytes': ${chain_pem_sz},
    'iw10_limit_bytes': ${IW10_BYTES},
    'chain_exceeds_iw10': ${chain_der} > ${IW10_BYTES},
}
p.write_text(json.dumps(data, indent=2) + '\n')
"
}

gen_key() {
    local kind="$1"
    local param="$2"
    local out_key="$3"
    if [[ "${kind}" == "ec" ]]; then
        openssl ecparam -name "${param}" -genkey -noout -out "${out_key}"
    else
        openssl genpkey -algorithm "${param}" -out "${out_key}"
    fi
}

generate_chain() {
    local label="$1"
    local slug="$2"
    local kind="$3"      # ec | mldsa
    local param="$4"     # prime256v1 | secp384r1 | ML-DSA-44 | ML-DSA-65
    local digest_opt="$5" # "-SHA256" | "-SHA384" | ""

    local ca_key="${CERT_DIR}/ca_${slug}.key"
    local ca_crt="${CERT_DIR}/ca_${slug}.crt"
    local int_key="${CERT_DIR}/int_${slug}.key"
    local int_crt="${CERT_DIR}/int_${slug}.crt"
    local bundle_crt="${CERT_DIR}/ca_bundle_${slug}.crt"
    local srv_key="${CERT_DIR}/server_${slug}.key"
    local srv_crt="${CERT_DIR}/server_${slug}.crt"
    local chain_pem="${CERT_DIR}/chain_${slug}.pem"

    if [[ -f "${ca_crt}" && -f "${int_crt}" && -f "${srv_crt}" && -f "${chain_pem}" && -f "${srv_key}" && "${FORCE}" != "1" ]]; then
        echo "[gen_certs] ${label} (3 niveis) ja existe em ${CERT_DIR}."
        print_and_record_sizes "${label}" "${slug}"
        return 0
    fi

    echo "[gen_certs] Gerando cadeia 3 niveis para ${label} (${param})..."
    local tmp_dir
    tmp_dir=$(mktemp -d)
    trap 'rm -rf "${tmp_dir}"' RETURN

    write_ca_ext "${tmp_dir}/root.ext"
    write_int_ext "${tmp_dir}/int.ext"
    write_leaf_ext "${tmp_dir}/leaf.ext"

    local dflags=()
    if [[ -n "${digest_opt}" ]]; then
        dflags+=("${digest_opt}")
    fi

    # 1. Root CA
    gen_key "${kind}" "${param}" "${ca_key}"
    openssl req -new -nodes "${dflags[@]}" \
        -key "${ca_key}" \
        -subj "/C=BR/ST=PR/L=Curitiba/O=UFPR-DINF/OU=TCC-PQC/CN=UFPR-TCC-Root-CA-${label}" \
        -out "${tmp_dir}/root.csr"
    openssl x509 -req "${dflags[@]}" \
        -in "${tmp_dir}/root.csr" \
        -signkey "${ca_key}" \
        -days 3650 \
        -extfile "${tmp_dir}/root.ext" \
        -out "${ca_crt}" 2>/dev/null

    # 2. Intermediate CA (assinada pela Root CA)
    gen_key "${kind}" "${param}" "${int_key}"
    openssl req -new -nodes "${dflags[@]}" \
        -key "${int_key}" \
        -subj "/C=BR/ST=PR/L=Curitiba/O=UFPR-DINF/OU=TCC-PQC/CN=UFPR-TCC-Intermediate-CA-${label}" \
        -out "${tmp_dir}/int.csr"
    openssl x509 -req "${dflags[@]}" \
        -in "${tmp_dir}/int.csr" \
        -CA "${ca_crt}" \
        -CAkey "${ca_key}" \
        -CAcreateserial \
        -CAserial "${tmp_dir}/root.srl" \
        -days 1825 \
        -extfile "${tmp_dir}/int.ext" \
        -out "${int_crt}" 2>/dev/null

    # 3. Server Leaf (assinado pela Intermediate CA)
    gen_key "${kind}" "${param}" "${srv_key}"
    openssl req -new -nodes "${dflags[@]}" \
        -key "${srv_key}" \
        -subj "/C=BR/ST=PR/L=Curitiba/O=UFPR-DINF/OU=TCC-PQC/CN=servicos.portal.ufpr.br" \
        -out "${tmp_dir}/leaf.csr"
    openssl x509 -req "${dflags[@]}" \
        -in "${tmp_dir}/leaf.csr" \
        -CA "${int_crt}" \
        -CAkey "${int_key}" \
        -CAcreateserial \
        -CAserial "${tmp_dir}/int.srl" \
        -days 365 \
        -extfile "${tmp_dir}/leaf.ext" \
        -out "${srv_crt}" 2>/dev/null

    # Cadeia enviada pelo servidor (Leaf + Intermediate CA)
    cat "${srv_crt}" "${int_crt}" > "${chain_pem}"
    # Bundle para verificacao estrita quando o servidor envia apenas leaf
    cat "${int_crt}" "${ca_crt}" > "${bundle_crt}"

    # Verifica integridade criptografica da cadeia completa
    openssl verify -CAfile "${ca_crt}" -untrusted "${int_crt}" "${srv_crt}" >/dev/null

    chmod 600 "${ca_key}" "${int_key}" "${srv_key}"
    chmod 644 "${ca_crt}" "${int_crt}" "${bundle_crt}" "${srv_crt}" "${chain_pem}"

    rm -rf "${tmp_dir}"
    trap - RETURN

    print_and_record_sizes "${label}" "${slug}"
}

rm -f "${CERT_DIR}/cert_sizes.json"

generate_chain "ECDSA-P256" "ecdsa_p256" "ec"    "prime256v1" "-SHA256"
generate_chain "ECDSA-P384" "ecdsa_p384" "ec"    "secp384r1"  "-SHA384"
generate_chain "ML-DSA-44"  "mldsa44"    "mldsa" "ML-DSA-44"  ""
generate_chain "ML-DSA-65"  "mldsa65"    "mldsa" "ML-DSA-65"  ""

echo "[gen_certs] Todas as 4 cadeias PKI (Root -> Intermediate -> Leaf) verificadas em ${CERT_DIR}."
