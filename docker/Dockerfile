# ==============================================================================
# Dockerfile — Testbed Reprodutível TLS 1.3 + ML-KEM (OpenSSL 3.5+ & oqs-provider)
# Projeto de TCC (BCC — UFPR): Avaliação Comparativa do Handshake TLS 1.3 com ML-KEM
#
# Características de Engenharia Experimental:
#   - Compila liboqs com aceleração vetorial AVX2, BMI2 e ADX habilitada
#     (-DOQS_DIST_BUILD=OFF -DOQS_USE_AVX2_INSTRUCTIONS=ON -DOQS_USE_BMI2_INSTRUCTIONS=ON)
#   - Compila o módulo oqs-provider (oqsprovider.so) compatível com OpenSSL 3.5+
#   - Instala iproute2 (tc/netem), ethtool (controle TSO/GSO), tcpdump, tshark e
#     stack científica Python (numpy, scipy, pandas, matplotlib, seaborn)
# ==============================================================================

FROM ubuntu:26.04

ENV DEBIAN_FRONTEND=noninteractive
ENV TZ=America/Sao_Paulo

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    ca-certificates \
    cmake \
    ethtool \
    git \
    iproute2 \
    iputils-ping \
    libssl-dev \
    ninja-build \
    openssl \
    pkg-config \
    python3 \
    python3-matplotlib \
    python3-numpy \
    python3-pandas \
    python3-scipy \
    python3-seaborn \
    tcpdump \
    tshark \
    && rm -rf /var/lib/apt/lists/*

# 1. Compila liboqs 0.15.0 (camada em cache com instruções vetoriais AVX2/BMI2/ADX)
ARG LIBOQS_TAG=0.15.0
RUN mkdir -p /opt/oqs-src && cd /opt/oqs-src \
    && git clone --depth 1 --branch ${LIBOQS_TAG} https://github.com/open-quantum-safe/liboqs.git \
    && cmake -S liboqs -B liboqs/build -GNinja \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX=/usr/local \
        -DBUILD_SHARED_LIBS=ON \
        -DOQS_DIST_BUILD=OFF \
        -DOQS_USE_OPENSSL=ON \
        -DOQS_USE_AVX2_INSTRUCTIONS=ON \
        -DOQS_USE_BMI2_INSTRUCTIONS=ON \
        -DOQS_USE_ADX_INSTRUCTIONS=ON \
    && ninja -C liboqs/build install \
    && ldconfig \
    && rm -rf /opt/oqs-src

# 2. Compila oqs-provider 0.11.0 com coexistência simultânea no OpenSSL 3.5+
ARG OQSPROVIDER_TAG=0.11.0
COPY docker/patch_oqsprovider.py /tmp/patch_oqsprovider.py
RUN mkdir -p /opt/oqs-src && cd /opt/oqs-src \
    && git clone --depth 1 --branch ${OQSPROVIDER_TAG} https://github.com/open-quantum-safe/oqs-provider.git \
    && python3 /tmp/patch_oqsprovider.py oqs-provider \
    && cmake -S oqs-provider -B oqs-provider/build -GNinja \
        -DCMAKE_BUILD_TYPE=Release \
        -DOQS_KEM_ENCODERS=ON \
    && ninja -C oqs-provider/build install \
    && rm -rf /opt/oqs-src /tmp/patch_oqsprovider.py

WORKDIR /workspace/laboratorio

COPY . /workspace/laboratorio

RUN make -C /workspace/laboratorio/src \
    && chmod +x /workspace/laboratorio/scripts/*.sh \
    && chmod +x /workspace/laboratorio/scripts/*.py \
    && chmod +x /workspace/laboratorio/docker/entrypoint.sh \
    && /workspace/laboratorio/scripts/gen_certs.sh /workspace/laboratorio/certs

ENTRYPOINT ["/workspace/laboratorio/docker/entrypoint.sh"]
CMD ["bash"]
