# ==============================================================================
# Makefile Principal - Laboratorio Experimental TLS 1.3 + ML-KEM (TCC BCC/UFPR)
#
# Fluxo recomendado (100% autocontido via Docker com ip netns + veth):
#   make docker-build   # Constroi imagem tcc-pqc-lab:latest (OpenSSL 3.5+ & liboqs)
#   make docker-pilot   # Piloto rapido das 8 suites + analise + 14 figuras
#   make docker-full    # Campanha completa das 8 suites (R=5, BOOT=10000)
#   make analyze        # Reprocessa dados/raw/ (BCa, Wilson, Newcombe-Wilson, HL)
#   make plots          # Regera 7 figuras da tese (PDF/PNG) + 7 slides (16:9 PNG)
# ==============================================================================

SHELL := /bin/bash
IMAGE := tcc-pqc-lab:latest
BOOT  ?= 10000

.PHONY: help all build certs pilot full analyze plots \
        docker-build docker-pilot docker-full docker-shell clean

help:
	@echo "Alvos Docker (requer --privileged para ip netns + veth + tc/netem):"
	@echo "  make docker-build   - Constroi $(IMAGE)"
	@echo "  make docker-pilot   - Executa piloto rapido das 8 suites"
	@echo "  make docker-full    - Executa campanha plena das 8 suites (BOOT=$(BOOT))"
	@echo "  make analyze        - Reexecuta analyze_results.py sobre dados/raw/"
	@echo "  make plots          - Reexecuta generate_plots.py (7 tese + 7 slides)"
	@echo "  make docker-shell   - Abre shell interativo no conteiner"

all: build certs

docker-build:
	docker build -t $(IMAGE) -f docker/Dockerfile .

docker-pilot:
	mkdir -p dados/raw dados/processed
	docker run --rm --privileged \
		-e PYTHONDONTWRITEBYTECODE=1 \
		-v "$(CURDIR):/workspace" \
		-w /workspace \
		--entrypoint bash $(IMAGE) \
		-c "make -C src && \
		    bash scripts/gen_certs.sh certs && \
		    python3 scripts/run_experiments.py --mode pilot --suite all && \
		    python3 scripts/analyze_results.py --boot 2000 && \
		    MPLCONFIGDIR=/tmp/matplotlib python3 scripts/generate_plots.py"

docker-full:
	mkdir -p dados/raw dados/processed
	docker run --rm --privileged \
		-e PYTHONDONTWRITEBYTECODE=1 \
		-v "$(CURDIR):/workspace" \
		-w /workspace \
		--entrypoint bash $(IMAGE) \
		-c "make -C src && \
		    bash scripts/gen_certs.sh certs && \
		    python3 scripts/run_experiments.py --mode full --suite all && \
		    python3 scripts/analyze_results.py --boot $(BOOT) && \
		    MPLCONFIGDIR=/tmp/matplotlib python3 scripts/generate_plots.py"

analyze:
	mkdir -p dados/processed
	docker run --rm \
		-e PYTHONDONTWRITEBYTECODE=1 \
		-v "$(CURDIR):/workspace" \
		-w /workspace \
		--entrypoint python3 $(IMAGE) \
		scripts/analyze_results.py --boot $(BOOT)

plots:
	mkdir -p dados/processed/figuras/slides
	docker run --rm \
		-e PYTHONDONTWRITEBYTECODE=1 \
		-e MPLCONFIGDIR=/tmp/matplotlib \
		-v "$(CURDIR):/workspace" \
		-w /workspace \
		--entrypoint python3 $(IMAGE) \
		scripts/generate_plots.py

docker-shell:
	docker run --rm -it --privileged \
		-v "$(CURDIR):/workspace" \
		-w /workspace \
		--entrypoint bash $(IMAGE)

build:
	$(MAKE) -C src
	chmod +x scripts/*.sh scripts/*.py docker/entrypoint.sh

certs:
	./scripts/gen_certs.sh certs

pilot: build certs
	python3 ./scripts/run_experiments.py --mode pilot --suite all
	python3 ./scripts/analyze_results.py --boot 2000

full: build certs
	python3 ./scripts/run_experiments.py --mode full --suite all
	python3 ./scripts/analyze_results.py --boot $(BOOT)

clean:
	$(MAKE) -C src clean
