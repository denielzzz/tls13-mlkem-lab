CC      ?= gcc
CFLAGS  ?= -O3 -march=native -Wall -Wextra -Werror -std=c11
LDFLAGS ?= -lssl -lcrypto -lpthread -lm
BINDIR  ?= ../bin

TARGETS := $(BINDIR)/kem_microbench $(BINDIR)/tls_server $(BINDIR)/tls_client

.PHONY: all clean

all: $(TARGETS)

$(BINDIR):
	mkdir -p $(BINDIR)

$(BINDIR)/kem_microbench: kem_microbench.c common.h | $(BINDIR)
	$(CC) $(CFLAGS) -o $@ kem_microbench.c $(LDFLAGS)

$(BINDIR)/tls_server: tls_server.c common.h | $(BINDIR)
	$(CC) $(CFLAGS) -o $@ tls_server.c $(LDFLAGS)

$(BINDIR)/tls_client: tls_client.c common.h | $(BINDIR)
	$(CC) $(CFLAGS) -o $@ tls_client.c $(LDFLAGS)

clean:
	rm -f $(TARGETS)
