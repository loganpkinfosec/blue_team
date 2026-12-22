# Network telemetry: sniffs an interface and streams flows, TCP connections and scan summaries to rulesrv.py
#
# Build:               make              (build/injestor)
# Debug build:         make debug        (build/injestor_debug: -O0 -g, ASan + UBSan)
# Let it sniff w/o root: sudo make setcap (again after every build)
# Run it:              make run          (from this folder: it reads cert.pem here, a link to ../ids/cert.pem)
# Test TCP tracking:   make test-tcp
# Test port 853 SNIs:  make test-sni
# Replay the pcaps:    python3 -I src/test_tcp_terminations.py
# Find packet loss:    make test-loss    (LOSS_ARGS="--only server_restart_50k --out DIR"; it lives in ../ids and tests ids.c too)
# Source is in src/. The files it shares with ids.c are in ../ids/src: one copy, so a fix there reaches both.

CC      ?= gcc
TARGET  := build/injestor
SRC     := src/network_telemtry_injestor.c
IDS     := ../ids
# every file SRC includes: its own, then the shared ones
DEPS    := src/web_socket_reconnect.c src/tcp_track.c src/dns_tls_sni.c \
           $(IDS)/src/parse_tls_sni.c $(IDS)/src/web_socket.c $(IDS)/src/multi_thread.c $(IDS)/src/sensor_stats.c

# OpenSSL flags come from pkg-config; fall back to the plain libs if it's missing
SSL_CFLAGS := $(shell pkg-config --cflags openssl 2>/dev/null)
SSL_LIBS   := $(shell pkg-config --libs openssl 2>/dev/null || echo -lssl -lcrypto)

CFLAGS  ?= -O2
CFLAGS  += -std=gnu11 -Wall -Wextra -pthread $(SSL_CFLAGS)
LDLIBS  += $(SSL_LIBS) -pthread
DEBUG_CFLAGS := -O0 -g3 -fsanitize=address,undefined -std=gnu11 -Wall -Wextra -pthread $(SSL_CFLAGS)

.PHONY: all debug run setcap test-tcp test-sni test-loss clean

all: $(TARGET)

$(TARGET): $(SRC) $(DEPS) | build
	$(CC) $(CFLAGS) $(CPPFLAGS) -o $@ $< $(LDFLAGS) $(LDLIBS)

debug: build/injestor_debug

build/injestor_debug: $(SRC) $(DEPS) | build
	$(CC) $(DEBUG_CFLAGS) $(CPPFLAGS) -o $@ $< $(LDFLAGS) $(LDLIBS)

build:
	mkdir -p $@

# AF_PACKET raw sockets need CAP_NET_RAW; promiscuous mode wants CAP_NET_ADMIN.
setcap: $(TARGET)
	setcap cap_net_raw,cap_net_admin+ep $(TARGET)

run: $(TARGET)
	./$(TARGET)

# tcp_track.c on fake packets and a fake clock; no root, no network
test-tcp: src/test_tcp_track.c src/tcp_track.c | build
	$(CC) -O0 -g3 -fsanitize=address,undefined -std=gnu11 -Wall -Wextra -o build/test_tcp_track $<
	build/test_tcp_track

# dns_tls_sni.c on TLS and QUIC ClientHellos made by OpenSSL (3.5+), then on damaged ones; no root, no network
test-sni: src/test_dns_tls_sni.c src/dns_tls_sni.c $(IDS)/src/parse_tls_sni.c | build
	$(CC) -O1 -g3 -fsanitize=address,undefined -std=gnu11 -Wall -Wextra $(SSL_CFLAGS) -o build/test_dns_tls_sni $< $(SSL_LIBS)
	build/test_dns_tls_sni

# one harness for both programs, in ../ids: it builds this one from src/ here
LOSS_ARGS ?=
test-loss:
	$(MAKE) -C $(IDS) test-loss LOSS_ARGS="$(LOSS_ARGS)"

clean:
	rm -rf build
