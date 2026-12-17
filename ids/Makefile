# Build the IDS:          make            (also builds the injestor)
# Build the injestor:     make injestor   (network telemetry + TCP connection tracking)
# Debug build (-O0 -g):   make debug
# Let it sniff w/o root:  sudo make setcap
# Run it:                 make run
# Test the WebSocket:     make test-ws
# Test TCP tracking:      make test-tcp
# Find packet/flow loss:  make test-loss   (LOSS_ARGS="--only rate_50k,alerts_50k --out DIR")
# Rule server:            python3 src/rulesrv.py   (from this folder: it reads cert.pem, key.pem, yararules.txt here)

CC      ?= gcc
TARGET  := ids
SRC     := src/ids.c
INJESTOR := injestor
INJESTOR_SRC := src/network_telemtry_injestor.c # CLAUDE: has the TCP tracker; ids.c doesn't

# OpenSSL flags come from pkg-config; fall back to the plain libs if it's missing
SSL_CFLAGS := $(shell pkg-config --cflags openssl 2>/dev/null)
SSL_LIBS   := $(shell pkg-config --libs openssl 2>/dev/null || echo -lssl -lcrypto)

CFLAGS  ?= -O2
CFLAGS  += -std=gnu11 -Wall -Wextra -pthread $(SSL_CFLAGS) # CLAUDE: -pthread for the encrypted worker thread
LDLIBS  += $(SSL_LIBS) -pthread

.PHONY: all debug run setcap clean test-ws test-tcp test-loss

all: $(TARGET) $(INJESTOR)

$(TARGET): $(SRC) src/ids_ahocorasick.h src/parse_tls_sni.c src/multi_thread.c src/web_socket.c src/sensor_stats.c # CLAUDE: rebuild when an included file changes too
	$(CC) $(CFLAGS) $(CPPFLAGS) -o $@ $< $(LDFLAGS) $(LDLIBS)

$(INJESTOR): $(INJESTOR_SRC) src/parse_tls_sni.c src/multi_thread.c src/web_socket.c src/tcp_track.c src/sensor_stats.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -o $@ $< $(LDFLAGS) $(LDLIBS)

debug: CFLAGS := -O0 -g3 -fsanitize=address,undefined -std=gnu11 -Wall -Wextra -pthread $(SSL_CFLAGS)
debug: LDFLAGS += -fsanitize=address,undefined
debug: clean $(TARGET)

# AF_PACKET raw sockets need CAP_NET_RAW; promiscuous mode wants CAP_NET_ADMIN.
# Grants them to the binary so you don't have to run the whole thing as root.
setcap: $(TARGET)
	setcap cap_net_raw,cap_net_admin+ep $(TARGET)

run: $(TARGET)
	./$(TARGET)

# CLAUDE: web_socket.c against rulesrv.py's handler on 127.0.0.1:18443, with throwaway certs; no root needed
test-ws: src/test_web_socket.c src/web_socket.c
	$(CC) -O0 -g3 -fsanitize=address,undefined -std=gnu11 -Wall -Wextra $(SSL_CFLAGS) -DWEB_SOCKET_PORT='"18443"' -o test_web_socket $< $(SSL_LIBS)
	python3 src/test_web_socket.py

# CLAUDE: tcp_track.c on fake packets and a fake clock; no root, no network
test-tcp: src/test_tcp_track.c src/tcp_track.c
	$(CC) -O0 -g3 -fsanitize=address,undefined -std=gnu11 -Wall -Wextra -o test_tcp_track $<
	./test_tcp_track

# CLAUDE: the real IDS on replayed traffic, in its own user + network namespace: no root, and nothing it sends leaves this machine.
# Stats every second: the injestor (flows, the tracker) and ids.c (alerts; one copy refetches its rules every 8 s). See src/loss_test/run_loss_test.py
LOSS_ARGS ?=
test-loss: $(SRC) $(INJESTOR_SRC) src/ids_ahocorasick.h src/parse_tls_sni.c src/multi_thread.c src/web_socket.c src/tcp_track.c src/sensor_stats.c src/loss_test/inject.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -DSS_SECONDS=1 -o injestor_losstest $(INJESTOR_SRC) $(LDFLAGS) $(LDLIBS)
	$(CC) $(CFLAGS) $(CPPFLAGS) -DSS_SECONDS=1 -o ids_losstest $(SRC) $(LDFLAGS) $(LDLIBS)
	$(CC) $(CFLAGS) $(CPPFLAGS) -DSS_SECONDS=1 -DRULE_REFRESH_SECONDS=8 -o ids_losstest_refresh $(SRC) $(LDFLAGS) $(LDLIBS)
	$(CC) -O2 -Wall -Wextra -o loss_inject src/loss_test/inject.c
	python3 -I src/loss_test/run_loss_test.py $(LOSS_ARGS)

clean:
	rm -f $(TARGET) $(INJESTOR) test_web_socket test_tcp_track ids_losstest ids_losstest_refresh injestor_losstest loss_inject
