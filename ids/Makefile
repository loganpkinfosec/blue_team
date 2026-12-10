# Build the IDS:          make
# Debug build (-O0 -g):   make debug
# Let it sniff w/o root:  sudo make setcap
# Run it:                 make run
# Test the WebSocket:     make test-ws
# Rule server:            python3 src/rulesrv.py   (from this folder: it reads cert.pem, key.pem, yararules.txt here)

CC      ?= gcc
TARGET  := ids
SRC     := src/ids.c

# OpenSSL flags come from pkg-config; fall back to the plain libs if it's missing
SSL_CFLAGS := $(shell pkg-config --cflags openssl 2>/dev/null)
SSL_LIBS   := $(shell pkg-config --libs openssl 2>/dev/null || echo -lssl -lcrypto)

CFLAGS  ?= -O2
CFLAGS  += -std=gnu11 -Wall -Wextra -pthread $(SSL_CFLAGS) # CLAUDE: -pthread for the encrypted worker thread
LDLIBS  += $(SSL_LIBS) -pthread

.PHONY: all debug run setcap clean test-ws

all: $(TARGET)

$(TARGET): $(SRC) src/ids_ahocorasick.h src/parse_tls_sni.c src/multi_thread.c src/web_socket.c # CLAUDE: rebuild when an included file changes too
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

clean:
	rm -f $(TARGET) test_web_socket
