# Build the IDS:          make
# Debug build (-O0 -g):   make debug
# Let it sniff w/o root:  sudo make setcap
# Run it:                 make run

CC      ?= gcc
TARGET  := ids
SRC     := ids.c

# OpenSSL flags come from pkg-config; fall back to the plain libs if it's missing
SSL_CFLAGS := $(shell pkg-config --cflags openssl 2>/dev/null)
SSL_LIBS   := $(shell pkg-config --libs openssl 2>/dev/null || echo -lssl -lcrypto)

CFLAGS  ?= -O2
CFLAGS  += -std=gnu11 -Wall -Wextra $(SSL_CFLAGS)
LDLIBS  += $(SSL_LIBS)

.PHONY: all debug run setcap clean

all: $(TARGET)

$(TARGET): $(SRC) ids_ahocorasick.h # CLAUDE: rebuild when the Aho-Corasick header changes too
	$(CC) $(CFLAGS) $(CPPFLAGS) -o $@ $< $(LDFLAGS) $(LDLIBS)

debug: CFLAGS := -O0 -g3 -fsanitize=address,undefined -std=gnu11 -Wall -Wextra $(SSL_CFLAGS)
debug: LDFLAGS += -fsanitize=address,undefined
debug: clean $(TARGET)

# AF_PACKET raw sockets need CAP_NET_RAW; promiscuous mode wants CAP_NET_ADMIN.
# Grants them to the binary so you don't have to run the whole thing as root.
setcap: $(TARGET)
	setcap cap_net_raw,cap_net_admin+ep $(TARGET)

run: $(TARGET)
	./$(TARGET)

clean:
	rm -f $(TARGET)
