# Build:  make             (kp.ko and kp_ship land in build/)
# Load:   sudo insmod build/kp.ko
# Ship:   sudo WEBHOOK_URI='wss://gaia:8080/hook/<token>' WEBHOOK_CA=/path/to/gaia.crt build/kp_ship
# Test:   make test-ship   (kp_ship against a stand-in SIEM; no root, no kp.ko)
# Source is in src/; src/Kbuild names the module. kp_ship is userspace: see src/kp_ship.c.
KDIR ?= /lib/modules/$(shell uname -r)/build

# OpenSSL flags come from pkg-config; fall back to the plain libs if it's missing
SSL_CFLAGS := $(shell pkg-config --cflags openssl 2>/dev/null)
SSL_LIBS   := $(shell pkg-config --libs openssl 2>/dev/null || echo -lssl -lcrypto)
# kp_ship runs as root and reads the network: harden it
SHIP_CFLAGS  := -O2 -g -std=gnu11 -Wall -Wextra -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE $(SSL_CFLAGS)
SHIP_LDFLAGS := -pie -Wl,-z,relro,-z,now
TEST_CFLAGS  := -O0 -g3 -fsanitize=address,undefined -std=gnu11 -Wall -Wextra $(SSL_CFLAGS)

.PHONY: all module ship test-ship clean

all: module ship

module:
	$(MAKE) -C $(KDIR) M=$(CURDIR)/src MO=$(CURDIR)/build modules

ship: build/kp_ship

build/kp_ship: src/kp_ship.c src/web_socket.c
	$(CC) $(SHIP_CFLAGS) -o $@ $< $(SHIP_LDFLAGS) $(SSL_LIBS)

# the unit test, then kp_ship built to read ./kmsg (a pipe the script writes records into) against a stand-in SIEM
test-ship: src/kp_ship.c src/web_socket.c src/test_kp_ship.c src/test_kp_ship.py
	$(CC) $(TEST_CFLAGS) -o build/test_kp_ship src/test_kp_ship.c $(SSL_LIBS)
	build/test_kp_ship
	$(CC) $(TEST_CFLAGS) -DSHIP_KMSG='"kmsg"' -DSHIP_STATE='"kp_ship.state"' -o build/kp_ship_test src/kp_ship.c $(SSL_LIBS)
	python3 -I src/test_kp_ship.py build/kp_ship_test

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR)/src MO=$(CURDIR)/build clean
	rm -f build/kp_ship build/kp_ship_test build/test_kp_ship
