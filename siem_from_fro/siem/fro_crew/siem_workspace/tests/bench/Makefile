# Ingest benchmark. Run from anywhere: make -C tests/bench
CC ?= gcc
CFLAGS = -std=gnu17 -g -D_GNU_SOURCE -O2 -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fstack-clash-protection \
         -fcf-protection=full -fPIE -Wall -Wextra -Wformat=2 -Werror=format-security
LDFLAGS = -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack
all: ingest_bench
ingest_bench: ingest_bench.c
	$(CC) $(CFLAGS) $(LDFLAGS) $< -o $@ -lssl -lcrypto -lpthread
clean:
	rm -f ingest_bench count_events purge_events ac_bench
.PHONY: all clean

count_events: count_events.c ../../server/src/mongo.c ../../server/src/bson.c ../../server/src/scram.c
	$(CC) $(CFLAGS) $(LDFLAGS) -I../../server/include $^ -o $@ -lcrypto
all: count_events

purge_events: purge_events.c ../../server/src/mongo.c ../../server/src/bson.c ../../server/src/scram.c
	$(CC) $(CFLAGS) $(LDFLAGS) -I../../server/include $^ -o $@ -lcrypto
all: purge_events

ac_bench: ac_bench.c ../../server/src/ac.c
	$(CC) $(CFLAGS) $(LDFLAGS) -I../../server/include $< -o $@
all: ac_bench
