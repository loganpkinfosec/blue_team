# siemd Makefile. OWNER: crew-1. Run: make -C server [all|test|clean|verify-hardening]
CC      ?= gcc
BUILD   := build
SRCS    := $(sort $(wildcard src/*.c))
OBJS    := $(SRCS:src/%.c=$(BUILD)/obj/%.o)
LIBOBJS := $(filter-out $(BUILD)/obj/main.o,$(OBJS))
TESTS   := $(sort $(wildcard ../tests/*_test.c))
TESTBIN := $(TESTS:../tests/%.c=$(BUILD)/tests/%)

HARDEN_C := -O2 -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fstack-clash-protection \
            -fcf-protection=full -fPIE -Wall -Wextra -Wformat=2 -Werror=format-security
HARDEN_L := -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack -Wl,-z,cet-report=warning
CFLAGS  += -std=gnu17 -g -D_GNU_SOURCE $(HARDEN_C) -Iinclude -Isrc -MMD -MP
LDFLAGS += $(HARDEN_L)
LDLIBS  := -lssl -lcrypto -lpthread

.PHONY: all test clean verify-hardening
BINS := $(BUILD)/siemd $(BUILD)/siem-collector
all: $(BINS) $(BUILD)/tests/ws_client

$(BUILD)/siemd: $(OBJS)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

# M6 D35: same main.c, collector mode (ingest + detection + sweep), same hardening flags.
$(BUILD)/siem-collector: $(BUILD)/obj/collector_main.o $(LIBOBJS)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(BUILD)/obj/collector_main.o: src/main.c | $(BUILD)/obj
	$(CC) $(CFLAGS) -DSIEM_COLLECTOR -c $< -o $@

$(BUILD)/obj/%.o: src/%.c | $(BUILD)/obj
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD)/obj $(BUILD)/tests:
	mkdir -p $@

# Each tests/*_test.c has its own main(); linked against every non-main object.
$(BUILD)/tests/%: ../tests/%.c $(LIBOBJS) | $(BUILD)/tests
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LIBOBJS) $(LDLIBS)

# M7-N: crew-1's independent RFC 6455 client (live checks; not run by `make test`).
$(BUILD)/tests/ws_client: ../tests/ws_client.c | $(BUILD)/tests
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LDLIBS)

test: $(BINS) $(TESTBIN)
	@fail=0; for t in $(TESTBIN); do echo "== $$t"; (cd .. && server/$$t) || fail=1; done; \
	if [ $$fail -ne 0 ]; then echo "TESTS FAILED"; exit 1; fi; echo "ALL TESTS PASSED"

clean:
	$(RM) -r $(BUILD)

verify-hardening: $(BINS)
	@ok=1; for B in $(BINS); do echo "=== $$B"; \
	chk() { if eval "$$2"; then echo "PASS  $$1"; else echo "FAIL  $$1"; ok=0; fi; }; \
	chk "PIE (ELF type DYN)"            "readelf -h $$B | grep -q 'Type:.*DYN'"; \
	chk "GNU_STACK not executable"      "readelf -lW $$B | grep GNU_STACK | grep -qv 'RWE'"; \
	chk "GNU_RELRO segment"             "readelf -lW $$B | grep -q GNU_RELRO"; \
	chk "BIND_NOW (full RELRO)"         "readelf -d $$B | grep -Eq 'BIND_NOW|FLAGS_1.*NOW'"; \
	chk "stack protector (__stack_chk_fail)" "readelf -sW $$B | grep -q __stack_chk_fail"; \
	chk "FORTIFY (__*_chk)"             "readelf -sW $$B | grep -Eq '__[a-z_]+_chk@'"; \
	echo "--- CET (readelf -n) ---"; \
	cet=$$(readelf -n $$B | grep -i 'x86 feature' || true); \
	if [ -z "$$cet" ]; then echo "CET: no GNU_PROPERTY_X86_FEATURE_1_AND note -> IBT and SHSTK are NOT enabled"; \
	else echo "$$cet"; \
	  echo "$$cet" | grep -q IBT   && echo "CET IBT:   present" || echo "CET IBT:   MISSING"; \
	  echo "$$cet" | grep -q SHSTK && echo "CET SHSTK: present" || echo "CET SHSTK: MISSING"; fi; \
	done; \
	if [ $$ok -eq 1 ]; then echo "verify-hardening: all hard checks passed (CET reported above, not enforced)"; \
	else echo "verify-hardening: FAILED"; exit 1; fi

-include $(OBJS:.o=.d) $(BUILD)/obj/collector_main.d
