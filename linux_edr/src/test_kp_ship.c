// test_kp_ship.c - make test-ship: WEBHOOK_URI parsing and /dev/kmsg record decoding, no network.   (written by Claude)
// Exit 0 only if every check passed.
#define SHIP_NO_MAIN
#include "kp_ship.c"

static int fails;
#define KP(s) ship_is_kp_line((s), strlen(s))
#define STARTS(s, lit) (strncmp((s), (lit), sizeof(lit) - 1) == 0)
#define CHECK(c) do { if (!(c)){ fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); fails++; } } while (0)

static void uri_ok(const char* s, const char* host, const char* port, const char* path, int ipv6){
	web_socket_uri u;
	int r = web_socket_parse_uri(s, &u);
	CHECK(r == 0);
	if (r == 0 && (strcmp(u.host, host) || strcmp(u.port, port) || strcmp(u.path, path) || u.ipv6 != ipv6)){
		fprintf(stderr, "  %s -> host=%s port=%s path=%s ipv6=%d\n", s, u.host, u.port, u.path, u.ipv6);
		fails++;
	}
}

static void uri_bad(const char* s){
	web_socket_uri u;
	if (web_socket_parse_uri(s, &u) != -1){
		fprintf(stderr, "  accepted %s\n", s);
		fails++;
	}
}

int main(void){
	(void)ship_pump; (void)ship_state_load; (void)ship_on_signal; // test_kp_ship.py runs those, in the real binary

	uri_ok("wss://gaia:8080/hook/abc_DEF-123", "gaia", "8080", "/hook/abc_DEF-123", 0);
	uri_ok("WSS://gaia/hook/abc", "gaia", "443", "/hook/abc", 0);
	uri_ok("wss://10.0.0.5", "10.0.0.5", "443", "/", 0);
	uri_ok("wss://h?x=1", "h", "443", "/?x=1", 0);
	uri_ok("wss://h:0443/x", "h", "443", "/x", 0);
	uri_ok("wss://[::1]:8443/hook/t#frag", "::1", "8443", "/hook/t", 1);
	uri_ok("wss://[fe80::1]/", "fe80::1", "443", "/", 1);
	uri_bad("ws://gaia/hook/abc");               // no TLS
	uri_bad("https://gaia/hook/abc");
	uri_bad("wss://user:pw@gaia/hook/abc");
	uri_bad("wss://gaia@evil/hook/abc");
	uri_bad("wss://gaia:0/x");
	uri_bad("wss://gaia:65536/x");
	uri_bad("wss://gaia:/x");
	uri_bad("wss://gaia:8a/x");
	uri_bad("wss://gaia:123456/x");
	uri_bad("wss:///x");
	uri_bad("wss://");
	uri_bad("wss://ga ia/x");
	uri_bad("wss://gaia/a b");                   // would end the GET line early
	uri_bad("wss://gaia/a\r\nX-Evil: 1");
	uri_bad("wss://gaia/\x7f");
	uri_bad("wss://[::1/x");
	uri_bad("wss://[::1]x/");
	uri_bad("wss://[]/x");
	uri_bad("wss://g:a:1/x");
	{
		char big[3000];
		memset(big, 'a', sizeof(big));
		memcpy(big, "wss://h/", 8);
		big[sizeof(big) - 1] = 0x00;
		uri_bad(big);                            // a path longer than the request line has room for
	}

	unsigned prio;
	uint64_t seq;
	const char* t;
	char out[SHIP_LINE_MAX];

	CHECK(ship_record_head("6,123,456789,-;hi\n", &prio, &seq, &t) == 0 && prio == 6 && seq == 123 && strcmp(t, "hi\n") == 0);
	CHECK(ship_record_head("4,7,1,-,caller=T42;x\n SUBSYSTEM=usb\n", &prio, &seq, &t) == 0 && prio == 4 && seq == 7 && t[0] == 'x');
	CHECK(ship_record_head("14,18446744073709551615,1,-;y\n", &prio, &seq, &t) == 0 && prio == 14 && seq == UINT64_MAX);
	CHECK(ship_record_head("garbage", &prio, &seq, &t) == -1);
	CHECK(ship_record_head("6,x,1,-;y\n", &prio, &seq, &t) == -1);
	CHECK(ship_record_head("6,1,1,-y\n", &prio, &seq, &t) == -1);

	// kp.c's JSON escapes (\" \\ \u0001) each start with a '\', which /dev/kmsg hands out as \x5c
	CHECK(ship_unescape("{\"a\":\"\\x5c\"q\\x5c\\x5cr\\x5cu0001\"}\n SUBSYSTEM=x\n", out, sizeof(out)) == 20);
	CHECK(strcmp(out, "{\"a\":\"\\\"q\\\\r\\u0001\"}") == 0);
	CHECK(ship_unescape("a\\x0aB\\xffc", out, sizeof(out)) == 5 && memcmp(out, "a\nB\xff" "c", 5) == 0);
	CHECK(ship_unescape("", out, sizeof(out)) == 0);
	CHECK(ship_unescape("\\x", out, sizeof(out)) == -1);
	CHECK(ship_unescape("\\x5", out, sizeof(out)) == -1);
	CHECK(ship_unescape("\\xg0", out, sizeof(out)) == -1);
	CHECK(ship_unescape("\\y41", out, sizeof(out)) == -1);
	CHECK(ship_unescape("abcd", out, 5) == 4);
	CHECK(ship_unescape("abcde", out, 5) == -1);  // no room for the 0x00

	CHECK(KP("{\"event\":\"send\"}"));
	CHECK(!KP("{\"event\":\"send\""));
	CHECK(!KP("{\"event\":1}"));
	CHECK(!KP("{\"event\":\"a\x01\"}"));
	CHECK(!KP("{\"event\":\"a\xc3\xa9\"}"));
	CHECK(!KP(" {\"event\":\"send\"}"));

	ship_self = 4242;
	CHECK(ship_is_own_line("{\"event\":\"send\",\"host\":\"h\",\"ts_ns\":1,\"tgid\":4242,\"uuid\":\"ab\"}"));
	CHECK(ship_is_own_line("{\"event\":\"write\",\"host\":\"h\",\"ts_ns\":1,\"pid\":4243,\"tgid\":4242,\"uuid\":\"ab\"}")); // another of its threads
	CHECK(ship_is_own_line("{\"event\":\"io_uring_setup\",\"host\":\"h\",\"ts_ns\":1,\"abi\":\"x64\",\"pid\":4242,\"tgid\":4242}"));
	CHECK(!ship_is_own_line("{\"event\":\"send\",\"host\":\"h\",\"ts_ns\":1,\"tgid\":42420,\"uuid\":\"ab\"}"));
	CHECK(!ship_is_own_line("{\"event\":\"send\",\"host\":\"h\",\"ts_ns\":1,\"tgid\":424,\"uuid\":\"ab\"}"));
	CHECK(!ship_is_own_line("{\"event\":\"execve\",\"host\":\"h\",\"tree\":[{\"depth\":0,\"pid\":4242,\"tgid\":4242}]}"));
	CHECK(!ship_is_own_line("{\"event\":\"sendx\",\"host\":\"h\",\"tgid\":4242}"));
	CHECK(!ship_is_own_line("{\"event\":\"send\",\"host\":\"h\",\"ts_ns\":1}"));
	// a hostname can't fake the field: its " are escaped
	CHECK(!ship_is_own_line("{\"event\":\"send\",\"host\":\"a\\\",\\\"tgid\\\":4242\",\"ts_ns\":1,\"tgid\":1}"));

	// records in, lines queued: a gap becomes a "lines lost" line ahead of the next record
	ship_host_init();
	ship_record("6,10,1,-;{\"event\":\"send\",\"tgid\":7}\n");
	ship_record("6,11,1,-;not json\n");
	ship_record("14,12,1,-;{\"event\":\"send\",\"tgid\":7}\n");       // facility 1: a process wrote it to /dev/kmsg
	ship_record("6,13,1,-;{\"event\":\"send\",\"tgid\":4242}\n");    // our own
	ship_record("6,20,1,-;{\"event\":\"read\",\"tgid\":8}\n");
	ship_record("6,15,1,-;{\"event\":\"read\",\"tgid\":8}\n");       // behind us: done
	CHECK(ship_count == 3 && ship_next == 21);
	CHECK(ship_q[0].seq == 10 && ship_q[0].from == 10 && strcmp(ship_q[0].text, "{\"event\":\"send\",\"tgid\":7}") == 0);
	CHECK(ship_q[1].from == 14 && strstr(ship_q[1].text, "\"error\":\"lines lost\"") && strstr(ship_q[1].text, "\"lost\":6}"));
	CHECK(STARTS(ship_q[1].text, "{\"event\":\"error\",\"host\":\""));
	CHECK(ship_q[2].seq == 20 && ship_q[2].from == 20);
	CHECK(ship_done() == 10);

	if (fails){
		fprintf(stderr, "test_kp_ship: %d failed\n", fails);
		return 1;
	}
	puts("test_kp_ship: all passed");
	return 0;
}
