#include <stdbool.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <net/if.h>
#include <time.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/mman.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

#define BSWAP16(x) ((uint16_t)((((uint16_t)(x) & 0x00FFu) << 8) | \
                               (((uint16_t)(x) & 0xFF00u) >> 8)))

#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
  #define my_htons(x) ((uint16_t)(x))   /* already network order */
  #define my_ntohs(x) ((uint16_t)(x))
#else
  #define my_htons(x) BSWAP16(x)        /* host  -> network */
  #define my_ntohs(x) BSWAP16(x)        /* network -> host  */
#endif

#define FOUR_KB 4096
#define ONE_KB 1024

#define MAX_CONTENT_LEN_STRING_LEN_VALUE 23 // value size of 4 MiB
#define MAX_SIZE_OF_KEY ONE_KB
#define MAX_LEN_OF_PARENT_RULESET ONE_KB 
#define MAX_LEN_OF_CHILD_RULESET ONE_KB 
#define MAX_NUMBER_OF_CHILD_RULESETS 100 // per parent rule
#define QUESTION_MARK_HEX 0x3F
#define MAX_SIZE_OF_HTTP_RECV_BUFFER 4095994 
#define MAX_SIZE_HTTP_POST_REQUEST FOUR_KB * 10
#define MAX_SIZE_OF_VALUE FOUR_KB
#define MAX_NUMBER_OF_PARENT_RULES 10000
#define MAX_SIZE_HOSTNAME FOUR_KB
#define MAX_PACKET_SIZE FOUR_KB * 2
#define MAX_SIZE_ERROR_REQUEST FOUR_KB
#define HOSTNAME_SUCCESS 0x00
#define END_OF_RULE_SET_SIGNATURE "![%]!"   // 5 bytes
#define RULE_LEN_DELIMITER        ";{!};"   // 5 bytes
#define CHILD_RULE_LEN_DELIMITER  ";{%};"   // 5 bytes, a child of the parent line above it
#define RULESET_PROVIDER_IP "3.91.194.13"
#ifndef RULE_REFRESH_SECONDS
#define RULE_REFRESH_SECONDS 1800 // CLAUDE: how often main() refetches the rules; make test-loss builds with a shorter one
#endif
#define HTTPS_PORT 443
#define QUIC_PORT HTTPS_PORT
#define RTSP_PORT 554
#define DOH_PORT 853
#define SIP_OVER_TLS 5061
#define TLS_SNI_CLIENT_HELLO_HANDSHAKE 0x16
#define OFFSET_TO_TLS_SNI_HEADER 0x72 
#define MAX_SIZE_OF_KEY_PAIR_VALUE 256 * 2
#define MAX_LEN_OF_TLS_CLIENT_HELLO_PACKET 18437

typedef struct rule_entry {
	unsigned char* pointer;
	short len;
	short nchildren;             // children that must also be in the payload (always 0 on a child)
	struct rule_entry* children; // this parent's MAX_NUMBER_OF_CHILD_RULESETS slots in main's child_rules
	int index;                   // 0 based position among the {!} lines served; the alert POST sends it
}rule_entry;

const unsigned char space[] = {0x20, 0x00};
const unsigned char http_header_ending[] = "Connection: close\r\n\r\n";	
const unsigned char content_len[] = "Content-Length:       \r\n"; // 16 Value offset 6 spaces for \r\n 
const unsigned char if_name[] = "eth0"; // THIS WILL HAVE TO BE MANNULLY DEFINED 

// enp1s0

static inline long long my_str_len(void* p){
	unsigned char* str = p; 
	long long int i = 0x00; // xor rdi, rdi				
	
	while(*str){
	 	str++, i++;
	}

	return i; 
}

static inline void my_zero_fill(void* p, long long len){
	unsigned char* buf = p; 
	while(len--){
		*buf = 0x00; 
		buf++;
	}
}

static inline void my_mem_cpy(void* pdst, void* psrc, long long len){
	unsigned char* dst = pdst; // we are using C no typecast needed
	unsigned char* src = psrc; 
	
	while(len--){
		*dst = *src;
		dst++, src++;
	}
}

static inline void fetch_hostname(unsigned char* heap){
	gethostname(heap, MAX_SIZE_HOSTNAME);
}


static inline int http_header_builder(unsigned char* heap, short number_of_strs, long long limiter,  unsigned char* strs[]){
	long long total_len = 0x00;
	for (int i = 0x00; i < number_of_strs; i++){
		long long str_len = my_str_len(strs[i]);

		if (total_len + str_len >= limiter){ // check BEFORE copying so we never write past the buffer
			exit(-1);
		}

		my_mem_cpy((void*)((unsigned long long)heap + (long long)total_len), strs[i], str_len);

		total_len += str_len;
	}
	return total_len;
}

static inline void send_request_and_save_response(unsigned char* heap, unsigned char* data, int port, unsigned char* ip){
	int http_fd = socket(AF_INET, SOCK_STREAM, 0x00);

	struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = my_htons(port), .sin_addr.s_addr = inet_addr(ip) };
	if (connect(http_fd, (struct sockaddr*)&addr, sizeof(addr)) < 0){
		close(http_fd);
		return;
	}

	SSL_CTX* ssl_ctx = SSL_CTX_new(TLS_method());
	SSL* ssl = SSL_new(ssl_ctx);
	SSL_set_fd(ssl, http_fd);
	SSL_connect(ssl);
	SSL_write(ssl, data, my_str_len(data));
	
	// send(http_fd, data, my_str_len(data), 0x00); for http only

	// one recv() only returns what has arrived so far; keep reading until the server closes the connection
	
	long long total = 0x00;
	long long cap = (MAX_LEN_OF_PARENT_RULESET * MAX_NUMBER_OF_PARENT_RULES) - 1; // leave room so the buffer always ends in 0x00
	while (total < cap){
		// ssize_t got = recv(http_fd, heap + total, cap - total, 0x00); for http only 
		int got = SSL_read(ssl, heap + total, cap - total);
		if (got <= 0){ break; }
		total += got;
	}
	
	SSL_shutdown(ssl);       // send TLS close_notify to the server
	SSL_free(ssl);           // free the connection object (does NOT close the fd)
	close(http_fd);          // you still close the socket yourself
	SSL_CTX_free(ssl_ctx);   // free the context
}

static inline long long json_escape(unsigned char* dst, unsigned char* src, long long len){
        long long o = 0x00;
        for (long long i = 0x00; i < len; i++){
                unsigned char c = src[i];
                if (c == '"' || c == '\\'){ dst[o++] = '\\'; dst[o++] = c; }
                else if (c < 0x20 || c >= 0x7F){ o += snprintf((char*)dst + o, 7, "\\u%04x", c); }
                else { dst[o++] = c; }
        }
        return o;
}


static inline int build_parent_outline(unsigned char* heap, unsigned char* parent_json){
	int bytes_wrote = 0x00, len_parent_key;

	my_mem_cpy(heap, "{\"", sizeof("{\"") - 1);
	bytes_wrote += sizeof("{\"") - 1;

	len_parent_key = my_str_len(parent_json);

	my_mem_cpy((void*)((size_t)heap + bytes_wrote), parent_json, len_parent_key);

	bytes_wrote += len_parent_key;

	my_mem_cpy((void*)((size_t)heap + bytes_wrote), "\":[", sizeof("\":[") - 1);

	bytes_wrote += sizeof("\":[") - 1;

	return bytes_wrote;
}

// off == 0 writes the {"parent":[ outline first; pass the returned off back in to append the next {...}
static inline int json_builder(unsigned char* parent_key_pair_value, unsigned char* child_key_pair_values[], size_t number_of_child_key_pair_values, unsigned char* heap, int off){
	// key_pair_values is only going to be divsiable by two!
	// {"sni":[{"sni":"github.com","src":"10.0.0.5","dst_ip":"1.1.1.1","dst_port":"443","src_port":"59922"},{"sni":"google.com","src":"10.0.1.5","dst_ip":"8.8.8.8","dst_port":"443","src_port":"51922"}]}
	if (off == 0x00) off = build_parent_outline(heap, parent_key_pair_value);
	else heap[off++] = ',';

	heap[off++] = '{';
	for (size_t i = 0x00; i < number_of_child_key_pair_values; i += 2){
		if (i) heap[off++] = ',';
		heap[off++] = '"';
		my_mem_cpy(heap + off, child_key_pair_values[i], my_str_len(child_key_pair_values[i]));
		off += my_str_len(child_key_pair_values[i]);
		my_mem_cpy(heap + off, "\":\"", sizeof("\":\"") - 1);
		off += sizeof("\":\"") - 1;
		off += json_escape(heap + off, child_key_pair_values[i + 1], my_str_len(child_key_pair_values[i + 1])); // values (SNI) come off the wire
		heap[off++] = '"';
	}
	heap[off++] = '}';
	return off;
}

static inline int json_terminate(unsigned char* heap, int off){
	heap[off++] = ']';
	heap[off++] = '}';
	heap[off] = 0x00; // SSL_write(my_str_len(data)) needs the NUL; not counted in the returned length
	return off;
}


static inline int post_request_builder(unsigned char* out_heap, unsigned char values[][MAX_SIZE_OF_VALUE], unsigned char key[][MAX_SIZE_OF_KEY], int instances){
	int total_offset = 0x00;
	int val_len, key_len;
	for (int i = 0x00; i < instances; i++){
		val_len = my_str_len(values[i]);
		key_len = my_str_len(key[i]);

		my_mem_cpy(out_heap, "{\"", sizeof("{\"") - 1);
		total_offset += sizeof("{\"") - 1; 
		
		my_mem_cpy((void*)((unsigned long long)out_heap + total_offset), key[i], key_len);
		total_offset += key_len; 	
	
		my_mem_cpy((void*)((unsigned long long)out_heap + total_offset), "\": \"", sizeof("\": \"") - 1);
		total_offset += sizeof("\": \"") - 1; 
	
		total_offset += json_escape((void*)((unsigned long long)out_heap + total_offset), values[i], val_len);
		
		if (i + 1 == instances){
			my_mem_cpy((void*)((unsigned long long)out_heap + total_offset), "\"}", sizeof("\"}") - 1);
			total_offset += sizeof("\"}") - 1;
		}
		else{	
			my_mem_cpy((void*)((unsigned long long)out_heap + total_offset), "\",", sizeof("\",") - 1);
			total_offset += sizeof("\",") - 1 ;
		}
	} 
	return total_offset;
}

static inline void post_request_to_webhook(unsigned char* header, int offset_to_header_base,  unsigned char values[][MAX_SIZE_OF_VALUE], unsigned char keys[][MAX_SIZE_OF_KEY], int itterations){
	
	unsigned char* res = mmap(NULL, MAX_LEN_OF_PARENT_RULESET * MAX_NUMBER_OF_PARENT_RULES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); 
	
	int content_len_value_offset = offset_to_header_base - (sizeof(http_header_ending) - 1);
	content_len_value_offset -= 0x08;

	int total_written = post_request_builder((void*)((unsigned long long)header + offset_to_header_base), values, keys, itterations);
	
	char tmp[16]; int n = snprintf(tmp, sizeof(tmp), "%d", total_written);
	
	my_mem_cpy((void*)((unsigned long long)header + content_len_value_offset), tmp, my_str_len(tmp));

	send_request_and_save_response(res, header, 443, RULESET_PROVIDER_IP);
}

static inline void err_handling(const char* error, unsigned char* hostname){
	unsigned char p1[] = "GET /err/";
    unsigned char p2[] = "HTTP/1.1\r\nHost:	";
	
	unsigned char* heap = mmap(NULL, MAX_SIZE_ERROR_REQUEST, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); // -1 == WERE NOT MAPPING A FILE TO THE HEAP.  
	unsigned char* chars[] = {p1, error, space, p2, hostname, http_header_ending}; 

	http_header_builder(heap, 6, MAX_SIZE_ERROR_REQUEST, chars);
}

// '0'-'9' / 'A'-'F' / 'a'-'f' -> 0..15, anything else -> -1
static inline int hex_nibble(unsigned char c){
	if (c >= '0' && c <= '9'){ return c - '0'; }
	if (c >= 'A' && c <= 'F'){ return c - 'A' + 10; }
	if (c >= 'a' && c <= 'f'){ return c - 'a' + 10; }
	return -1;
}

// rulesrv.py sends one rule per line as ASCII hex:   LLLL;{!};HHHHHH...   then  ![%]!  at the end
//   LLLL   = rule length in bytes, 4 hex chars (e.g. 0044 = 68 bytes)
//   HHHH.. = the rule bytes, 2 hex chars per byte (?? wildcards arrive as 3F)
// a parent's children follow it as   LLLL;{%};HHHHHH...   lines and go into its slots of child_rules
static inline int populate_rulesets(unsigned char* heap, unsigned char* heap_that_will_contain_rulesets, rule_entry* rule_sets, rule_entry* child_rules){
	long long total_size_of_rulesets = 0x00;
	int number_of_rules_stored = 0x00;
	long long delim_len = sizeof(RULE_LEN_DELIMITER) - 1; // sizeof("...") counts the trailing 0x00
	bool complete = false; // stopped cleanly, so the last parent has all of its children
	bool skipping = true;  // ignore child lines until a parent is stored (none yet, or the last one was dropped)
	int index = 0x00;      // {!} lines seen, counted even for parents dropped later so rulesrv's numbering stays right

	for (long long i = 0x00; i + 4 < MAX_SIZE_OF_HTTP_RECV_BUFFER; i++){
		// check if end sig is present
		if (heap[i] == END_OF_RULE_SET_SIGNATURE[0] && heap[i + 1] == END_OF_RULE_SET_SIGNATURE[1] && heap[i + 2] == END_OF_RULE_SET_SIGNATURE[2] && heap[i + 3] == END_OF_RULE_SET_SIGNATURE[3] && heap[i + 4] == END_OF_RULE_SET_SIGNATURE[4]){complete = true; break;}

		if (i >= 0x04 && heap[i] == RULE_LEN_DELIMITER[0] && heap[i + 1] == RULE_LEN_DELIMITER[1] && (heap[i + 2] == RULE_LEN_DELIMITER[2] || heap[i + 2] == CHILD_RULE_LEN_DELIMITER[2]) && heap[i + 3] == RULE_LEN_DELIMITER[3] && heap[i + 4] == RULE_LEN_DELIMITER[4]){
			bool is_child = heap[i + 2] == CHILD_RULE_LEN_DELIMITER[2];

			// the 4 hex chars right before the delimiter are the length
			long long len_rule_len = 0x00;
			int bad = 0x00;
			for (int k = 0x04; k > 0x00; k--){
				int v = hex_nibble(heap[i - k]);
				if (v < 0){ bad = 1; break; }
				len_rule_len = (len_rule_len << 4) | v;
			}
			if (bad){ continue; } // not a real record, keep scanning

			if (!is_child){
				index++;
			}

			if (is_child && skipping){ continue; } // its hex has no ';', so scanning on steps over it
			if (is_child && rule_sets[number_of_rules_stored - 1].nchildren >= MAX_NUMBER_OF_CHILD_RULESETS){
				number_of_rules_stored--; // a parent is kept with all of its children or not at all
				skipping = true;
				continue;
			}
			if (!is_child && number_of_rules_stored >= MAX_NUMBER_OF_PARENT_RULES){ complete = true; break; } // the stored parents already have all their children

			unsigned char* hex = heap + i + delim_len;

			// the rules come off the network: never trust the length
			if (len_rule_len <= 0 || len_rule_len >= (is_child ? MAX_LEN_OF_CHILD_RULESET : MAX_LEN_OF_PARENT_RULESET)){ break; }
			if (i + delim_len + (len_rule_len * 2) > MAX_SIZE_OF_HTTP_RECV_BUFFER){ break; }
			if (total_size_of_rulesets + len_rule_len > MAX_LEN_OF_PARENT_RULESET * MAX_NUMBER_OF_PARENT_RULES){ break; }

			// decode hex pairs straight into rule storage
			unsigned char* dst = heap_that_will_contain_rulesets + total_size_of_rulesets;
			for (long long b = 0x00; b < len_rule_len; b++){
				int hi = hex_nibble(hex[b * 2]);
				int lo = hex_nibble(hex[b * 2 + 1]);
				if (hi < 0 || lo < 0){ bad = 1; break; }
				dst[b] = (unsigned char)((hi << 4) | lo);
			}
			if (bad){ break; } // rule body was shorter than its length or not hex: stop, don't store junk

			if (is_child){
				rule_entry* parent = &rule_sets[number_of_rules_stored - 1];
				parent->children[parent->nchildren++] = (rule_entry){ .pointer = dst, .len = (short)len_rule_len };
			}
			else{
				rule_sets[number_of_rules_stored] = (rule_entry){ .pointer = dst, .len = (short)len_rule_len, .nchildren = 0,
					.children = child_rules + (long long)number_of_rules_stored * MAX_NUMBER_OF_CHILD_RULESETS, .index = index - 1 };
				number_of_rules_stored++;
				skipping = false;
			}

			i += delim_len + (len_rule_len * 2) - 1; // - 1 because the for loop's i++ runs next
			total_size_of_rulesets += len_rule_len;
		}
	}
	// cut off early: the last parent may be missing children, and a parent without them alerts on too much
	if (!complete && !skipping){ number_of_rules_stored--; }
	return number_of_rules_stored;
}

static inline int fetch_rulesets(unsigned char* hostname, rule_entry* rule_sets, rule_entry* child_rules, unsigned char* rule_content){
	
	unsigned char p1[] = "GET /rules/ids HTTP/1.1\r\nHost:	";
	unsigned char p2[] = "\r\nConnection: close\r\n\r\n"; // a blank line ends the HTTP headers

	unsigned char* empheral_storage_request_builder = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); 
	unsigned char* empheral_storage_for_request = mmap(NULL, MAX_LEN_OF_PARENT_RULESET * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); 
	unsigned char* strs[] = {p1, hostname, p2};

	http_header_builder(empheral_storage_request_builder, 3, 4096, strs);
	send_request_and_save_response(empheral_storage_for_request, empheral_storage_request_builder, 443, RULESET_PROVIDER_IP);
	
	int number_of_rules = populate_rulesets(empheral_storage_for_request, rule_content, rule_sets, child_rules);
	
	munmap(empheral_storage_request_builder, 4096);
	munmap(empheral_storage_for_request, MAX_LEN_OF_PARENT_RULESET * 4096);
	
	return number_of_rules;
}



static inline int configure_network_tap(unsigned char* hostname){
	int socket_fd, if_index;

	socket_fd = socket(AF_PACKET, SOCK_RAW, my_htons(ETH_P_ALL)); // AF_PACKET == L2-L7 data!!!  (For now we will only DO ipv4) ; SOCK_RAW == handle headers myself ; htons(ETH_P_ALL) == this means Ipv4, Ipv6, vlan, ARP, LLDP, etc...

	if_index = if_nametoindex(if_name);
	struct sockaddr_ll raw_socket_structure = {0x00}; // sub rsp, sizeof(sockaddr_ll)
							  
	raw_socket_structure.sll_family = AF_PACKET; // mov [rsp + sizeof(sockaddr_ll)], AF_PACKET_VALUE
	raw_socket_structure.sll_protocol = my_htons(ETH_P_ALL); // mov [rsp + sizeof(sockaddr_ll)], AF_PACKET_VALUE
	raw_socket_structure.sll_ifindex = if_index;
		
	bind(socket_fd, (struct sockaddr *)&raw_socket_structure, sizeof(raw_socket_structure));
	
	struct packet_mreq mr = {0x00};
	mr.mr_ifindex = if_index;
	mr.mr_type = PACKET_MR_PROMISC;
	
 	setsockopt(socket_fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mr, sizeof(mr));
	
	return socket_fd;
}

// returns 1 if `rule` matches `data` at this exact spot ('?' in a rule matches any byte)
static inline int rule_matches_here(unsigned char* data, unsigned char* rule, short rule_len){
	for (int b = 0x00; b < rule_len; b++){
		if (rule[b] != QUESTION_MARK_HEX && data[b] != rule[b]){
			return 0;
		}
	}
	return 1;
}

// returns 1 if every child of rule r is somewhere in data. Only runs once r's parent has matched.
static inline int rule_children_match(rule_entry* r, unsigned char* data, long long plen){
	for (int c = 0x00; c < r->nchildren; c++){
		rule_entry* child = &r->children[c];
		long long off = 0x00;
		while (off + child->len <= plen && !rule_matches_here(data + off, child->pointer, child->len)){ off++; }
		if (off + child->len > plen){ return 0; }
	}
	return 1;
}

#include "ids_ahocorasick.h" // CLAUDE: Aho-Corasick engine; must come after rule_entry, QUESTION_MARK_HEX, rule_matches_here() and rule_children_match()
#include "parse_tls_sni.c"   // CLAUDE: print_tls_sni()
#include "web_socket.c"      // CLAUDE: web_socket_connect/send/close, the IDS's WebSocket to rulesrv.py
#include "multi_thread.c"    // CLAUDE: the worker threads; must come after parse_tls_sni.c
#include "sensor_stats.c"   // CLAUDE: loss accounting; after multi_thread.c, whose counters it reports

static inline int create_key_pair_value(unsigned char* key_pair_value_buffer, unsigned char* key, unsigned char* value){
	long long total_written = 0x00, key_len = 0x00, value_len = 0x00;
	
	key_len += my_str_len(key);
	value_len += my_str_len(value);

	my_mem_cpy(key_pair_value_buffer, key, key_len);
	total_written += key_len;

	my_mem_cpy((void*)((long long)key_pair_value_buffer + total_written), value, value_len);

	total_written += value_len;

	return total_written; 
}

static inline bool is_this_an_encrypted_protocol(struct iphdr* l3, void* pl4){
	bool return_result = false;
	
	switch(l3->protocol){
		case IPPROTO_TCP:
	
			struct tcphdr* l4_tcp = pl4;

			if (my_ntohs(l4_tcp->source) == HTTPS_PORT || my_ntohs(l4_tcp->dest) == HTTPS_PORT){ // https, rtsp
				// skip goto after the 1000 pcap while loop?
				short l4_len = l4_tcp->doff * 4;

				unsigned char* l7 = (unsigned char*)((size_t)pl4 + l4_len);

				post_packet(&workers[HTTPS_WORKER], l7);

				return_result = true;

			}
			else if (my_ntohs(l4_tcp->source) == RTSP_PORT || my_ntohs(l4_tcp->dest) == RTSP_PORT){
				return_result = true;

				// skip goto after the 1000 pcap while loop?
			}
			else if (my_ntohs(l4_tcp->source) == SIP_OVER_TLS || my_ntohs(l4_tcp->dest) == SIP_OVER_TLS){
				return_result = true;

				// skip goto after the 1000 pcap while loop?
			}      
			return return_result;  
  
		case IPPROTO_UDP:  
			struct udphdr* l4_udp = pl4;
			
			//  DOHS
			if (my_ntohs(l4_udp->source) == DOH_PORT || my_ntohs(l4_udp->dest) == DOH_PORT){
				// skip goto after the 1000 pcap while loop?
				return_result = true;
			}
			else if (my_ntohs(l4_udp->source) == QUIC_PORT || my_ntohs(l4_udp->dest) == QUIC_PORT){
				return_result = true;
				// skip goto after the 1000 pcap while loop?
			}
			return return_result;  

	
	}
}


static ac_automaton ids_ac;  // CLAUDE: the IDS's automaton; main() rebuilds it after every rule fetch
			     //
static inline bool parse_rulesets(unsigned char* hostname, int socket_fd, rule_entry* rules){

	int number_ipv4_packets_parsed = 0x00, pervious_rule_index_found = -1, previous_destination_ip = 0x00;
	
	unsigned char* heap = mmap(NULL, MAX_PACKET_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);



	while (number_ipv4_packets_parsed < 100000){
		begin_while_loop:

		ss_wait_begin(); // CLAUDE: loss accounting (sensor_stats.c): time since the last frame was spent busy, not reading
		ssize_t n = ss_frame(heap, recvfrom(socket_fd, heap, MAX_PACKET_SIZE, MSG_TRUNC, NULL, NULL), MAX_PACKET_SIZE); // CLAUDE: MSG_TRUNC returns a frame's real length so ss_frame can count truncation; it hands back n clamped to the buffer. We could of provided a new sockaddr_ll for the kernel to populate IE it would of told us if the packets were for us or NOT we know they are not becuase it is a port mirror 
		if (n < (ssize_t)(sizeof(struct ethhdr) + sizeof(struct iphdr))){ continue; } // error or too short to be IPv4
		set_current_packet(heap, n); // CLAUDE: tells post_packet() where this packet ends, so it needs no length

		unsigned char* starting_point_of_yara_scanning = NULL; 
		long long scan_for_how_many_bytes = 0x00;
        
		struct ethhdr *eth = (struct ethhdr*)heap;

		if (my_ntohs(eth->h_proto) == ETH_P_IP){ // Is this a IPV4 Packet?
			short l2_len = sizeof(struct ethhdr);
			struct iphdr* l3 = (struct iphdr*)((unsigned long long)heap + l2_len);

			short l3_len = (short) (l3->ihl * 0x04);
			if (l3_len < 20 || l2_len + l3_len > n){ SS_INC(ss_cap.bad_ipv4_header); continue; } // bogus IP header length

			
			unsigned char* new_pointer = (void*)((unsigned long long)l3 + l3_len); // L4
			
			if(is_this_an_encrypted_protocol(l3, (void*)new_pointer)){
				 // CLAUDE: copy it to the encrypted worker thread's queue
				number_ipv4_packets_parsed++;
				goto begin_while_loop;
			}
			switch (l3->protocol){
        		case IPPROTO_ICMP:    
					puts("ICMP");    
					// pointer_to_l4 = (void*)l4;
					break;   // 1
        		case IPPROTO_IGMP:    
					puts("IGMP");    
					break;   // 2
        		case IPPROTO_IPIP:    
					puts("IPIP");    
					break;   // 4
        		case IPPROTO_TCP: {
					if (l2_len + l3_len + (long long)sizeof(struct tcphdr) > n){ break; } // truncated TCP header
					struct tcphdr* l4 = (struct tcphdr*)new_pointer;
					short l4_len = l4->doff * 4;
					if (l4_len < 20){ break; }

					// new_pointer is already past L2 + L3, so only skip the TCP header
					starting_point_of_yara_scanning = (unsigned char*)((unsigned long long)new_pointer + l4_len); 
					// tot_len is big-endian on the wire
					scan_for_how_many_bytes = (long long)my_ntohs(l3->tot_len) - (l3_len + l4_len);

					// never scan past what recvfrom actually gave us
					long long bytes_in_buffer = n - (l2_len + l3_len + l4_len);
					if (scan_for_how_many_bytes > bytes_in_buffer){ scan_for_how_many_bytes = bytes_in_buffer; }
					break;   // 6
				}
        		case IPPROTO_UDP:     
					puts("UDP");   
					//pointer_to_l4 = (void*)l4;
	       			break;   // 17
        		case IPPROTO_IPV6:    
					puts("IPv6-in-IPv4"); 
					break; // 41
        		case IPPROTO_GRE:     
					puts("GRE");    
	       			break;   // 47
        		case IPPROTO_ESP:     
					puts("ESP");     
					break;   // 50
        		case IPPROTO_AH:      
					puts("AH");      
					break;   // 51
        		case 89:              
					puts("OSPF");    
					break;
        		case IPPROTO_PIM:     
					puts("PIM");     
					break;   // 103
        		case 112:             
					puts("VRRP");    
					break;
        		case IPPROTO_SCTP:    
					puts("SCTP");    
					break;   // 132
        		case IPPROTO_UDPLITE: 
					puts("UDP-Lite"); 
					break;  // 136
        		default:
				// Packet CANNOT BE ipv4 SKIPP PROCESSING defense in depth failsafe
					printf("Unknown");
					break;
    		}
			
			if (starting_point_of_yara_scanning != NULL && scan_for_how_many_bytes > 0){
				uint64_t scan_started = ss_ns(); // CLAUDE: loss accounting: what scanning costs per packet
				int ac_hit = ac_scan(&ids_ac, starting_point_of_yara_scanning, scan_for_how_many_bytes); // CLAUDE: one pass finds the lowest-numbered matching rule, or -1
				ss_scan_done(scan_started);
				if (ac_hit >= 0){ // CLAUDE: ac_scan already checked the whole rule at the spot it matched, so alert on that rule directly
					if ((pervious_rule_index_found == -1 || pervious_rule_index_found != ac_hit) || previous_destination_ip != (int)l3->daddr){ // Ensure no repreated rules hit
						
						short len_of_current_rule = rules[ac_hit].len;
						unsigned char* ruleset = rules[ac_hit].pointer;
						int rule_index = rules[ac_hit].index; // read before the local rules[] below hides the rule table
						unsigned char* http_header = mmap(NULL, MAX_SIZE_HTTP_POST_REQUEST, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); 
						
						unsigned char p1[] = "POST /webhook/ids HTTP/1.1\r\nHost:	";
						unsigned char p2[] = "\r\nContent-Type: application/json\r\n";
						
						unsigned char* strs[] = {p1, hostname, p2, content_len, http_header_ending};
						
						int total_len = http_header_builder(http_header, 5, 4096, strs);
						
						unsigned char rules[][MAX_SIZE_OF_VALUE] = {0x00};
						unsigned char keys[][MAX_SIZE_OF_KEY] = {0x00};

						snprintf((char*)rules[0x00], MAX_SIZE_OF_VALUE, "%d", rule_index); // rulesrv looks the rule up by its position

						unsigned char key[] = "rule";
						my_mem_cpy(keys[0x00], key, my_str_len(key));
						printf("\n");
						for (int lam = 0x00; lam < len_of_current_rule; lam++) {
							printf("%c", ruleset[lam]);
						} 
						printf("\n");

						ss_stall_begin(); // CLAUDE: loss accounting: the capture thread reads nothing until the server closes this connection
						post_request_to_webhook(http_header, total_len, rules, keys, 0x01);
						ss_stall_end(SS_ALERT);
						printf("\n After Post \n");
						munmap(http_header, MAX_SIZE_HTTP_POST_REQUEST);
						pervious_rule_index_found = ac_hit; 
						previous_destination_ip = l3->daddr;
					}
				}
			}
			number_ipv4_packets_parsed++; // Incriment After Parsing ofc
		} 
	}
	munmap(heap, MAX_PACKET_SIZE); // main() calls this in a loop, so free it every time
}


int main(){
	int socket_fd;
	long long time_val1 = 0x00, time_val2 = 0x00;

	unsigned char* hostname = mmap(NULL, MAX_SIZE_HOSTNAME, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	rule_entry* primary_rules = mmap(NULL, sizeof(rule_entry) * MAX_NUMBER_OF_PARENT_RULES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); // Store 1000 rules 

	unsigned char* rule_content = mmap(NULL, MAX_LEN_OF_PARENT_RULESET * MAX_NUMBER_OF_PARENT_RULES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	
	rule_entry* child_rules = mmap(NULL, sizeof(rule_entry) * MAX_NUMBER_OF_PARENT_RULES * MAX_NUMBER_OF_CHILD_RULESETS, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); // child bytes live in rule_content with the parents'


	fetch_hostname(hostname);
	socket_fd = configure_network_tap(hostname);
	time_val2 = (long long)time(NULL);
	int number_of_rulesets = 0x00;
		
	web_socket* ws = malloc(sizeof(web_socket));

	connect_to_ids_websocket(ws);
	start_all_workers(); // CLAUDE: one thread per entry in workers[], running for the life of the program; parse_rulesets() feeds them
	ss_start(socket_fd, (const char*)if_name, (const char*)hostname); // CLAUDE: loss accounting: {"sensor_stats":...} every SS_SECONDS on its own WebSocket
	
	while (true){
		if ((time_val1 + RULE_REFRESH_SECONDS) <= time_val2){
			time_val1 = time_val2;
			printf("Within if!\n");
			ss_stall_begin(); // CLAUDE: loss accounting: the capture socket is open, but nothing reads it until the new rules are built
			number_of_rulesets = fetch_rulesets(hostname, primary_rules, child_rules, rule_content);
			ac_build(&ids_ac, primary_rules, number_of_rulesets); // CLAUDE: rebuild the automaton for the fresh rules
			ss_stall_end(SS_RULE_REFRESH);
		}else{
			time_val2 = (long long)time(NULL);
			printf("Parsing Rulesets\n");
			parse_rulesets(hostname, socket_fd, primary_rules);
		}
	}
} 
