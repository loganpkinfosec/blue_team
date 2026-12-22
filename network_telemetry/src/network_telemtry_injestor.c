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
#include <linux/icmp.h>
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
#define HTTPS_PORT 443
#define QUIC_PORT HTTPS_PORT
#define RTSP_PORT 554
#define DOH_PORT 853
#define SIP_OVER_TLS 5061
#define TLS_SNI_CLIENT_HELLO_HANDSHAKE 0x16
#define OFFSET_TO_TLS_SNI_HEADER 0x72 
#define MAX_SIZE_OF_KEY_PAIR_VALUE 256 * 2
#define MAX_NUMBER_OF_JSON_KEY_PAIR_VALUES 150 // 25 packets * 6 key pairs each
#define MAX_LEN_OF_TLS_CLIENT_HELLO_PACKET 18437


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




#include "../../ids/src/parse_tls_sni.c" // CLAUDE: print_tls_sni(). ../../ids/src = shared with ids.c
#include "../../ids/src/web_socket.c"    // CLAUDE: web_socket_connect/send/close, the IDS's WebSocket to rulesrv.py
#include "web_socket_reconnect.c"        // CLAUDE: web_socket_send_or_reconnect(): brings a dead WebSocket back in the background; after web_socket.c
#include "tcp_track.c"                   // CLAUDE: TCP connection tracking; after web_socket_reconnect.c, which it sends with
#include "dns_tls_sni.c"                 // CLAUDE: the SNI of encrypted DNS (port 853); after web_socket_reconnect.c, which it sends with
#include "../../ids/src/multi_thread.c"  // CLAUDE: the worker threads; after parse_tls_sni.c, tcp_track.c and dns_tls_sni.c, whose handlers they call
#include "../../ids/src/sensor_stats.c"  // CLAUDE: loss accounting; after tcp_track.c and multi_thread.c, whose counters it reports

// copies key then value (each with its 0x00) into key_pair_values, and their addresses into key_pair_pointers for json_builder()
static inline void create_key_pair_value(unsigned char* key_pair_values, unsigned char* key_pair_pointers, unsigned char* key, unsigned char* value, long long* total_written_values, long long* total_written_pointers){
	unsigned char* strs[] = {key, value};
	for (int i = 0x00; i < 2; i++){
		unsigned char* p = key_pair_values + *total_written_values;
		long long len = my_str_len(strs[i]) + 1; // + 1 copies the 0x00 so json_builder's my_str_len stops here
		my_mem_cpy(p, strs[i], len);
		my_mem_cpy(key_pair_pointers + *total_written_pointers, &p, sizeof(char*)); // the pointer's value, not what it points to
		*total_written_values += len;
		*total_written_pointers += sizeof(char*);
	}
}

// our snprintf(dst, size, "%u", n): writes n as decimal digits then 0x00. dst needs 6 bytes for a port, 11 for any unsigned int
static inline void my_num_to_str(unsigned char* dst, unsigned int n){
	unsigned char digits[10];
	int len = 0x00;
	do { digits[len++] = '0' + n % 10; n /= 10; } while (n); // lowest digit first
	while (len--){ *dst++ = digits[len]; }                    // so copy them out in reverse
	*dst = 0x00;
}

// adds this packet's src, dst_ip, dst_port, src_port, transport_protocol, packet_len to the JSON buffers (6 key pairs = 12 pointers). sport/dport straight from the header (network order)
static inline void add_flow(unsigned char* vals, unsigned char* ptrs, long long* tv, long long* tp, struct iphdr* l3, uint16_t sport, uint16_t dport, unsigned char* transport_protocol, unsigned int packet_len){
	unsigned char src_port[6], dst_port[6]; // 65535 + 0x00
	unsigned char packet_len_str[11];       // any unsigned int + 0x00
	my_num_to_str(src_port, my_ntohs(sport));
	my_num_to_str(dst_port, my_ntohs(dport));
	my_num_to_str(packet_len_str, packet_len);
	create_key_pair_value(vals, ptrs, "src", inet_ntoa((struct in_addr){ l3->saddr }), tv, tp);
	create_key_pair_value(vals, ptrs, "dst_ip", inet_ntoa((struct in_addr){ l3->daddr }), tv, tp);
	create_key_pair_value(vals, ptrs, "dst_port", dst_port, tv, tp);
	create_key_pair_value(vals, ptrs, "src_port", src_port, tv, tp);
	create_key_pair_value(vals, ptrs, "transport_protocol", transport_protocol, tv, tp);
	create_key_pair_value(vals, ptrs, "packet_len", packet_len_str, tv, tp);
}

// ICMP has no ports: adds src, dst_ip, transport_protocol, ttl, icmp_type, icmp_data_len instead (also 6 key pairs = 12 pointers)
static inline void add_icmp_flow(unsigned char* vals, unsigned char* ptrs, long long* tv, long long* tp, struct iphdr* l3, struct icmphdr* icmp){
	unsigned char ttl[4], icmp_type[4], icmp_data_len[6]; // 255 + 0x00, 255 + 0x00, 65535 + 0x00
	// the IP header's total length, not n: ethernet pads frames under 60 bytes, and that padding is not ICMP data
	int data_len = my_ntohs(l3->tot_len) - (l3->ihl * 4) - (int)sizeof(struct icmphdr); // the 8 byte ICMP header is not data
	if (data_len < 0){ data_len = 0; } // bogus tot_len
	my_num_to_str(ttl, l3->ttl);
	my_num_to_str(icmp_type, icmp->type);
	my_num_to_str(icmp_data_len, data_len);
	create_key_pair_value(vals, ptrs, "src", inet_ntoa((struct in_addr){ l3->saddr }), tv, tp);
	create_key_pair_value(vals, ptrs, "dst_ip", inet_ntoa((struct in_addr){ l3->daddr }), tv, tp);
	create_key_pair_value(vals, ptrs, "transport_protocol", "ICMP", tv, tp);
	create_key_pair_value(vals, ptrs, "ttl", ttl, tv, tp);
	create_key_pair_value(vals, ptrs, "icmp_type", icmp_type, tv, tp);
	create_key_pair_value(vals, ptrs, "icmp_data_len", icmp_data_len, tv, tp);
}


static inline bool handle_packets(unsigned char* hostname, int socket_fd, web_socket* ws){

	int number_ipv4_packets_parsed = 0x00;
	long long total_written_values = 0x00, total_written_pointers = 0x00; // xor stack placements
	long long max_pointer_bytes = sizeof(char*) * MAX_NUMBER_OF_JSON_KEY_PAIR_VALUES * 0x02; // size of pointers_to_key_pair_values

	unsigned char* heap = mmap(NULL, MAX_PACKET_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	unsigned char* json_values = mmap(NULL, MAX_SIZE_OF_KEY_PAIR_VALUE * (MAX_NUMBER_OF_JSON_KEY_PAIR_VALUES * 0x02), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	unsigned char* pointers_to_key_pair_values = mmap(NULL, max_pointer_bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	while (total_written_pointers < max_pointer_bytes){ // each TCP/UDP/ICMP packet adds 12 pointers and MAX_NUMBER_OF_JSON_KEY_PAIR_VALUES * 2 is a multiple of 12, so it fills exactly
		ss_wait_begin(); // CLAUDE: loss accounting (sensor_stats.c): time since the last frame was spent busy, not reading
		ssize_t n = ss_frame(heap, recvfrom(socket_fd, heap, MAX_PACKET_SIZE, MSG_TRUNC, NULL, NULL), MAX_PACKET_SIZE); // CLAUDE: MSG_TRUNC returns a frame's real length so ss_frame can count truncation; it hands back n clamped to the buffer. We could of provided a new sockaddr_ll for the kernel to populate IE it would of told us if the packets were for us or NOT we know they are not becuase it is a port mirror 
		if (n < (ssize_t)(sizeof(struct ethhdr) + sizeof(struct iphdr))){ continue; } 
		set_current_packet(heap, n); // CLAUDE: tells post_packet() where this packet ends, so it needs no length

		struct ethhdr *eth = (struct ethhdr*)heap;

		if (my_ntohs(eth->h_proto) == ETH_P_IP){ // Is this a IPV4 Packet?
			short l2_len = sizeof(struct ethhdr);
			struct iphdr* l3 = (struct iphdr*)((unsigned long long)heap + l2_len);

			short l3_len = (short) (l3->ihl * 0x04);
			if (l3_len < 20 || l2_len + l3_len > n){ SS_INC(ss_cap.bad_ipv4_header); continue; } // bogus IP header length

			if (l3->protocol == IPPROTO_TCP || l3->protocol == IPPROTO_ICMP){ // CLAUDE: tcp_track.c gets every TCP packet (443 too), and ICMP for its unreachables
				post_packet(&workers[TCP_TRACK_WORKER], (unsigned char*)l3);
			}
			
			unsigned char* l4 = (void*)((unsigned long long)l3 + l3_len); // L4
		
			switch (l3->protocol){
        		case IPPROTO_ICMP: {
					puts("ICMP");
					// pointer_to_l4 = (void*)l4;
					if (l2_len + l3_len + (long long)sizeof(struct icmphdr) > n){ break; } // truncated ICMP header
					struct icmphdr* icmp = (struct icmphdr*)l4;
					add_icmp_flow(json_values, pointers_to_key_pair_values, &total_written_values, &total_written_pointers, l3, icmp);
					break;   // 1
				}
        		case IPPROTO_IGMP:    
					puts("IGMP");    
					break;   // 2
        		case IPPROTO_IPIP:    
					puts("IPIP");    
					break;   // 4
        		case IPPROTO_TCP: {
					if (l2_len + l3_len + (long long)sizeof(struct tcphdr) > n){ break; } // truncated TCP header
					struct tcphdr* tcp = (struct tcphdr*)l4;
					short l4_len = tcp->doff * 4;
					if (l4_len < 20){ break; }

					if (my_ntohs(tcp->source) == HTTPS_PORT || my_ntohs(tcp->dest) == HTTPS_PORT){
						post_packet(&workers[HTTPS_WORKER], l4 + l4_len); // the https worker pulls the SNI out of the L7
					}
					if (my_ntohs(tcp->dest) == DOH_PORT){ // CLAUDE: 853 = DNS over TLS. Only the client sends an SNI, so only packets going to 853
						post_packet(&workers[DNS_TLS_WORKER], (unsigned char*)l3);
					}
					// RTSP_PORT and SIP_OVER_TLS are encrypted too: no worker reads them yet

					add_flow(json_values, pointers_to_key_pair_values, &total_written_values, &total_written_pointers, l3, tcp->source, tcp->dest, "TCP", n); // n = every byte recvfrom() got for this packet, ethernet header included
					break;   // 6
				}
        		case IPPROTO_UDP: {
					puts("UDP");
					if (l2_len + l3_len + (long long)sizeof(struct udphdr) > n){ break; } // truncated UDP header
					struct udphdr* udp = (struct udphdr*)l4;
					if (my_ntohs(udp->dest) == DOH_PORT){ // CLAUDE: 853 over UDP = DNS over QUIC
						post_packet(&workers[DNS_TLS_WORKER], (unsigned char*)l3);
					}
					// QUIC_PORT (443) is encrypted: no worker reads it yet
					add_flow(json_values, pointers_to_key_pair_values, &total_written_values, &total_written_pointers, l3, udp->source, udp->dest, "UDP", n);
					break;   // 17
				}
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
			
			
			number_ipv4_packets_parsed++; // Incriment After Parsing ofc
		} 
	}
	// the buffers are full: send them as one {"flows":[{...},{...}]} message over the WebSocket
	unsigned char* body = mmap(NULL, MAX_SIZE_HTTP_POST_REQUEST, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	int off = 0x00;
	for (long long i = 0x00; i < total_written_pointers / sizeof(char*); i += 12){ // 12 pointers = the 6 key pairs add_flow() or add_icmp_flow() wrote for one packet
		off = json_builder("flows", (unsigned char**)pointers_to_key_pair_values + i, 12, body, off);
	}
	ss_stall_begin(); // CLAUDE: loss accounting: the capture thread reads nothing while this TLS write blocks
	web_socket_send_or_reconnect(ws, body, json_terminate(body, off)); // json_terminate() returns the JSON's length. CLAUDE: if the server is gone these flows are lost, and it reconnects in the background
	ss_stall_end(SS_FLOW_SEND);
	munmap(body, MAX_SIZE_HTTP_POST_REQUEST);

	munmap(heap, MAX_PACKET_SIZE); // main() calls this in a loop, so free it every time
	munmap(json_values, MAX_SIZE_OF_KEY_PAIR_VALUE * (MAX_NUMBER_OF_JSON_KEY_PAIR_VALUES * 0x02));
	munmap(pointers_to_key_pair_values, max_pointer_bytes);
}


int main(){
	int socket_fd;

	unsigned char* hostname = mmap(NULL, MAX_SIZE_HOSTNAME, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	fetch_hostname(hostname);
	socket_fd = configure_network_tap(hostname);
		
	web_socket* ws = malloc(sizeof(web_socket));

	connect_to_ids_websocket(ws); // handle_packets() sends {"flows":...} on this one, from the capture thread

	web_socket* tracker_ws = malloc(sizeof(web_socket)); // CLAUDE: the tracker's own: its worker thread sends on it, and a web_socket isn't thread-safe
	connect_to_ids_websocket(tracker_ws);
	if (tcp_track_init(tracker_ws) != 0){ puts("tcp_track: no randomness for the hash seed"); return 1; } // CLAUDE: the tcp_track worker owns tracker_ws from here
	web_socket* dns_tls_ws = malloc(sizeof(web_socket)); // CLAUDE: the dns_tls worker's own, for the same reason
	connect_to_ids_websocket(dns_tls_ws);
	dns_tls_init(dns_tls_ws);
	start_all_workers(); // CLAUDE: one thread per entry in workers[], running for the life of the program; handle_packets() feeds them. After tcp_track_init and dns_tls_init, so their workers see their web_sockets
	ss_start(socket_fd, (const char*)if_name, (const char*)hostname); // CLAUDE: loss accounting: {"sensor_stats":...} every SS_SECONDS on its own WebSocket
	
	while (true){
		handle_packets(hostname, socket_fd, ws);
	}
} 
