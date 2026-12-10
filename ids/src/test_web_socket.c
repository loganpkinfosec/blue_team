// test_web_socket.c - run by test_web_socket.py (make test-ws): connect, send one JSON message, close.   (written by Claude)
// Exit 0 only if all three worked.
#include "web_socket.c"

int main(int argc, char** argv){
	if (argc != 4){
		fprintf(stderr, "usage: %s host uri json\n", argv[0]);
		return 2;
	}
	web_socket ws;
	if (web_socket_connect(&ws, (unsigned char*)argv[1], (unsigned char*)argv[2]) != 0){ return 1; }
	int r = web_socket_send(&ws, (unsigned char*)argv[3], strlen(argv[3]));
	web_socket_close(&ws);
	return r == 0 ? 0 : 1;
}
