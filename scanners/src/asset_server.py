import os
import ssl
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CERT, KEY = "asset_server.crt", "asset_server.key"
CRITICAL_ASSETS = "\r\n".join([
    "10.0.0.5:22[tcp],161[udp]:web01:web01.corp[443],api.corp[8443];true[public].1.3.6.1.2.1.1.1.0[up]",
    "10.0.0.6:80[tcp]:db01:;false",
])


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/crtical_assets":
            return self.send_error(404)
        body = CRITICAL_ASSETS.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    if not os.path.exists(CERT):  # self-signed cert, generated once
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "365",
                        "-subj", "/CN=localhost", "-keyout", KEY, "-out", CERT], check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT, KEY)
    server = ThreadingHTTPServer(("127.0.0.1", 8888), Handler)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    server.serve_forever()
