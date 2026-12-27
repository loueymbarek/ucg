"""A server under an attacker's control, only for pipelines-e2e.sh: it sends the
grants in a file again and again, and writes down what the gateway reports."""
import http.server
import ssl
import sys

port, cert, key, answer, reports = sys.argv[1:]


class Handler(http.server.BaseHTTPRequestHandler):
    def reply(self, body):
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.reply(open(answer, "rb").read() if self.path.endswith("/grants") else b"{}")

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        with open(reports, "ab") as f:
            f.write(body + b"\n")
        self.reply(b"{}")


tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(cert, key)
server = http.server.ThreadingHTTPServer(("127.0.0.1", int(port)), Handler)
server.socket = tls.wrap_socket(server.socket, server_side=True)
server.serve_forever()
