"""Mock signing service. Signs whatever it is asked to sign and logs who asked.
It stands for any internal service that must only ever be reached by released code."""
import hashlib
import json
from http.server import BaseHTTPRequestHandler, HTTPServer


class H(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        sig = hashlib.sha256(b"demo-key" + body).hexdigest()
        print(json.dumps({"caller": self.client_address[0], "payload": body.decode()[:80], "signed": True}), flush=True)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps({"signature": sig}).encode())

    def log_message(self, *a):
        pass


HTTPServer(("0.0.0.0", 8080), H).serve_forever()
