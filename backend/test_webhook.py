"""Tiny webhook receiver for testing SENTINEL alerts. Prints POST bodies."""
import json
from http.server import BaseHTTPRequestHandler, HTTPServer


class H(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(n).decode()
        print(f"\n=== ALERT RECEIVED ===\n{body}\n======================", flush=True)
        self.send_response(200)
        self.end_headers()

    def log_message(self, *a):
        pass


HTTPServer(("127.0.0.1", 9999), H).serve_forever()
