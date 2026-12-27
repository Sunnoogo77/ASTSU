"""Petite API de démonstration : elle répond en JSON, comme un vrai backend."""
import json
from http.server import BaseHTTPRequestHandler, HTTPServer


class Api(BaseHTTPRequestHandler):
    server_version = "LabAPI/1.0"

    def do_GET(self):
        body = json.dumps({"service": "commandes", "statut": "ok"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


HTTPServer(("", 8000), Api).serve_forever()
