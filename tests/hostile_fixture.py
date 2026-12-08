"""Hostile fixture: broken status codes, garbage bodies, malformed markup."""

import random
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

GARBAGE = bytes(random.getrandbits(8) for _ in range(512))

HOME = b"""<html><head><title>x</title><meta http-equiv="Content-Security-Policy" content="default-src ;;;; 'unsafe-inline' ; ; script-src ;"></head>
<body><div id="dup"></div><div id="dup"></div><script src=""></script><a href="::bad-url::">x</a>""" + GARBAGE + b"</body></html>"


class Handler(BaseHTTPRequestHandler):
    def _send(self, body: bytes, content_type: str = "text/html", status: int = 200):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Set-Cookie", "a=b")
        self.send_header("Set-Cookie", "weird name with spaces=v")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            self._send(HOME, "text/html", 500)
        elif self.path == "/.well-known/security.txt":
            self._send(GARBAGE, "text/plain", 200)
        elif self.path == "/graphql":
            self._send(b"", "application/json", 200)  # empty body 200 GraphQL-ish endpoint
        else:
            self._send(b"", "text/plain", 404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        self.rfile.read(length)
        self._send(b"{invalid json", "application/json", 200)

    def log_message(self, fmt, *args):
        return


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8898), Handler).serve_forever()
