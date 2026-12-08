"""Local fixture site to exercise SiteProbe's new modules (offline, deterministic)."""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOME_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta http-equiv="Content-Language" content="en">
  <title>Fixture Site</title>
  <link rel="canonical" href="http://127.0.0.1:8899/">
  <script src="https://cdnjs.cloudflare.com/ajax/libs/jquery/3.4.1/jquery.min.js"></script>
  <script src="https://cdn.example.com/app.js"></script>
  <link rel="stylesheet" href="https://cdn.example.com/site.css" integrity="sha256-abc123">
  <link rel="alternate" hreflang="en" href="http://127.0.0.1:8899/">
  <link rel="alternate" hreflang="fr" href="http://127.0.0.1:8899/fr">
</head>
<body onclick="doThing()">
  <img id="logo" src="/logo.png">
  <img id="logo" src="/logo2.png">
  <font>Deprecated</font>
  <script>
    // jQuery v2.2.4 embedded banner example
    console.log('fixture inline script');
  </script>
</body>
</html>
"""

FR_HTML = """<!doctype html>
<html lang="fr">
<head><meta charset="utf-8"><title>Fixture FR</title>
  <link rel="alternate" hreflang="en" href="http://127.0.0.1:8899/">
  <link rel="alternate" hreflang="fr" href="http://127.0.0.1:8899/fr">
</head>
<body>FR</body>
</html>
"""

SECURITY_TXT = """Contact: mailto:security@example.com
Expires: 2099-01-01T00:00:00Z
Preferred-Languages: en
Canonical: http://127.0.0.1:8899/.well-known/security.txt
"""

OPENAPI = json.dumps({"openapi": "3.0.1", "info": {"title": "Fixture API", "version": "1.0.0"}, "paths": {"/things": {"get": {"summary": "list"}}}})


class Handler(BaseHTTPRequestHandler):
    def _send(self, body: bytes, content_type: str = "text/html; charset=utf-8", status: int = 200, extra: dict | None = None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; object-src 'none'")
        self.send_header("Server", "Apache/2.4.41 (Ubuntu)")
        self.send_header("Server-Timing", "db;dur=53")
        self.send_header("Alt-Svc", 'h3=":443"; ma=86400')
        self.send_header("Content-Language", "en")
        self.send_header("Set-Cookie", "fixture_session=abc123; Path=/; HttpOnly; SameSite=Lax; Secure")
        self.send_header("Set-Cookie", "tracker=xyz; Path=/; Domain=.127.0.0.1")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            self._send(HOME_HTML.encode())
        elif self.path == "/fr":
            self._send(FR_HTML.encode())
        elif self.path == "/.well-known/security.txt":
            self._send(SECURITY_TXT.encode(), "text/plain; charset=utf-8")
        elif self.path == "/openapi.json":
            self._send(OPENAPI.encode(), "application/json")
        elif self.path == "/graphql":
            self._send(b"<html><body>GraphiQL playground fixture</body></html>")
        elif self.path == "/logo.png":
            self._send(b"\x89PNG\r\n", "image/png")
        else:
            self._send(b"not found", "text/plain", 404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        self.rfile.read(length)
        if self.path == "/graphql":
            body = json.dumps({"data": {"__schema": {"queryType": {"name": "Query"}}}}).encode()
            self._send(body, "application/json")
        else:
            self._send(b"not found", "text/plain", 404)

    def log_message(self, fmt, *args):  # silence
        return


if __name__ == "__main__":
    server = ThreadingHTTPServer(("0.0.0.0", 8899), Handler)
    server.serve_forever()
