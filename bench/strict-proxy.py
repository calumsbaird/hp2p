#!/usr/bin/env python3
"""A strict corporate-style HTTP proxy for the bench.

Forwards plain absolute-form HTTP requests (GET/POST), but refuses CONNECT
tunnels and any request asking for a protocol Upgrade (WebSockets), the way
many corporate proxies do. Long-poll friendly: one thread per request.
usage: strict-proxy.py [listen_host] [port]
"""
import http.client, sys, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOP = {"connection", "keep-alive", "proxy-connection", "proxy-authorization",
       "te", "trailers", "transfer-encoding", "upgrade"}

class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def deny(self, why):
        self.log_message("DENY %s %s (%s)", self.command, self.path, why)
        body = f"blocked by proxy policy: {why}\n".encode()
        self.send_response(403)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def do_CONNECT(self):
        self.deny("CONNECT tunnels not allowed")

    def forward(self):
        if self.headers.get("Upgrade"):
            return self.deny("protocol upgrade not allowed")
        u = urllib.parse.urlsplit(self.path)
        if u.scheme != "http" or not u.hostname:
            return self.deny("only absolute http:// URLs")
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else None
        hdrs = {k: v for k, v in self.headers.items() if k.lower() not in HOP}
        c = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=60)
        path = u.path + ("?" + u.query if u.query else "")
        c.request(self.command, path or "/", body=body, headers=hdrs)
        r = c.getresponse()
        data = r.read()
        self.send_response(r.status, r.reason)
        for k, v in r.getheaders():
            if k.lower() not in HOP and k.lower() != "content-length":
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
        c.close()

    do_GET = do_POST = do_PUT = do_DELETE = do_OPTIONS = do_HEAD = forward

host = sys.argv[1] if len(sys.argv) > 1 else "203.0.113.1"
port = int(sys.argv[2]) if len(sys.argv) > 2 else 3128
ThreadingHTTPServer((host, port), H).serve_forever()
