"""Single-user, short-lived HTTPS callback. Bind to loopback only."""

import secrets
import ssl
import sys
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from .meta import MetaError
from .state import Stop

COOKIE = "__Host-creator-connect"


def handle(connection, host, path, raw_cookie, entry_point):
    callback = urlsplit(connection.config.callback)
    target = urlsplit(path)
    if host != callback.netloc or target.netloc or target.scheme or target.fragment:
        return 400, {}, b"Invalid origin"
    if path == entry_point and connection.pending is None:
        url, value = connection.begin()
        return (
            303,
            {
                "Location": url,
                "Set-Cookie": f"{COOKIE}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=600",
            },
            b"",
        )
    if target.path != callback.path:
        return 404, {}, b"Unknown path"
    jar = SimpleCookie()
    jar.load(raw_cookie)
    args = parse_qs(target.query, keep_blank_values=True, max_num_fields=12)
    if (
        COOKIE not in jar
        or len(args.get("state", [])) != 1
        or len(args.get("code", [])) != 1
        or "error" in args
    ):
        return 400, {}, b"Missing or declined consent. Start again."
    connection.finish(args["state"][0], jar[COOKIE].value, args["code"][0])
    return (
        200,
        {"Set-Cookie": f"{COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0"},
        b"Connected. You may close this tab.",
    )


def serve(connection, cert, key):
    """Run only on an owner-controlled host with HTTPS configured for this redirect."""
    if not sys.stdout.isatty():
        raise Stop("Open a private interactive terminal for consent.")
    url = urlsplit(connection.config.callback)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    start = "/connect/" + secrets.token_urlsafe(32)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            try:
                code, headers, text = handle(
                    connection,
                    self.headers.get("Host"),
                    self.path,
                    self.headers.get("Cookie", ""),
                    start,
                )
            except MetaError as exc:
                connection.state.record(connection.config.site, exc.state, "meta")
                code, headers, text = 400, {}, b"Identity was not verified. Check local status."
                self.server.done = True
            except Exception:  # noqa: BLE001 - no credential details in errors
                code, headers, text = 400, {}, b"Invalid or expired callback. Restart consent."
            if code == 200:
                self.server.done = True
            self.send_response(code)
            self.send_header("Cache-Control", "no-store")
            self.send_header(
                "Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"
            )
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            for name, val in headers.items():
                self.send_header(name, val)
            self.end_headers()
            self.wfile.write(text)

    class Local(HTTPServer):
        done = False

        def handle_error(self, *args):
            pass

        def get_request(self):
            sock, addr = super().get_request()
            sock.settimeout(5)
            return ctx.wrap_socket(sock, server_side=True), addr

    with Local(("127.0.0.1", url.port or 443), Handler) as server:
        server.timeout = 1
        deadline = time.monotonic() + 600
        print("Open this one-time link in your own browser on this host. Do not share it.")
        print("https://" + url.netloc + start)
        while not server.done and time.monotonic() < deadline:
            server.handle_request()
        if not server.done:
            raise Stop("Consent timed out.")
