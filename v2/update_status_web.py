"""HTTP adapter for a dedicated local, socket-activated status service.

Nginx overwrites X-Otkrytie-Origin with the configured HTTPS origin and
routes only the exact administrative paths to this Unix socket.
A root request may start an update to one exact published version; it can never
supply a command, URL or file path.
"""
import http.server
import json
import os
from pathlib import Path
import re
import socket
import socketserver
import subprocess

# Reuse the existing native ACL check, not the TLS handler or its permissions.
from gateway_tls_web import root_authorized
from update_status import snapshot
from release_metadata import check_preview
import web_update

PAGE = "/_otkrytie/updates"
ROUTE = PAGE + "/status"
RELEASE_ROUTE = PAGE + "/releases"
STATIC = {PAGE: ("update-web.html", "text/html; charset=utf-8"),
          PAGE + "/client.js": ("update-web.js", "text/javascript; charset=utf-8"),
          PAGE + "/style.css": ("update-web.css", "text/css; charset=utf-8")}
CSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
SOCKET_PATH = "/run/otkrytie-update-status.sock"
ORIGIN = re.compile(r"https://[A-Za-z0-9.-]{1,253}(?::[0-9]{1,5})?")
MAX_RESPONSE = 64 * 1024


class Handler(http.server.BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(8)
        super().setup()

    def log_message(self, *_):
        # Do not log request URLs, headers, credentials or response details.
        pass

    def respond(self, code, payload):
        body = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8")
        self.send_bytes(code, body, "application/json; charset=utf-8",
                        "default-src 'none'; frame-ancestors 'none'")

    def send_bytes(self, code, body, content_type, csp):
        if len(body) > MAX_RESPONSE:
            code = 503
            body = b'{"message":"Status unavailable"}'
            content_type = "application/json; charset=utf-8"
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Otkrytie-Updates", "1")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", csp)
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self.close_connection = True

    def result(self, code, message):
        self.respond(code, {"message": message})

    def send_error(self, code, message=None, explain=None):
        # BaseHTTPRequestHandler otherwise echoes untrusted request details.
        self.result(code, "Запрос отклонён")

    def single_header(self, name):
        values = self.headers.get_all(name, [])
        return values[0] if len(values) == 1 else None

    def do_GET(self):
        resource = STATIC.get(self.path)
        if resource is None:
            return self.result(405 if self.path in (ROUTE, RELEASE_ROUTE) else 404, "Запрос отклонён")
        name, content_type = resource
        try:
            with Path(__file__).with_name(name).open("rb") as stream:
                body = stream.read(MAX_RESPONSE + 1)
        except OSError:
            return self.result(503, "Страница временно недоступна")
        self.send_bytes(200, body, content_type, CSP)

    do_HEAD = do_GET

    def do_OPTIONS(self):
        self.result(405 if self.path in (ROUTE, RELEASE_ROUTE, *STATIC) else 404, "Запрос отклонён")

    def do_POST(self):
        if self.path not in (ROUTE, RELEASE_ROUTE):
            return self.result(404, "Страница не найдена")
        origin = self.single_header("Origin")
        expected = self.single_header("X-Otkrytie-Origin")
        if not origin or not ORIGIN.fullmatch(origin) or origin != expected:
            return self.result(403, "Запрос должен выполняться из панели")
        lengths = self.headers.get_all("Content-Length", [])
        if self.headers.get_all("Transfer-Encoding", []) or lengths not in ([], ["0"]):
            return self.result(400, "Тело запроса не допускается")
        authorization = self.single_header("Authorization")
        if not authorization or not root_authorized(authorization):
            return self.result(403, "Требуется действующая роль root")
        if self.headers.get_all("X-Otkrytie-Apply", []):
            return self.apply(authorization)
        try:
            data = check_preview() if self.path == RELEASE_ROUTE else snapshot()
        except (OSError, ValueError, RuntimeError):
            return self.result(503, "Диагностика временно недоступна")
        self.respond(200, data)

    def apply(self, authorization):
        target = self.single_header("X-Otkrytie-Apply")
        token = authorization.removeprefix("Bearer ")
        if self.path != RELEASE_ROUTE or not target or token == authorization or not token.isascii():
            return self.result(400, "Запрос отклонён")
        try:
            web_update.launch(target, token)
        except web_update.Refused as refusal:
            return self.result(409, str(refusal))
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            return self.result(503, "Обновление не запустилось")
        self.respond(202, {"schema": 1, "state": "started", "target": target})


def main():
    if (os.geteuid() != 0 or os.environ.get("LISTEN_PID") != str(os.getpid())
            or os.environ.get("LISTEN_FDS") != "1"):
        raise SystemExit("Run via dedicated update-status socket")
    # Single synchronous worker: bounded concurrent privileged operations.
    with socketserver.UnixStreamServer(SOCKET_PATH, Handler, bind_and_activate=False) as server:
        server.socket.close()
        server.socket = socket.socket(fileno=3)
        if (server.socket.family != socket.AF_UNIX
                or server.socket.type != socket.SOCK_STREAM
                or server.socket.getsockname() != SOCKET_PATH
                or not server.socket.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)):
            raise SystemExit("Unexpected inherited status socket")
        server.serve_forever()


if __name__ == "__main__":
    main()
