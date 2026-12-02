"""HTTP adapter for the local Nginx-to-systemd TLS administration socket."""
import http.server
import json
import os
from pathlib import Path
import re
import socket
import socketserver
import tempfile
import urllib.error
import urllib.request

from gateway_tls import DIRECTORY, SERVICE, reload_service, replace_tls

ROUTE = "/_otkrytie/tls"
TOKEN = re.compile(r"Bearer [A-Za-z0-9._-]{1,8192}")
BODY_LIMIT = 720 * 1024
CSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"


class LocalRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def root_authorized(authorization):
    if not isinstance(authorization, str) or not TOKEN.fullmatch(authorization):
        return False
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), LocalRedirect())
    request = urllib.request.Request("http://127.0.0.1:13000/api/roles:check", headers={
        "Authorization": authorization, "X-Role": "root", "X-Authenticator": "basic",
        "Accept": "application/json",
    })
    try:
        with opener.open(request, timeout=5) as response:
            raw = response.read(128 * 1024 + 1)
            if len(raw) > 128 * 1024:
                return False
            data = json.loads(raw)
        role = data.get("data", data)
        return role.get("role") == "root" and role.get("allowAll") is True
    except (OSError, ValueError, AttributeError, RecursionError, TypeError):
        return False


def upload(payload):
    if not isinstance(payload, dict) or set(payload) - {"certificate", "key", "ca", "host"}:
        raise ValueError("Ожидается сертификат и закрытый ключ PEM")
    with tempfile.TemporaryDirectory(prefix=".upload-", dir=DIRECTORY) as directory:
        stage = Path(directory)
        paths = {}
        for name, limit in (("certificate", 256 * 1024), ("key", 64 * 1024), ("ca", 256 * 1024)):
            contents = payload.get(name)
            if name == "ca" and not contents:
                continue
            if not isinstance(contents, str) or not 0 < len(contents) <= limit or not contents.isascii():
                raise ValueError("Проверьте формат или размер файлов PEM")
            paths[name] = stage / name
            paths[name].write_text(contents, encoding="ascii")
        host = payload.get("host") or None
        if host is not None and (not isinstance(host, str) or len(host) > 253):
            raise ValueError("Неверное имя узла")
        return replace_tls(DIRECTORY, paths["certificate"], paths["key"], paths.get("ca"), host,
                           lambda: reload_service(SERVICE))


class Handler(http.server.BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(12)
        super().setup()

    def respond(self, status, body, content_type):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Otkrytie-TLS", "1")
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def result(self, status, message):
        self.respond(status, json.dumps({"message": message}).encode(), "application/json")

    def log_message(self, *_):
        # Credentials, request payloads, and authorization headers never enter logs.
        pass

    def do_GET(self):
        files = {
            ROUTE: ("tls-web.html", "text/html; charset=utf-8"),
            ROUTE + "/client.js": ("tls-web.js", "text/javascript; charset=utf-8"),
        }
        if self.path not in files:
            return self.result(404, "Страница не найдена")
        filename, content_type = files[self.path]
        self.respond(200, Path(__file__).with_name(filename).read_bytes(), content_type)

    def do_POST(self):
        if self.path != ROUTE:
            return self.result(404, "Страница не найдена")
        origin = self.headers.get("Origin")
        if not origin or origin != self.headers.get("X-Otkrytie-Origin"):
            return self.result(403, "Запрос должен выполняться из панели")
        if not root_authorized(self.headers.get("Authorization", "")):
            return self.result(403, "Требуется действующая сессия роли root")
        length = self.headers.get("Content-Length", "")
        if (self.headers.get("Transfer-Encoding") or not re.fullmatch(r"[0-9]{1,6}", length)
                or not 0 < int(length) <= BODY_LIMIT or self.headers.get_content_type() != "application/json"):
            return self.result(400, "Неверный формат запроса")
        try:
            data = json.loads(self.rfile.read(int(length)))
            address = upload(data)
        except BlockingIOError:
            return self.result(409, "Замена сертификата уже выполняется")
        except (OSError, ValueError):
            return self.result(422, "Сертификат не принят. Проверьте SAN, срок действия, ЦС и соответствие ключа.")
        self.result(200, f"Шлюз проверен по адресу https://{address}/")


class UnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def main():
    if (os.geteuid() != 0 or os.environ.get("LISTEN_PID") != str(os.getpid())
            or os.environ.get("LISTEN_FDS") != "1"):
        raise SystemExit("Run via otkrytie-tls.socket")
    with UnixServer(str(DIRECTORY), Handler, bind_and_activate=False) as server:
        server.socket.close()
        server.socket = socket.socket(fileno=3)
        server.serve_forever()


if __name__ == "__main__":
    main()
