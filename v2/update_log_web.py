"""Independent read-only operation journal HTTP adapter (CI-only).

Requires a separately issued grant and an exact trusted Nginx route.
No native ACL lookup, grant issuance, mutation, application proxy or apply.
"""
import os
import socket
import socketserver

from update_log_access import GrantStore, ID, TOKEN, valid
from update_status_web import Handler as ResponseHandler, ORIGIN

ROUTE = "/_otkrytie/updates/log"
SOCKET_PATH = "/run/otkrytie-update-log.sock"


class Handler(ResponseHandler):
    def do_GET(self):
        self.result(405 if self.path == ROUTE else 404, "Запрос отклонён")

    do_HEAD = do_GET
    do_OPTIONS = do_GET

    def do_POST(self):
        if self.path != ROUTE:
            return self.result(404, "Страница не найдена")
        origin = self.single_header("Origin")
        expected = self.single_header("X-Otkrytie-Origin")
        if not origin or not ORIGIN.fullmatch(origin) or origin != expected:
            return self.result(403, "Доступ к журналу запрещён")
        lengths = self.headers.get_all("Content-Length", [])
        if self.headers.get_all("Transfer-Encoding", []) or lengths not in ([], ["0"]):
            return self.result(400, "Тело запроса не допускается")
        authorization = self.single_header("Authorization")
        operation = self.single_header("X-Otkrytie-Operation")
        if (not authorization or not authorization.startswith("UpdateLog ")
                or not valid(TOKEN, authorization[10:]) or not valid(ID, operation)):
            return self.result(403, "Доступ к журналу запрещён")
        try:
            entries = GrantStore().read_log(authorization[10:], operation)
        except (OSError, ValueError, RuntimeError):
            entries = None
        if entries is None:
            return self.result(403, "Доступ к журналу запрещён")
        self.respond(200, {"schema": 1, "entries": entries, "apply_enabled": False})


class LogServer(socketserver.UnixStreamServer):
    def handle_error(self, request, client_address):
        # No request, credential or traceback logging.
        pass


def main():
    if (os.geteuid() != 0 or os.environ.get("LISTEN_PID") != str(os.getpid())
            or os.environ.get("LISTEN_FDS") != "1"):
        raise SystemExit("Run via dedicated update-log socket")
    with LogServer(SOCKET_PATH, Handler, bind_and_activate=False) as server:
        server.socket.close()
        server.socket = socket.socket(fileno=3)
        if (server.socket.family != socket.AF_UNIX or server.socket.type != socket.SOCK_STREAM
                or server.socket.getsockname() != SOCKET_PATH
                or not server.socket.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)):
            raise SystemExit("Unexpected inherited log socket")
        server.serve_forever()


if __name__ == "__main__":
    main()
