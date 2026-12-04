"""CI-only HTTP bridge to the fixed root-only verification broker.

Use a dedicated socket/service, not the synchronous status worker. Never
expose apply, arbitrary arguments or the raw broker response. The browser
must explicitly select the exact preview version; verification is advisory.
"""
import json
import os
import re
import socket
import socketserver
import struct
import time

from update_status_web import Handler as StatusHandler, ORIGIN
from update_auth import require_root
from update_operation import unique_object, version

ROUTE = "/_otkrytie/updates/verify"
SOCKET_PATH = "/run/otkrytie-update-verify.sock"
BROKER_PATH = "/run/otkrytie-update-broker.sock"
VERSION = re.compile(r"0\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
SESSION = re.compile(r"Bearer ([A-Za-z0-9._-]{1,8192})")
LIMIT = 4096
DEADLINE = 750
STATES = {"verified_compatible", "verification_refused", "insufficient_staging_space",
          "timeout", "busy", "denied", "invalid_request"}


def verify_via_broker(target, token):
    request = json.dumps({"action": "verify", "version": target, "session": token},
                         separators=(",", ":")).encode("ascii") + b"\n"
    deadline = time.monotonic() + DEADLINE
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(3)
        client.connect(BROKER_PATH)
        _, uid, _ = struct.unpack("3i", client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
        if uid != 0:
            raise ValueError("Unexpected broker peer")
        client.sendall(request)
        raw = bytearray()
        while len(raw) <= LIMIT and not raw.endswith(b"\n"):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Broker deadline")
            client.settimeout(remaining)
            chunk = client.recv(min(4096, LIMIT + 1 - len(raw)))
            if not chunk:
                break
            raw.extend(chunk)
    if len(raw) > LIMIT or not raw.endswith(b"\n"):
        raise ValueError("Invalid broker response")
    result = json.loads(raw, object_pairs_hook=unique_object)
    if (not isinstance(result, dict) or type(result.get("schema")) is not int
            or result["schema"] != 1 or result.get("apply_enabled") is not False
            or not isinstance(result.get("state"), str) or result["state"] not in STATES):
        raise ValueError("Invalid broker response")
    state = result["state"]
    if state not in ("denied", "invalid_request") and result.get("target") != target:
        raise ValueError("Broker target mismatch")
    if state == "verified_compatible" and (
            result.get("signature_verified") is not True
            or result.get("compatibility") != "compatible"):
        raise ValueError("Invalid verification evidence")
    return {"schema": 1, "state": state,
            "target": None if state in ("denied", "invalid_request") else target,
            "signature_verified": state == "verified_compatible",
            "compatibility": "compatible" if state == "verified_compatible" else "unknown",
            "apply_enabled": False}


class Handler(StatusHandler):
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
            return self.result(403, "Запрос должен выполняться из панели")
        if (self.headers.get_all("Transfer-Encoding", [])
                or self.headers.get_all("Content-Length", []) not in ([], ["0"])):
            return self.result(400, "Тело запроса не допускается")
        target = self.single_header("X-Otkrytie-Version")
        if not target or not VERSION.fullmatch(target) or version(target) < (0, 1, 0):
            return self.result(400, "Укажите точную версию Preview")
        auth = self.single_header("Authorization")
        match = SESSION.fullmatch(auth) if auth else None
        if not match:
            return self.result(403, "Требуется действующая роль root")
        token = match[1]
        try:
            require_root(token)
        except (ValueError, OSError):
            return self.result(403, "Требуется действующая роль root")
        try:
            result = verify_via_broker(target, token)
        except (OSError, ValueError, TypeError, RecursionError):
            return self.result(503, "Проверка временно недоступна")
        # Permission may have been revoked during the long verification.
        try:
            require_root(token)
        except (ValueError, OSError):
            return self.result(403, "Требуется действующая роль root")
        if result["state"] == "denied":
            return self.result(403, "Требуется действующая роль root")
        self.respond(200, result)


def main():
    if (os.geteuid() != 0 or os.environ.get("LISTEN_PID") != str(os.getpid())
            or os.environ.get("LISTEN_FDS") != "1"):
        raise SystemExit("Run via dedicated verification socket")
    with socketserver.UnixStreamServer(SOCKET_PATH, Handler, bind_and_activate=False) as server:
        server.socket.close()
        server.socket = socket.socket(fileno=3)
        if (server.socket.family != socket.AF_UNIX or server.socket.type != socket.SOCK_STREAM
                or server.socket.getsockname() != SOCKET_PATH
                or not server.socket.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)):
            raise SystemExit("Unexpected verification socket")
        server.serve_forever()


if __name__ == "__main__":
    main()
