"""Local signed-preview preflight broker (CI-only, no apply action).

Root-only Unix peer plus live native root ACL. No arbitrary paths, commands,
URLs, file uploads, or execution of target release code. A future web adapter
must enforce Origin/CSRF independently. Verification is advisory, not a permit.
"""
import importlib.util
import json
import os
from pathlib import Path
import socket
import socketserver
import struct
import subprocess
import tempfile
import time

from release_metadata import inventory, select_preview
from update_auth import require_root
from update_operation import version, unique_object

SOCKET_PATH = "/run/otkrytie-update-broker.sock"
REQUEST_LIMIT = 12288
READ_TIMEOUT = 5
STAGING = Path("/root")
# Conservative staging-only lower bound; not a guarantee of backup capacity.
STAGING_MIN_BYTES = 8 * 1024**3


def load_updater():
    path = Path(__file__).with_name("update-v2.py")
    spec = importlib.util.spec_from_file_location("signed_updater", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def decode_request(raw):
    if not isinstance(raw, bytes) or len(raw) > REQUEST_LIMIT or not raw.endswith(b"\n"):
        raise ValueError("Invalid broker request")
    data = json.loads(raw, object_pairs_hook=unique_object)
    if (not isinstance(data, dict) or set(data) != {"action", "version", "session"}
            or data["action"] != "verify"
            or version(data["version"]) < (0, 1, 0)
            or not isinstance(data["session"], str)):
        raise ValueError("Unsupported broker request")
    return data


def result(state, target=None):
    return {"schema": 1, "state": state, "target": target, "apply_enabled": False,
            "signature_verified": state == "verified_compatible",
            "compatibility": "compatible" if state == "verified_compatible" else "unknown"}


def verify_target(target, session):
    # Serialize with CLI updates and certificate replacement; no nested lock.
    updater = load_updater()
    with updater.install_lock(), updater.gateway_lock():
        require_root(session)
        previous, _, _, bootstrap, _ = updater.preflight_target(target)
        if (updater.DATA / "storage.failed").exists():
            raise ValueError("Previous rollback needs review")
        selected = select_preview(inventory())
        if selected is None or selected["version"] != target:
            raise ValueError("Expected latest published preview")
        info = os.statvfs(STAGING)
        if info.f_bavail * info.f_frsize < STAGING_MIN_BYTES:
            return result("insufficient_staging_space", target)
        with tempfile.TemporaryDirectory(prefix=".otkrytie-preflight-", dir=STAGING) as temp:
            bundle = updater.staged_bundle(Path(temp), target, None)
            updater.check_compatibility(bundle, bootstrap)
            # Recheck permission after potentially lengthy verification.
            require_root(session)
        return result("verified_compatible", target)


def dispatch(raw, uid):
    if uid != 0:
        return result("denied")
    try:
        data = decode_request(raw)
    except (ValueError, TypeError, RecursionError):
        return result("invalid_request")
    try:
        require_root(data["session"])
    except ValueError:
        return result("denied")
    try:
        return verify_target(data["version"], data["session"])
    except BlockingIOError:
        return result("busy", data["version"])
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        return result("verification_refused", data["version"])


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            _, uid, _ = struct.unpack("3i", self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
            if uid != 0:
                self.request.sendall(b'{"schema":1,"state":"denied","apply_enabled":false}\n')
                return
            # One bounded request; absolute read deadline prevents slow drip.
            deadline = time.monotonic() + READ_TIMEOUT
            raw = bytearray()
            while len(raw) <= REQUEST_LIMIT:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return
                self.request.settimeout(remaining)
                chunk = self.request.recv(min(4096, REQUEST_LIMIT + 1 - len(raw)))
                if not chunk:
                    break
                raw.extend(chunk)
                if b"\n" in raw:
                    break
            payload = dispatch(bytes(raw), uid)
            self.request.settimeout(READ_TIMEOUT)
            self.request.sendall((json.dumps(payload, separators=(",", ":")) + "\n").encode("ascii"))
        except (OSError, ValueError):
            # No raw requests, session credentials or exception details.
            return


class BrokerServer(socketserver.UnixStreamServer):
    def handle_error(self, request, client_address):
        # Do not emit exception tracebacks or request contents.
        pass


def main():
    if (os.geteuid() != 0 or os.environ.get("LISTEN_PID") != str(os.getpid())
            or os.environ.get("LISTEN_FDS") != "1"):
        raise SystemExit("Run via dedicated broker socket")
    with BrokerServer(SOCKET_PATH, Handler, bind_and_activate=False) as server:
        server.socket.close()
        server.socket = socket.socket(fileno=3)
        if (server.socket.family != socket.AF_UNIX or server.socket.type != socket.SOCK_STREAM
                or server.socket.getsockname() != SOCKET_PATH
                or not server.socket.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)):
            raise SystemExit("Unexpected broker socket")
        server.serve_forever()


if __name__ == "__main__":
    main()
