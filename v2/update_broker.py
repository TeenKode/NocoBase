"""Local signed-preview preflight broker (CI-only, no apply action).

Root-only Unix peer plus live native root ACL. No arbitrary paths, commands,
URLs, file uploads, or execution of target release code. A future web adapter
must enforce Origin/CSRF independently. Verification is advisory, not a permit.
"""
import importlib.util
import hashlib
import json
from datetime import datetime, timezone
import re
import shutil
import uuid
import os
from pathlib import Path
import socket
import socketserver
import signal
import stat
import sys
import struct
import subprocess
import tempfile
import time

from release_metadata import inventory, select_preview
from update_auth import require_root
from update_operation import version, unique_object
from maintenance_gateway import durable_replace
from update_status import validate_verification_state as validate_state

SOCKET_PATH = "/run/otkrytie-update-broker.sock"
REQUEST_LIMIT = 12288
READ_TIMEOUT = 5
STAGING = Path("/var/cache/otkrytie-update-preflight")
JOB_TIMEOUT = 720
OWNER = 0
STATE_FILE = 'verification-state.json'
JOB_NAME = re.compile(r'\.job-[a-z0-9_]{8}')
WORKER_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "HOME": "/nonexistent"}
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


def verify_download_identity(path, selected):
    """Match the exact downloaded ZIP to the selected public release asset.

    The updater separately verifies Ed25519 with the installed trusted key.
    Metadata matching is not authentication and cannot authorize apply.
    """
    expected_size = selected.get("archive_bytes")
    expected_digest = selected.get("archive_sha256")
    if (type(expected_size) is not int or expected_size <= 0
            or not isinstance(expected_digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", expected_digest)):
        raise ValueError("Invalid selected archive identity")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != OWNER
                or before.st_mode & 0o077 or before.st_nlink != 1
                or before.st_size != expected_size):
            raise ValueError("Downloaded archive differs from selected asset")
        checksum = hashlib.file_digest(stream, "sha256").hexdigest()
        after = os.fstat(stream.fileno())
        if (checksum != expected_digest
                or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
            raise ValueError("Downloaded archive identity mismatch")


def verify_target(target, session):
    # Serialize with CLI updates and certificate replacement; no nested lock.
    updater = load_updater()
    with updater.install_lock(), updater.gateway_lock():
        require_root(session)
        previous, _, _, bootstrap, _ = updater.preflight_target(target)
        failed_storage = updater.DATA / "storage.failed"
        if failed_storage.exists() or failed_storage.is_symlink():
            raise ValueError("Previous rollback needs review")
        selected = select_preview(inventory(), include_digest=True)
        if selected is None or selected["version"] != target:
            raise ValueError("Expected latest published preview")
        info = os.statvfs(STAGING)
        if info.f_bavail * info.f_frsize < STAGING_MIN_BYTES:
            return result("insufficient_staging_space", target)
        with tempfile.TemporaryDirectory(prefix=".otkrytie-preflight-", dir=STAGING) as temp:
            bundle = updater.staged_bundle(Path(temp), target, None)
            verify_download_identity(Path(temp) / "download.zip", selected)
            updater.check_compatibility(bundle, bootstrap)
            # Refuse stale metadata if a newer preview appeared or the asset
            # changed while we were downloading and verifying.
            latest = select_preview(inventory(), include_digest=True)
            if latest is None or any(latest.get(key) != selected[key] for key in
                                     ("version", "archive_bytes", "archive_sha256")):
                raise ValueError("Selected preview changed during verification")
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


def check_cache():
    info = STAGING.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != OWNER
            or info.st_mode & 0o077 or STAGING.resolve(strict=True) != STAGING):
        raise ValueError("Unprotected broker cache")


def read_state():
    check_cache()
    try:
        fd = os.open(STAGING / STATE_FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != OWNER
                or info.st_mode & 0o077 or info.st_nlink != 1):
            raise ValueError("Unprotected verification state")
        raw = stream.read(4097)
    if len(raw) > 4096:
        raise ValueError("Oversized verification state")
    return validate_state(json.loads(raw, object_pairs_hook=unique_object))


def write_state(data):
    check_cache()
    validate_state(data)
    durable_replace(STAGING / STATE_FILE, (json.dumps(data, sort_keys=True) + "\n").encode("ascii"))


def stamp():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def recover_cache():
    """Only at systemd service startup, after the previous cgroup is stopped."""
    state = read_state()
    jobs = []
    for path in STAGING.iterdir():
        if path.name == STATE_FILE:
            continue
        info = path.lstat()
        if (not JOB_NAME.fullmatch(path.name) or not stat.S_ISDIR(info.st_mode)
                or info.st_uid != OWNER or info.st_mode & 0o077
                or path.is_mount() or not shutil.rmtree.avoids_symlink_attacks):
            raise ValueError("Unexpected cache entry; manual review required")
        jobs.append(path)
    # Validate the entire inventory before deleting any recognized job.
    for path in jobs:
        shutil.rmtree(path)
    if state is not None and state["state"] == "running":
        state.update(state="interrupted", finished_at=stamp())
        write_state(state)
    directory = os.open(STAGING, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def run_bounded(raw):
    # Do not let rejected or malformed requests replace the last authorized
    # job's state. Recheck ACL inside the worker as well.
    try:
        request = decode_request(raw)
    except (ValueError, TypeError, RecursionError):
        return result("invalid_request")
    try:
        require_root(request["session"])
    except ValueError:
        return result("denied")
    target = request["version"]
    try:
        previous = read_state()
        if previous is not None and previous["state"] == "running":
            return result("busy", target)
        state = {"schema": 1, "job": uuid.uuid4().hex, "target": target,
                 "state": "running", "started_at": stamp(), "finished_at": None}
        write_state(state)
        payload = run_worker(raw)
        state.update(state=payload["state"], finished_at=stamp())
        write_state(state)
        return payload
    except (OSError, ValueError, TypeError, RecursionError):
        return result("verification_refused", target)


def run_worker(raw):
    """Run one verification in a separate process group with a wall deadline.

    Parent owns the private staging directory, so timeout cleanup does not
    depend on the worker's finally blocks. Never pass credentials in argv.
    """
    try:
        request = decode_request(raw)
    except (ValueError, TypeError, RecursionError):
        return result("invalid_request")
    target = request["version"]
    try:
        check_cache()
        with tempfile.TemporaryDirectory(prefix=".job-", dir=STAGING) as directory:
            command = [sys.executable, "-B", str(Path(__file__).resolve()), "--worker", directory]
            with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, env=WORKER_ENV,
                                  start_new_session=True) as worker:
                try:
                    output, _ = worker.communicate(raw, timeout=JOB_TIMEOUT)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(worker.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    worker.communicate()
                    return result("timeout", target)
                if worker.returncode != 0 or len(output) > 4096:
                    return result("verification_refused", target)
                payload = json.loads(output, object_pairs_hook=unique_object)
                if not isinstance(payload, dict):
                    raise ValueError("Invalid worker result")
                state = payload.get("state")
                if not isinstance(state, str) or state not in (
                        "denied", "busy", "invalid_request", "verification_refused",
                        "insufficient_staging_space", "verified_compatible"):
                    raise ValueError("Invalid worker state")
                expected = result(state, target if state not in ("denied", "invalid_request") else None)
                # Do not manufacture successful signature/compatibility evidence
                # from a state string alone. Reject drift across the IPC boundary.
                if (type(payload.get("schema")) is not int
                        or type(payload.get("signature_verified")) is not bool
                        or payload.get("apply_enabled") is not False
                        or payload != expected):
                    raise ValueError("Invalid worker evidence")
                return expected
    except (OSError, ValueError, TypeError, RecursionError, subprocess.SubprocessError):
        return result("verification_refused", target)


def worker_main(directory):
    global STAGING
    stage = Path(directory)
    if (os.geteuid() != 0 or stage.parent != STAGING or not stage.name.startswith(".job-")
            or stage.resolve(strict=True) != stage):
        raise ValueError("Unexpected worker staging")
    info = stage.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise ValueError("Unprotected worker staging")
    os.umask(0o077)
    STAGING = stage
    raw = sys.stdin.buffer.read(REQUEST_LIMIT + 1)
    print(json.dumps(dispatch(raw, 0), separators=(",", ":")), flush=True)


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
            payload = run_bounded(bytes(raw))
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
        recover_cache()
        server.serve_forever()


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--worker":
        worker_main(sys.argv[2])
    elif len(sys.argv) == 1:
        main()
    else:
        raise SystemExit("Unsupported broker invocation")
