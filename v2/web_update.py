"""Panel-initiated update: start a separate unit, then run the signed updater.

The browser chooses only an exact version. Paths, commands and the trusted key
are fixed locally. The session travels over a pipe, never argv or a file.
"""
import importlib.util
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading

from release_metadata import inventory, select_preview
from update_auth import read_session
from update_operation import OperationStore, version

UNIT = "otkrytie-web-update"
BACKUPS = Path("/var/lib/otkrytie-backups")
ETC = Path("/etc/otkrytie")
VERSION = re.compile(r"0\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")


class Refused(ValueError):
    """Safe, user-visible reason."""


def check_target(target):
    if not isinstance(target, str) or not VERSION.fullmatch(target):
        raise Refused("Укажите точную версию")
    installed = (ETC / "VERSION").read_text().strip()
    if version(target) <= version(installed):
        raise Refused("Версия не новее установленной")
    latest = select_preview(inventory(), include_digest=True)
    if latest is None or latest["version"] != target:
        raise Refused("Опубликованный выпуск изменился, проверьте релизы ещё раз")
    if OperationStore(ETC).read() is not None:
        raise Refused("Есть незавершённая операция обновления")


def launch(target, token):
    """Hand over to PID 1 so stopping the panel does not stop the update."""
    check_target(target)
    if subprocess.run(["systemctl", "is-active", "--quiet", UNIT + ".service"], timeout=10).returncode == 0:
        raise Refused("Обновление уже выполняется")
    script = str(Path("/opt/otkrytie/releases") / (ETC / "VERSION").read_text().strip() / "bootstrap/web_update.py")
    process = subprocess.Popen(
        ["systemd-run", "--quiet", "--collect", "--pipe", "--unit=" + UNIT,
         "--property=UMask=0077", "/usr/bin/python3", "-B", script, target],
        stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    process.stdin.write(token.encode("ascii"))
    process.stdin.close()
    try:
        code = process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        threading.Thread(target=process.wait, daemon=True).start()
        return
    if code != 0:
        raise Refused("Обновление не запустилось; смотрите journalctl -t " + UNIT)


def load_updater(path):
    spec = importlib.util.spec_from_file_location("signed_updater", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run_update(target, stream):
    token = read_session(stream)
    check_target(target)
    BACKUPS.mkdir(mode=0o700, exist_ok=True)
    updater = load_updater(Path(__file__).with_name("update-v2.py"))
    with tempfile.TemporaryDirectory(prefix=".otkrytie-web-", dir="/root") as temporary:
        stage = Path(temporary)
        # Signature checked with the installed key BEFORE running target code.
        bundle = updater.staged_bundle(stage, target, None)
        subprocess.run(["/usr/bin/python3", "-B", str(bundle / "v2/update-v2.py"), target,
                        "--bundle", str(stage / "download.zip"), "--backup-dir", str(BACKUPS),
                        "--session-stdin"], input=token.encode("ascii"), check=True)


def main():
    if os.geteuid() != 0 or len(sys.argv) != 2:
        raise SystemExit("Run from the update panel")
    os.umask(0o077)
    # The pipe hand-off leaves output detached; send it to the journal.
    journal = subprocess.Popen(["systemd-cat", "-t", UNIT], stdin=subprocess.PIPE)
    os.dup2(journal.stdin.fileno(), 1)
    os.dup2(journal.stdin.fileno(), 2)
    try:
        run_update(sys.argv[1], sys.stdin.buffer)
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        raise SystemExit("Web update failed: " + type(error).__name__)


if __name__ == "__main__":
    main()
