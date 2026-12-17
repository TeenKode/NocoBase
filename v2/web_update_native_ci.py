"""Hosted-runner check: a unit started from the sandboxed panel outlives it.

Uses real systemd with the status service's sandbox and the same pipe hand-off
as web_update.launch. No application, release or database is involved.
"""
import os
from pathlib import Path
import subprocess
import time

RESULT = Path("/run/otkrytie-ci-web-update")
PARENT = '''
import subprocess, time
p = subprocess.Popen(["systemd-run", "--quiet", "--collect", "--pipe", "--unit=otkrytie-ci-web-child",
    "/bin/sh", "-c", "v=$(cat); sleep 8; printf %s \\"$v\\" > /run/otkrytie-ci-web-update"],
    stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
p.stdin.write(b"synthetic.session")
p.stdin.close()
time.sleep(3)
'''


def main():
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.geteuid() != 0 or RESULT.exists():
        raise SystemExit("Disposable GitHub runner as root only")
    sandbox = ["--property=" + value for value in (
        "NoNewPrivileges=yes", "PrivateTmp=yes", "ProtectHome=yes", "ProtectSystem=strict",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6")]
    subprocess.run(["systemd-run", "--quiet", "--wait", "--collect", "--unit=otkrytie-ci-web-parent",
                    *sandbox, "/usr/bin/python3", "-c", PARENT], check=True, timeout=60)
    if RESULT.exists():
        raise SystemExit("Child finished before the parent stopped; nothing proven")
    deadline = time.monotonic() + 30
    while not RESULT.exists() and time.monotonic() < deadline:
        time.sleep(1)
    time.sleep(1)
    try:
        if RESULT.read_text() != "synthetic.session":
            raise SystemExit("Session was not handed over")
    finally:
        RESULT.unlink(missing_ok=True)
    print("UPD: update unit survived its sandboxed parent and received the session")


if __name__ == "__main__":
    main()
