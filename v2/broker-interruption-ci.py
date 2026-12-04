"""CI-only broker worker fixture: never used by the installed application.

The parent executes the real durable state and subprocess code; only the
authorization and the worker body are replaced so no network is contacted.
"""
import json
import os
from pathlib import Path
import sys
import time


if len(sys.argv) == 3 and sys.argv[1] == "--worker":
    stage = Path(sys.argv[2])
    sys.stdin.buffer.read()
    marker = stage / "fixture-ready.json"
    temporary = stage / ".fixture-ready.tmp"
    with temporary.open("x", encoding="ascii") as stream:
        json.dump({"pid": os.getpid(), "parent": os.getppid()}, stream)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, marker)
    fd = os.open(stage, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    while True:
        time.sleep(60)

if os.geteuid() != 0 or os.environ.get("OTKRYTIE_CI_BROKER_FIXTURE") != "1":
    raise SystemExit("CI fixture must be explicitly enabled as root")

import update_broker as broker

broker.require_root = lambda session: None
# The genuine run_worker builds its command from __file__. Point it to this
# fixture so it spawns the bounded, inert child above with a real Popen.
broker.__file__ = __file__
request = {"action": "verify", "version": "0.1.2", "session": "synthetic"}
broker.run_bounded((json.dumps(request) + "\n").encode("ascii"))
raise SystemExit("fixture unexpectedly completed before interruption")
