"""Render a closed application route from an exact normal gateway config.

CI-only building block. The updater must persist operation state, hold the
gateway lock and stop all old workers before backup. Reload alone is unsafe.
"""
import os
from pathlib import Path
import re
import tempfile
from gateway import config

APPLICATION = re.compile(
    r"        location / \{\n"
    r"            proxy_pass http://127\.0\.0\.1:(?:13000|13002);\n"
    r"(?:            [^\n]+\n)+"
    r"        \}\n    \}\n\}\n\Z"
)
BLOCK = (
    '        location / {\n'
    '            add_header Retry-After 60 always;\n'
    '            add_header Cache-Control "no-store" always;\n'
    '            default_type text/plain;\n'
    '            return 503 "Otkrytie maintenance. Retry later.";\n'
    '        }\n    }\n}\n'
)


def render(host, settings, certificate_directory, normal):
    if len(settings) not in (7, 8):
        raise ValueError("Unexpected gateway settings")
    expected = config(host, *settings, certificate_directory=certificate_directory)
    if normal != expected:
        raise ValueError("Unsupported normal gateway configuration")
    candidate, count = APPLICATION.subn(lambda _: BLOCK, expected)
    if count != 1 or "proxy_pass http://127.0.0.1:" in candidate:
        raise ValueError("Cannot safely isolate the application route")
    return candidate


def durable_replace(path, content):
    """Caller holds shared lock and has validated the protected parent."""
    path = Path(path)
    fd, name = tempfile.mkstemp(prefix=".maintenance-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as output:
            os.fchmod(output.fileno(), 0o600)
            output.write(content)
            output.flush()
            os.fsync(output.fileno())
        os.replace(name, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(name).unlink(missing_ok=True)
