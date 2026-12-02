"""Check the native V2 API, not merely the static HTML or TCP listener."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
import stat
import time
import urllib.error
import urllib.request

class NotReady(Exception):
    pass

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def client(host, port, ca):
    # Only literal IPv4 endpoints, no redirects or ambient proxy configuration.
    host = str(ipaddress.IPv4Address(host))
    if not 1 <= port <= 65535:
        raise ValueError("Invalid API port")
    if ca is None and host != "127.0.0.1":
        raise ValueError("Plain HTTP readiness is loopback-only")
    context = ssl.create_default_context(cafile=str(ca) if ca else None)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
                                        urllib.request.HTTPSHandler(context=context))
    scheme = "https" if ca else "http"
    return opener, f"{scheme}://{host}:{port}/api/"

def request(opener, base, action, values=None, token=None):
    headers = {"Accept": "application/json", "X-Authenticator": "basic"}
    if token:
        headers["Authorization"] = "Bearer " + token
    data = None
    if values is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(values).encode()
    req = urllib.request.Request(base + action, data=data, headers=headers)
    try:
        with opener.open(req, timeout=5) as response:
            status, body = response.status, response.read(1024 * 1024 + 1)
    except urllib.error.HTTPError as error:
        with error:
            status, body = error.code, error.read(1024 * 1024 + 1)
    except urllib.error.URLError as error:
        if isinstance(error.reason, ssl.SSLError):
            raise ValueError("TLS verification failed") from None
        raise NotReady("API connection not ready") from None
    except (TimeoutError, ConnectionError):
        raise NotReady("API connection not ready") from None
    if status in (502, 503, 504):
        raise NotReady("API temporarily unavailable")
    if len(body) > 1024 * 1024:
        raise ValueError("API response exceeds limit")
    try:
        doc = json.loads(body)
    except (ValueError, UnicodeError):
        raise ValueError("Expected native JSON API response") from None
    if not isinstance(doc, dict):
        raise ValueError("Expected native JSON API object")
    return status, doc

def guest(opener, base):
    status, doc = request(opener, base, "departments:list?pageSize=1")
    if status not in (401, 403) or not isinstance(doc.get("errors"), list) or not doc["errors"]:
        raise ValueError(f"Native guest ACL readiness failed: HTTP {status}")

def wait_ready(opener, base, seconds):
    if not 1 <= seconds <= 300:
        raise ValueError("Invalid readiness timeout")
    deadline = time.monotonic() + seconds
    while True:
        try:
            guest(opener, base)
            return
        except NotReady:
            if time.monotonic() >= deadline:
                raise ValueError("Native API readiness timeout") from None
            time.sleep(min(2, max(0, deadline - time.monotonic())))

def initial_password(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise ValueError("Initial login must be a protected root-owned file")
        raw = stream.read(4097)
    match = re.fullmatch(rb"Username: nocobase\nPassword: ([a-f0-9]{48})\n", raw)
    if not match:
        raise ValueError("Unexpected initial login file")
    return match[1].decode()

def verify_login(opener, base, password):
    status, doc = request(opener, base, "auth:signIn",
                          {"account": "nocobase", "password": password})
    data = doc.get("data")
    token = data.get("token") if isinstance(data, dict) else None
    if status != 200 or not isinstance(token, str) or not token:
        raise ValueError(f"Initial administrator authentication failed: HTTP {status}")
    status, doc = request(opener, base, "departments:list?pageSize=1", token=token)
    if status != 200 or not isinstance(doc.get("data"), list):
        raise ValueError(f"Authenticated department read failed: HTTP {status}")

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--ca", type=Path)
    p.add_argument("--wait", type=int, default=240)
    p.add_argument("--initial-login", type=Path)
    a = p.parse_args()
    if a.initial_login and not a.ca:
        p.error("Initial administrator authentication requires verified HTTPS")
    opener, base = client(a.host, a.port, a.ca)
    wait_ready(opener, base, a.wait)
    if a.initial_login:
        verify_login(opener, base, initial_password(a.initial_login))
        print("Verified HTTPS, native administrator authentication and guest ACL")
    else:
        print("Native API ready; guest ACL enforced")

if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, NotReady) as error:
        # Never emit response bodies, passwords or session tokens.
        raise SystemExit("Readiness check failed: " + str(error))
