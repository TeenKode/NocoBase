"""Check the live socket, root authorization and HTTPS rotation on synthetic LXC."""
import argparse
import json
from pathlib import Path
import ssl
import subprocess
import tempfile
import urllib.error
import urllib.request

from initial_login import read_login

ROUTE = "/_otkrytie/tls"


def test(host):
    origin = f"https://{host}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(
        context=ssl.create_default_context(cafile="/etc/otkrytie/tls.crt")
    ))

    def fetch(path, data=None, headers=None, code=200):
        headers = headers or {}
        if data is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(data).encode()
        req = urllib.request.Request(origin + path, data=data, headers=headers)
        try:
            with opener.open(req, timeout=30) as response:
                if response.status != code:
                    raise AssertionError(f"{path}: expected {code}, got {response.status}")
                return response.read()
        except urllib.error.HTTPError as exc:
            if exc.code != code:
                raise AssertionError(f"{path}: expected {code}, got {exc.code}") from None
            return exc.read()

    assert b'<form id="tls">' in fetch(ROUTE)
    assert b"Authorization:" in fetch(ROUTE + "/client.js")
    fetch(ROUTE, {}, {"Origin": origin}, code=403)
    username, password = read_login(Path("/etc/otkrytie/initial-login.txt"))
    token = json.loads(fetch("/api/auth:signIn", {"account": username, "password": password},
                             {"X-Authenticator": "basic"}))["data"]["token"]
    fetch(ROUTE, {}, {"Origin": "https://other.example.test", "Authorization": "Bearer " + token}, code=403)
    fetch(ROUTE, {}, {"Origin": origin, "Authorization": "Bearer " + token}, code=422)
    with tempfile.TemporaryDirectory() as temp:
        cert = Path(temp) / "test.crt"
        key = Path(temp) / "test.key"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-days", "1", "-subj", "/CN=Acceptance", "-addext", f"subjectAltName=IP:{host}",
                        "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
        fetch(ROUTE, {"certificate": cert.read_text(), "key": key.read_text(), "ca": cert.read_text()},
              {"Origin": origin, "Authorization": "Bearer " + token})
        context = ssl.create_default_context(cafile=str(cert))
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                             urllib.request.HTTPSHandler(context=context))
        assert b'<form id="tls">' in fetch(ROUTE)
    print("Nginx and systemd TLS upload passed with a real verified certificate")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host")
    test(parser.parse_args().host)
