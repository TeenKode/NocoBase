"""Real HTTP parsing over a local socket pair; no real credentials or system writes."""
import json
import socket
import unittest
from unittest.mock import patch

import update_status_web as web


def exchange(method="POST", path=web.ROUTE, headers=None):
    if headers is None:
        headers = [
            ("Origin", "https://school.example"),
            ("X-Otkrytie-Origin", "https://school.example"),
            ("Authorization", "Bearer synthetic-token"),
            ("Content-Length", "0"),
        ]
    request = f"{method} {path} HTTP/1.1\r\nHost: school.example\r\n"
    request += "".join(f"{key}: {value}\r\n" for key, value in headers) + "\r\n"
    server, client = socket.socketpair()
    with server, client:
        client.settimeout(3)
        client.sendall(request.encode("ascii"))
        client.shutdown(socket.SHUT_WR)
        web.Handler(server, "local", None)
        server.shutdown(socket.SHUT_WR)
        chunks = []
        while True:
            chunk = client.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
    head, body = b"".join(chunks).split(b"\r\n\r\n", 1)
    code = int(head.splitlines()[0].split()[1])
    payload = (json.loads(body) if b"Content-Type: application/json" in head else body) if body else None
    return code, head, payload


GOOD = [
    ("Origin", "https://school.example"),
    ("X-Otkrytie-Origin", "https://school.example"),
    ("Authorization", "Bearer synthetic-token"),
    ("Content-Length", "0"),
]


class WebStatusTests(unittest.TestCase):
    def test_authorized_status_and_no_store(self):
        with patch.object(web, "root_authorized", return_value=True) as auth, \
             patch.object(web, "snapshot", return_value={"installed_version": "0.1.0"}) as snapshot:
            code, head, data = exchange()
        self.assertEqual(code, 200)
        self.assertIn(b"Cache-Control: no-store", head)
        self.assertEqual(data, {"installed_version": "0.1.0"})
        auth.assert_called_once_with("Bearer synthetic-token")
        snapshot.assert_called_once_with()

    def test_no_status_for_guest_or_revoked_role(self):
        with patch.object(web, "root_authorized", side_effect=[True, False]) as auth, \
             patch.object(web, "snapshot", return_value={"installed_version": "0.1.0"}) as snapshot:
            self.assertEqual(exchange()[0], 200)
            code, _, data = exchange()
        self.assertEqual(code, 403)
        self.assertNotIn("installed_version", data)
        self.assertEqual(auth.call_count, 2)
        snapshot.assert_called_once()

    def test_origin_missing_or_duplicate_is_denied_before_auth(self):
        variants = [
            GOOD[1:], GOOD + [("Origin", "https://school.example")],
            GOOD + [("X-Otkrytie-Origin", "https://evil.example")],
            [("Origin", "https://evil.example")] + GOOD[1:],
            [("Origin", "null"), ("X-Otkrytie-Origin", "null")] + GOOD[2:],
        ]
        with patch.object(web, "root_authorized") as auth, patch.object(web, "snapshot") as snapshot:
            for headers in variants:
                self.assertEqual(exchange(headers=headers)[0], 403)
            auth.assert_not_called()
            snapshot.assert_not_called()

    def test_duplicate_auth_body_and_nonexact_routes_rejected(self):
        with patch.object(web, "root_authorized") as auth, patch.object(web, "snapshot") as snapshot:
            self.assertEqual(exchange(headers=GOOD[:2]+GOOD[3:])[0], 403)
            self.assertEqual(exchange(headers=GOOD+[("Authorization", "Bearer second")])[0], 403)
            self.assertEqual(exchange(headers=GOOD+[("Content-Length", "0")])[0], 400)
            self.assertEqual(exchange(headers=GOOD[:3]+[("Content-Length", "1")])[0], 400)
            self.assertEqual(exchange(headers=GOOD+[("Transfer-Encoding", "chunked")])[0], 400)
            self.assertEqual(exchange(path=web.ROUTE+"?version=0.1.1")[0], 404)
            self.assertEqual(exchange(path="/_otkrytie/updates/apply")[0], 404)
            self.assertEqual(exchange(method="GET")[0], 405)
            self.assertEqual(exchange(method="OPTIONS")[0], 405)
            auth.assert_not_called()
            snapshot.assert_not_called()

    def test_static_resources_do_not_expose_diagnostics(self):
        with patch.object(web, "root_authorized") as auth, patch.object(web, "snapshot") as snapshot:
            for path, content_type, marker in (
                (web.PAGE, b"text/html", b'id="login"'),
                (web.PAGE + "/client.js", b"text/javascript", b"credentials:"),
                (web.PAGE + "/style.css", b"text/css", b"prefers-color-scheme"),
            ):
                code, head, body = exchange(method="GET", path=path, headers=[])
                self.assertEqual(code, 200)
                self.assertIn(content_type, head)
                self.assertIn(b"Cache-Control: no-store", head)
                self.assertIn(b"X-Otkrytie-Updates: 1", head)
                self.assertIn(b"Content-Security-Policy:", head)
                self.assertIn(marker, body)
            self.assertEqual(exchange(method="GET", path=web.PAGE+"?anything")[0], 404)
            self.assertEqual(exchange(method="GET", path=web.PAGE+"/../tls")[0], 404)
            self.assertEqual(exchange(method="POST", path=web.PAGE)[0], 404)
            auth.assert_not_called()
            snapshot.assert_not_called()

    def test_release_check_is_explicit_and_authorized(self):
        with patch.object(web, "root_authorized", return_value=True), \
             patch.object(web, "snapshot", return_value={"schema": 1}) as snapshot, \
             patch.object(web, "check_preview", return_value={"state": "newer"}) as check:
            self.assertEqual(exchange()[0], 200)
            check.assert_not_called()
            code, _, result = exchange(path=web.RELEASE_ROUTE)
            self.assertEqual(code, 200)
            self.assertEqual(result["state"], "newer")
            check.assert_called_once_with()
            snapshot.assert_called_once_with()
        with patch.object(web, "root_authorized", return_value=False), \
             patch.object(web, "check_preview") as check:
            self.assertEqual(exchange(path=web.RELEASE_ROUTE)[0], 403)
            self.assertEqual(exchange(method="GET", path=web.RELEASE_ROUTE)[0], 405)
            check.assert_not_called()

    def test_errors_are_sanitized(self):
        with patch.object(web, "root_authorized", return_value=True), \
             patch.object(web, "snapshot", side_effect=OSError("/private/path")):
            code, _, data = exchange()
        self.assertEqual(code, 503)
        self.assertNotIn("/private", json.dumps(data))
        with patch.object(web, "root_authorized", return_value=True), \
             patch.object(web, "snapshot", return_value={"oversize": "x" * 65536}):
            self.assertEqual(exchange()[0], 503)


if __name__ == "__main__":
    unittest.main()
