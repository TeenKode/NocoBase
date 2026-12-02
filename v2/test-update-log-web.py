"""HTTP framing and scoped grant authorization through real socket pairs."""
import json
import socket
import unittest
from unittest.mock import patch

import update_log_access as access
import update_log_web as web

OPERATION = "a" * 32
TOKEN, RECORD = access.issue(OPERATION, now=100)
GOOD = [
    ("Origin", "https://school.example"),
    ("X-Otkrytie-Origin", "https://school.example"),
    ("Authorization", "UpdateLog " + TOKEN),
    ("X-Otkrytie-Operation", OPERATION),
    ("Content-Length", "0"),
]


def exchange(method="POST", path=web.ROUTE, headers=None):
    if headers is None:
        headers = GOOD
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
    return int(head.splitlines()[0].split()[1]), head, json.loads(body) if body else None


class LogWebTests(unittest.TestCase):
    def test_read_with_no_native_acl_dependency(self):
        entry = {"time": "2026-12-02T12:00:00+00:00", "event": "started",
                 "previous": "0.1.0", "target": "0.1.2"}
        with patch("update_status_web.root_authorized", side_effect=AssertionError("ACL unavailable")), \
             patch.object(web, "GrantStore") as store:
            store.return_value.read_log.return_value = [entry]
            code, head, body = exchange()
            store.return_value.read_log.assert_called_once_with(TOKEN, OPERATION)
        self.assertEqual(code, 200)
        self.assertIn(b"Cache-Control: no-store", head)
        self.assertIn(b"Referrer-Policy: no-referrer", head)
        self.assertEqual(body, {"schema": 1, "entries": [entry], "apply_enabled": False})
        self.assertNotIn(TOKEN, json.dumps(body))

    def test_rejected_scope_or_expired_grant(self):
        with patch.object(web, "GrantStore") as store:
            store.return_value.read_log.side_effect = lambda token, operation: (
                [] if access.allows(RECORD, token, operation, now=101) else None)
            self.assertEqual(exchange()[0], 200)
            wrong = GOOD[:3] + [("X-Otkrytie-Operation", "b"*32)] + GOOD[4:]
            self.assertEqual(exchange(headers=wrong)[0], 403)
            store.return_value.read_log.side_effect = lambda token, operation: (
                [] if access.allows(RECORD, token, operation, now=3700) else None)
            self.assertEqual(exchange()[0], 403)

    def test_reject_other_routes_credentials_and_origin(self):
        variants = [
            GOOD[1:], GOOD + [GOOD[0]], GOOD + [GOOD[1]],
            GOOD + [GOOD[2]], GOOD + [GOOD[3]], GOOD[:2]+GOOD[3:],
            GOOD[:2]+[("Authorization", "Bearer " + TOKEN)]+GOOD[3:],
            GOOD[:3]+[("X-Otkrytie-Operation", "../private")]+GOOD[4:],
            [("Origin", "https://other.example")]+GOOD[1:],
        ]
        with patch.object(web, "GrantStore") as store:
            for headers in variants:
                self.assertEqual(exchange(headers=headers)[0], 403)
            for headers in (GOOD+[GOOD[4]], GOOD[:4]+[("Content-Length","1")],
                            GOOD+[("Transfer-Encoding","chunked")]):
                self.assertEqual(exchange(headers=headers)[0], 400)
            for path in (web.ROUTE+"?token="+TOKEN, "/_otkrytie/updates/status",
                         "/_otkrytie/updates/apply", "/_otkrytie/updates/grant"):
                self.assertEqual(exchange(path=path)[0], 404)
            for method in ("GET", "HEAD", "OPTIONS"):
                self.assertEqual(exchange(method=method)[0], 405)
            store.assert_not_called()

    def test_errors_are_generic_and_no_log_data_on_failure(self):
        with patch.object(web, "GrantStore") as store:
            store.return_value.read_log.side_effect = OSError("/private/path")
            code, _, body = exchange()
        self.assertEqual(code, 403)
        self.assertNotIn("/private/path", json.dumps(body))
        self.assertNotIn("entries", body)


if __name__ == "__main__":
    unittest.main()
