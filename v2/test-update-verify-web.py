"""Local HTTP/Unix socket fixtures; no network, credentials or host writes."""
import json
import socket
from unittest import TestCase, main
from unittest.mock import patch, MagicMock
import update_verify_web as web

HEADERS = [
    ("Origin", "https://school.example"),
    ("X-Otkrytie-Origin", "https://school.example"),
    ("Authorization", "Bearer synthetic-token"),
    ("X-Otkrytie-Version", "0.1.2"),
    ("Content-Length", "0"),
]
GOOD = {"schema": 1, "state": "verified_compatible", "target": "0.1.2",
        "signature_verified": True, "compatibility": "compatible", "apply_enabled": False}


def exchange(method="POST", path=web.ROUTE, headers=HEADERS):
    raw = f"{method} {path} HTTP/1.1\r\nHost: school.example\r\n"
    raw += "".join(f"{k}: {v}\r\n" for k, v in headers) + "\r\n"
    server, client = socket.socketpair()
    with server, client:
        client.settimeout(3)
        client.sendall(raw.encode("ascii"))
        client.shutdown(socket.SHUT_WR)
        web.Handler(server, "local", None)
        server.shutdown(socket.SHUT_WR)
        chunks = []
        while chunk := client.recv(65536):
            chunks.append(chunk)
    head, body = b"".join(chunks).split(b"\r\n\r\n", 1)
    return int(head.splitlines()[0].split()[1]), json.loads(body) if body else None


class VerifyWebTests(TestCase):
    def test_fixed_verify_route_and_fresh_acl(self):
        with patch.object(web, "require_root") as auth, \
             patch.object(web, "verify_via_broker", return_value=GOOD) as verify:
            self.assertEqual(exchange(), (200, GOOD))
            self.assertEqual(auth.call_count, 2)
            verify.assert_called_once_with("0.1.2", "synthetic-token")
        with patch.object(web, "require_root", side_effect=[None, ValueError("revoked")]), \
             patch.object(web, "verify_via_broker", return_value=GOOD):
            self.assertEqual(exchange()[0], 403)

    def test_reject_before_broker(self):
        cases = [
            ("GET", web.ROUTE, HEADERS, 405),
            ("POST", web.ROUTE+"?version=0.1.2", HEADERS, 404),
            ("POST", "/_otkrytie/updates/apply", HEADERS, 404),
            ("POST", web.ROUTE, HEADERS[1:], 403),
            ("POST", web.ROUTE, HEADERS+[( "Origin", "https://school.example")], 403),
            ("POST", web.ROUTE, HEADERS+[( "Authorization", "Bearer other")], 403),
            ("POST", web.ROUTE, HEADERS+[( "X-Otkrytie-Version", "0.1.2")], 400),
            ("POST", web.ROUTE, HEADERS[:3]+[("X-Otkrytie-Version", "latest")]+HEADERS[4:], 400),
            ("POST", web.ROUTE, HEADERS[:3]+[("X-Otkrytie-Version", "0.0.9")]+HEADERS[4:], 400),
            ("POST", web.ROUTE, HEADERS[:4]+[("Content-Length", "1")], 400),
            ("POST", web.ROUTE, HEADERS+[("Transfer-Encoding", "chunked")], 400),
        ]
        with patch.object(web, "require_root") as auth, patch.object(web, "verify_via_broker") as verify:
            for method, path, headers, expected in cases:
                with self.subTest(method=method, path=path, expected=expected):
                    self.assertEqual(exchange(method, path, headers)[0], expected)
            auth.assert_not_called()
            verify.assert_not_called()
        with patch.object(web, "require_root", side_effect=ValueError("denied")), \
             patch.object(web, "verify_via_broker") as verify:
            self.assertEqual(exchange()[0], 403)
            verify.assert_not_called()

    def test_broker_protocol_projection(self):
        for data, valid in [(dict(GOOD, secret="private"), True),
                            (dict(GOOD, target="0.1.3"), False),
                            (dict(GOOD, apply_enabled=True), False),
                            (dict(GOOD, signature_verified=False), False),
                            (dict(GOOD, schema=True), False),
                            (dict(GOOD, state="unknown"), False)]:
            with self.subTest(data=data), patch.object(web.socket, "socket") as factory:
                client = factory.return_value.__enter__.return_value
                client.recv.side_effect = [json.dumps(data).encode()+b"\n", b""]
                if valid:
                    self.assertEqual(web.verify_via_broker("0.1.2", "synthetic-token"), GOOD)
                else:
                    with self.assertRaises(ValueError):
                        web.verify_via_broker("0.1.2", "synthetic-token")
                client.connect.assert_called_once_with(web.BROKER_PATH)
                sent = json.loads(client.sendall.call_args.args[0])
                self.assertEqual(sent, {"action": "verify", "version": "0.1.2", "session": "synthetic-token"})

    def test_errors_sanitized(self):
        with patch.object(web, "require_root"), \
             patch.object(web, "verify_via_broker", side_effect=OSError("private")):
            code, body = exchange()
            self.assertEqual(code, 503)
            self.assertNotIn("private", json.dumps(body))


if __name__ == "__main__":
    main()
