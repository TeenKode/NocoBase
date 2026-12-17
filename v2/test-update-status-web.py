"""Real HTTP parsing over a local socket pair; no real credentials or system writes."""
import json
import os
import socket
import struct
import tempfile
import threading
import unittest
from unittest.mock import patch

import update_status_web as web
import update_verify_web as verify_web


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
    def test_apply_requires_root_and_release_route(self):
        headers = GOOD + [("X-Otkrytie-Apply", "0.1.31")]
        with patch.object(web, "root_authorized", return_value=False), patch.object(web.web_update, "launch") as launch:
            self.assertEqual(exchange(path=web.RELEASE_ROUTE, headers=headers)[0], 403)
            launch.assert_not_called()
        with patch.object(web, "root_authorized", return_value=True), patch.object(web.web_update, "launch") as launch:
            self.assertEqual(exchange(path=web.ROUTE, headers=headers)[0], 400)
            launch.assert_not_called()
            self.assertEqual(exchange(path=web.RELEASE_ROUTE, headers=headers)[0], 202)
            launch.assert_called_once()
            launch.side_effect = web.web_update.Refused("нет")
            self.assertEqual(exchange(path=web.RELEASE_ROUTE, headers=headers)[0], 409)

    def test_staging_summary_requires_root_and_valid_origin(self):
        with patch.object(web, "root_authorized", side_effect=[True, False, False]) as auth, \
             patch.object(web, "snapshot", return_value={"staging": {"state": "present"}}) as snapshot:
            code, _, data = exchange()
            self.assertEqual(code, 200)
            self.assertEqual(data["staging"], {"state": "present"})
            # Reader and guest/revoked tokens receive no diagnostic projection.
            for _ in range(2):
                code, _, data = exchange()
                self.assertEqual(code, 403)
                self.assertNotIn("staging", data)
            self.assertEqual(auth.call_count, 3)
            snapshot.assert_called_once()
        with patch.object(web, "root_authorized") as auth, patch.object(web, "snapshot") as snapshot:
            self.assertEqual(exchange(headers=GOOD[1:])[0], 403)
            auth.assert_not_called()
            snapshot.assert_not_called()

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


VERIFY_HEADERS = [
    ("Origin", "https://school.example"),
    ("X-Otkrytie-Origin", "https://school.example"),
    ("Authorization", "Bearer synthetic-token"),
    ("X-Otkrytie-Version", "0.1.2"),
    ("Content-Length", "0"),
]
VERIFY_GOOD = {"schema": 1, "state": "verified_compatible", "target": "0.1.2",
        "signature_verified": True, "compatibility": "compatible", "apply_enabled": False}


def verify_exchange(method="POST", path=verify_web.ROUTE, headers=VERIFY_HEADERS):
    raw = f"{method} {path} HTTP/1.1\r\nHost: school.example\r\n"
    raw += "".join(f"{k}: {v}\r\n" for k, v in headers) + "\r\n"
    server, client = socket.socketpair()
    with server, client:
        client.settimeout(3)
        client.sendall(raw.encode("ascii"))
        client.shutdown(socket.SHUT_WR)
        verify_web.Handler(server, "local", None)
        server.shutdown(socket.SHUT_WR)
        chunks = []
        while chunk := client.recv(65536):
            chunks.append(chunk)
    head, body = b"".join(chunks).split(b"\r\n\r\n", 1)
    return int(head.splitlines()[0].split()[1]), json.loads(body) if body else None


class VerifyWebTests(unittest.TestCase):
    def test_http_to_unix_broker_and_revoked_role(self):
        # A synthetic broker runs as this test user, not root. Preserve the
        # real socket/peer credential read but map that known UID to root for
        # this integration test; rejection of non-root peers is tested below.
        real_unpack = struct.unpack

        def test_peer(format_string, raw):
            pid, uid, gid = real_unpack(format_string, raw)
            self.assertEqual(uid, os.getuid())
            return pid, 0, gid

        for revoked in (False, True):
            with self.subTest(revoked=revoked), tempfile.TemporaryDirectory() as directory:
                path = os.path.join(directory, "broker.sock")
                received = []
                errors = []
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                    listener.bind(path)
                    listener.listen(1)
                    listener.settimeout(3)

                    def broker():
                        try:
                            with listener.accept()[0] as connection:
                                connection.settimeout(3)
                                with connection.makefile("rb") as stream:
                                    received.append(json.loads(stream.readline(12289)))
                                connection.sendall(json.dumps(VERIFY_GOOD).encode() + b"\n")
                        except Exception as error:
                            errors.append(error)

                    worker = threading.Thread(target=broker, daemon=True)
                    worker.start()
                    checks = [None, ValueError("revoked")] if revoked else [None, None]
                    with patch.object(verify_web, "BROKER_PATH", path), \
                         patch.object(verify_web.struct, "unpack", side_effect=test_peer), \
                         patch.object(verify_web, "require_root", side_effect=checks) as auth:
                        response = verify_exchange()
                    worker.join(timeout=4)
                    self.assertFalse(worker.is_alive())
                    self.assertEqual(errors, [])
                    self.assertEqual(received, [{"action": "verify", "version": "0.1.2",
                                                 "session": "synthetic-token"}])
                    self.assertEqual(auth.call_count, 2)
                    if revoked:
                        self.assertEqual(response[0], 403)
                        self.assertNotIn("verified_compatible", json.dumps(response[1]))
                    else:
                        self.assertEqual(response, (200, VERIFY_GOOD))

    def test_fixed_verify_route_and_fresh_acl(self):
        with patch.object(verify_web, "require_root") as auth, \
             patch.object(verify_web, "verify_via_broker", return_value=VERIFY_GOOD) as verify:
            self.assertEqual(verify_exchange(), (200, VERIFY_GOOD))
            self.assertEqual(auth.call_count, 2)
            verify.assert_called_once_with("0.1.2", "synthetic-token")
        with patch.object(verify_web, "require_root", side_effect=[None, ValueError("revoked")]), \
             patch.object(verify_web, "verify_via_broker", return_value=VERIFY_GOOD):
            self.assertEqual(verify_exchange()[0], 403)

    def test_reject_before_broker(self):
        cases = [
            ("GET", verify_web.ROUTE, VERIFY_HEADERS, 405),
            ("POST", verify_web.ROUTE+"?version=0.1.2", VERIFY_HEADERS, 404),
            ("POST", "/_otkrytie/updates/apply", VERIFY_HEADERS, 404),
            ("POST", verify_web.ROUTE, VERIFY_HEADERS[1:], 403),
            ("POST", verify_web.ROUTE, VERIFY_HEADERS+[( "Origin", "https://school.example")], 403),
            ("POST", verify_web.ROUTE, VERIFY_HEADERS+[( "Authorization", "Bearer other")], 403),
            ("POST", verify_web.ROUTE, VERIFY_HEADERS+[( "X-Otkrytie-Version", "0.1.2")], 400),
            ("POST", verify_web.ROUTE, VERIFY_HEADERS[:3]+[("X-Otkrytie-Version", "latest")]+VERIFY_HEADERS[4:], 400),
            ("POST", verify_web.ROUTE, VERIFY_HEADERS[:3]+[("X-Otkrytie-Version", "0.0.9")]+VERIFY_HEADERS[4:], 400),
            ("POST", verify_web.ROUTE, VERIFY_HEADERS[:4]+[("Content-Length", "1")], 400),
            ("POST", verify_web.ROUTE, VERIFY_HEADERS+[("Transfer-Encoding", "chunked")], 400),
        ]
        with patch.object(verify_web, "require_root") as auth, patch.object(verify_web, "verify_via_broker") as verify:
            for method, path, headers, expected in cases:
                with self.subTest(method=method, path=path, expected=expected):
                    self.assertEqual(verify_exchange(method, path, headers)[0], expected)
            auth.assert_not_called()
            verify.assert_not_called()
        with patch.object(verify_web, "require_root", side_effect=ValueError("denied")), \
             patch.object(verify_web, "verify_via_broker") as verify:
            self.assertEqual(verify_exchange()[0], 403)
            verify.assert_not_called()

    def test_broker_protocol_projection(self):
        refused = dict(VERIFY_GOOD, state="verification_refused",
                       signature_verified=False, compatibility="unknown")
        denied = dict(refused, state="denied", target=None)
        timeout = dict(refused, state="timeout")
        for data, expected in [(VERIFY_GOOD, VERIFY_GOOD),
                               (refused, refused), (denied, denied), (timeout, timeout),
                               (dict(VERIFY_GOOD, secret="private"), None),
                               (dict(VERIFY_GOOD, signature_verified=1), None),
                               (dict(refused, signature_verified=True), None),
                               (dict(refused, compatibility="compatible"), None),
                               (dict(denied, target="0.1.2"), None),
                               (dict(refused, signature_verified=0), None),
                               ({key: value for key, value in denied.items() if key != "target"}, None),
                               (dict(VERIFY_GOOD, target="0.1.3"), None),
                               (dict(VERIFY_GOOD, apply_enabled=True), None),
                               (dict(VERIFY_GOOD, signature_verified=False), None),
                               (dict(VERIFY_GOOD, schema=True), None),
                               (dict(VERIFY_GOOD, state="unknown"), None),
                               (dict(VERIFY_GOOD, state=[]), None)]:
            with self.subTest(data=data), patch.object(verify_web.socket, "socket") as factory:
                client = factory.return_value.__enter__.return_value
                client.getsockopt.return_value = struct.pack("3i", 1, 0, 0)
                client.recv.side_effect = [json.dumps(data).encode()+b"\n", b""]
                if expected is not None:
                    self.assertEqual(verify_web.verify_via_broker("0.1.2", "synthetic-token"), expected)
                else:
                    with self.assertRaises(ValueError):
                        verify_web.verify_via_broker("0.1.2", "synthetic-token")
                client.connect.assert_called_once_with(verify_web.BROKER_PATH)
                sent = json.loads(client.sendall.call_args.args[0])
                self.assertEqual(sent, {"action": "verify", "version": "0.1.2", "session": "synthetic-token"})

    def test_nonroot_broker_peer_never_receives_session(self):
        with patch.object(verify_web.socket, "socket") as factory:
            client = factory.return_value.__enter__.return_value
            client.getsockopt.return_value = struct.pack("3i", 1, 33, 33)
            with self.assertRaisesRegex(ValueError, "Unexpected broker peer"):
                verify_web.verify_via_broker("0.1.2", "synthetic-token")
            client.sendall.assert_not_called()

    def test_errors_sanitized(self):
        with patch.object(verify_web, "require_root"), \
             patch.object(verify_web, "verify_via_broker", side_effect=OSError("private")):
            code, body = verify_exchange()
            self.assertEqual(code, 503)
            self.assertNotIn("private", json.dumps(body))



if __name__ == "__main__":
    unittest.main()
