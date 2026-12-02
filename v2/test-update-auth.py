import io
import json
import unittest
from unittest.mock import patch
import update_auth as auth


class Response(io.BytesIO):
    status = 200


class AuthTests(unittest.TestCase):
    def test_signin_fixed_endpoint_and_native_root(self):
        with patch.object(auth.urllib.request, "build_opener") as build, \
             patch.object(auth, "root_authorized", return_value=True) as check:
            build.return_value.open.return_value = Response(b'{"data":{"token":"synthetic.token"}}')
            self.assertEqual(auth.authenticate("admin", "synthetic-password"), "synthetic.token")
            request = build.return_value.open.call_args.args[0]
            self.assertEqual(request.full_url, auth.SIGN_IN)
            self.assertEqual(request.method, "POST")
            self.assertEqual(json.loads(request.data)["password"], "synthetic-password")
            check.assert_called_once_with("Bearer synthetic.token")
            self.assertEqual(build.call_args.args[0].proxies, {})
            self.assertIsNone(build.call_args.args[1].redirect_request(None, None, 302, None, None, "https://example.test"))

    def test_signin_rejects_bad_responses_without_secret_details(self):
        for raw in (b"{}", b"[]", b'{"data":{"token":null}}',
                    b'{"data":{"token":"invalid\\nheader"}}', b"x" * (auth.MAX_RESPONSE + 1)):
            with patch.object(auth.urllib.request, "build_opener") as build, \
                 patch.object(auth, "root_authorized") as check:
                build.return_value.open.return_value = Response(raw)
                with self.assertRaises(ValueError) as error:
                    auth.authenticate("admin", "synthetic-password")
                self.assertNotIn("synthetic-password", str(error.exception))
                check.assert_not_called()

    def test_live_role_and_stdin_bounds(self):
        with patch.object(auth, "root_authorized", return_value=True) as check:
            self.assertEqual(auth.read_session(io.BytesIO(b"synthetic.token")), "synthetic.token")
            check.assert_called_once_with("Bearer synthetic.token")
            for data in (b"", b"a" * 8193, b"token\n", b"\xff"):
                with self.assertRaises(ValueError):
                    auth.read_session(io.BytesIO(data))
        with patch.object(auth, "root_authorized", return_value=False):
            with self.assertRaises(ValueError):
                auth.read_session(io.BytesIO(b"revoked.token"))

    def test_nonseekable_terminal_uses_unbuffered_file(self):
        terminal = io.StringIO()
        with patch.object(auth.io, "FileIO", return_value=object()) as raw, \
             patch.object(auth.io, "TextIOWrapper", return_value=terminal), \
             patch.object(terminal, "readline", return_value="admin\n"), \
             patch.object(auth.getpass, "getpass", return_value="synthetic-password"), \
             patch.object(auth, "authenticate", return_value="synthetic.token") as check:
            self.assertEqual(auth.session_from_login(None, prompt=True), "synthetic.token")
            raw.assert_called_once_with("/dev/tty", "r+")
            check.assert_called_once_with("admin", "synthetic-password")

    def test_terminal_eof_does_not_prompt_for_password(self):
        with patch.object(auth.io, "FileIO", return_value=object()), \
             patch.object(auth.io, "TextIOWrapper", return_value=io.StringIO()), \
             patch.object(auth.getpass, "getpass") as password:
            with self.assertRaises(ValueError):
                auth.session_from_login(None, prompt=True)
            password.assert_not_called()

    def test_protected_file_mode_has_no_fallback(self):
        with patch.object(auth, "read_login", side_effect=ValueError("invalid file")), \
             patch.object(auth, "authenticate") as authenticate:
            with self.assertRaises(ValueError):
                auth.session_from_login("synthetic")
            authenticate.assert_not_called()


if __name__ == "__main__":
    unittest.main()
