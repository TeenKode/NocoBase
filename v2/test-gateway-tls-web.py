import io
import json
import unittest
from unittest.mock import Mock, patch

import gateway_tls_web as web


class WebTlsTests(unittest.TestCase):
    def test_deliberate_admin_role_required(self):
        for data, expected in (
            ({"role": "root", "allowAll": True}, True),
            ({"role": "admin", "allowAll": True}, False),
            ({"role": "root", "allowAll": False}, False),
            ({"role": "root", "allowAll": "true"}, False),
        ):
            response = io.BytesIO(json.dumps({"data": data}).encode())
            with patch.object(web.urllib.request, "build_opener") as build:
                build.return_value.open.return_value = response
                self.assertEqual(web.root_authorized("Bearer abc.def.ghi"), expected)
                request = build.return_value.open.call_args.args[0]
                self.assertEqual(request.get_header("X-role"), "root")
        self.assertFalse(web.root_authorized("Bearer abc\r\nX-Role: root"))

    def test_malformed_or_oversized_acl_is_denied(self):
        for raw in (b"[" * 2000 + b"]" * 2000, b'{"data":[]}',
                    b'{"data":{"role":"root","allowAll":true}}' + b" " * (128 * 1024)):
            with patch.object(web.urllib.request, "build_opener") as build:
                build.return_value.open.return_value = io.BytesIO(raw)
                self.assertFalse(web.root_authorized("Bearer synthetic.token"))

    def test_origin_and_authorization_fail_before_body(self):
        handler = Mock()
        handler.path = web.ROUTE
        with patch.object(web, "root_authorized", return_value=False) as authorize:
            handler.headers = {"Origin": "https://other.test", "X-Otkrytie-Origin": "https://school.test"}
            web.Handler.do_POST(handler)
            authorize.assert_not_called()
            handler.headers["Origin"] = handler.headers["X-Otkrytie-Origin"]
            web.Handler.do_POST(handler)
            authorize.assert_called_once()
        self.assertEqual([args.args[0] for args in handler.result.call_args_list], [403, 403])
        handler.rfile.read.assert_not_called()

    def test_rejects_unknown_or_nonstring_web_upload(self):
        for payload in ({"unexpected": "value"}, ["not-an-object"]):
            with self.assertRaises(ValueError):
                web.upload(payload)


if __name__ == "__main__":
    unittest.main()
