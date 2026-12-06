import io
import json
import unittest
from unittest.mock import MagicMock
import warnings
import zipfile
import backup_attachment_ci as attachment


class AttachmentTests(unittest.TestCase):
    def test_upload(self):
        opener = MagicMock()
        response = opener.open.return_value.__enter__.return_value
        response.status = 201
        response.read.return_value = json.dumps({"data": {"filename": "synthetic-abc.txt", "path": "", "size": len(attachment.PAYLOAD)}}).encode()
        self.assertEqual(attachment.upload(opener, attachment.BASE, "fixture"), "uploads/synthetic-abc.txt")
        request = opener.open.call_args.args[0]
        self.assertEqual(request.full_url, attachment.BASE + "attachments:create")
        self.assertIn(attachment.PAYLOAD, request.data)
        self.assertIn(b'name="file"', request.data)

    def test_reject_external_or_invalid_response(self):
        opener = MagicMock()
        with self.assertRaises(ValueError):
            attachment.upload(opener, "https://example.test/api/", "fixture")
        opener.open.assert_not_called()
        response = opener.open.return_value.__enter__.return_value
        response.status = 200
        for filename, path, size in [("../file.txt", "", len(attachment.PAYLOAD)), ("ok.txt", "other", len(attachment.PAYLOAD)), ("ok.txt", "", 0)]:
            response.read.return_value = json.dumps({"data": {"filename": filename, "path": path, "size": size}}).encode()
            with self.assertRaises(ValueError):
                attachment.upload(opener, attachment.BASE, "fixture")

    def test_verify_archive(self):
        name = "uploads/test.txt"
        for entries, expected in [([(name, attachment.PAYLOAD)], True), ([], False), ([(name, b"x")], False), ([(name, b"x"*len(attachment.PAYLOAD))], False), ([(name, attachment.PAYLOAD)]*2, False)]:
            with self.subTest(entries=len(entries), expected=expected), io.BytesIO() as buf:
                with warnings.catch_warnings(), zipfile.ZipFile(buf, "w") as out:
                    warnings.simplefilter("ignore", UserWarning)
                    for member, data in entries:
                        out.writestr(member, data)
                with zipfile.ZipFile(buf) as archive:
                    if expected:
                        self.assertTrue(attachment.verify(archive, name))
                    else:
                        with self.assertRaises(ValueError):
                            attachment.verify(archive, name)


if __name__ == "__main__":
    unittest.main()
