import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock
import zipfile
import backup_failures_ci as failures

NAME = "backup_20261208_000000_0001.nbdata"


class FailureTests(unittest.TestCase):
    def test_plain_archive_is_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            plain, other = Path(tmp) / "plain", Path(tmp) / "other"
            with zipfile.ZipFile(plain, "w") as z:
                z.writestr("data", b"PGDMP synthetic")
            other.write_bytes(b"opaque")
            self.assertTrue(failures.readable_without_password(plain))
            self.assertFalse(failures.readable_without_password(other))

    def test_outcomes(self):
        for state, expected in (({"inProgress": False}, "completed"), ({"inProgress": False, "message": "x"}, "failed")):
            call = MagicMock(side_effect=[{"name": NAME}, {NAME: state}])
            self.assertEqual(failures.create(call, "fixture"), (NAME, expected))
        self.assertEqual(failures.create(MagicMock(return_value={}), "fixture"), (None, "rejected"))

    def test_external_target_refused(self):
        call = MagicMock()
        with self.assertRaises(ValueError):
            failures.exercise(call, None, "https://example.test/api/", "fixture", Path("."))
        call.assert_not_called()


if __name__ == "__main__":
    unittest.main()
