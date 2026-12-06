import io
import json
import unittest
from unittest.mock import MagicMock, patch
import zipfile
import backup_modes_ci as modes

NAME = "backup_20261206_123456_1234.nbdata"


class ModeTests(unittest.TestCase):
    def test_archive_contract(self):
        for extra, metadata, expected in [([], False, True), ([("uploads/file.txt", b"x")], False, False), ([], True, False)]:
            with self.subTest(extra=extra, metadata=metadata), io.BytesIO() as buffer:
                with zipfile.ZipFile(buffer, "w") as z:
                    z.writestr("data", b"PGDMP synthetic")
                    z.writestr("_metadata.json", json.dumps({"version": "2.2.53", "enableFilesBackup": metadata}))
                    for name, data in extra:
                        z.writestr(name, data)
                opener = MagicMock()
                response = opener.open.return_value.__enter__.return_value
                response.status = 200
                response.read.return_value = buffer.getvalue()
                if expected:
                    self.assertTrue(modes.archive_without_files(opener, modes.BASE, "fixture", NAME))
                else:
                    with self.assertRaises(ValueError):
                        modes.archive_without_files(opener, modes.BASE, "fixture", NAME)

    def exercise(self, fail):
        state = {"enableFilesBackup": True, "scheduled": False, "storageId": None, "encryptionPassword": "", "keep": 100}
        actions = []
        def call(action, **kwargs):
            actions.append(action)
            if action == modes.SETTINGS:
                return dict(state)
            if action == modes.UPDATE:
                if "keep" in kwargs["values"]:
                    self.assertEqual(kwargs["expected"], (400, 422))
                    self.assertIn(kwargs["values"]["keep"], (0, 1001))
                else:
                    state.update(kwargs["values"])
            elif action == "backup:create":
                self.assertFalse(state["enableFilesBackup"])
                return {"name": NAME, "inProgress": True}
            elif action == "backup:status":
                return {NAME: {"inProgress": False}}
            else:
                self.fail(action)
        with patch.object(modes, "archive_without_files", side_effect=ValueError("bad archive") if fail else None, return_value=True):
            if fail:
                with self.assertRaisesRegex(ValueError, "bad archive"):
                    modes.exercise(call, None, modes.BASE, "fixture")
            else:
                modes.exercise(call, None, modes.BASE, "fixture")
        self.assertTrue(state["enableFilesBackup"])
        self.assertEqual(actions.count(modes.UPDATE), 4)
        self.assertEqual(state["keep"], 100)

    def test_restore_settings_after_success(self):
        self.exercise(False)

    def test_restore_settings_after_failure(self):
        self.exercise(True)

    def test_reject_external_or_nonfixture_settings(self):
        call = MagicMock()
        with self.assertRaises(ValueError):
            modes.exercise(call, None, "https://example.test/api/", "fixture")
        call.assert_not_called()
        call.return_value = {"enableFilesBackup": True, "scheduled": True}
        with self.assertRaises(ValueError):
            modes.exercise(call, None, modes.BASE, "fixture")
        call.assert_called_once_with(modes.SETTINGS, token="fixture")


if __name__ == "__main__":
    unittest.main()
