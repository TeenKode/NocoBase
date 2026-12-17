import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch
import zipfile

import backup_failures_ci as failures

NAME = "backup_20261208_000000_0001.nbdata"
INITIAL = {"scheduled": False, "keep": 100, "enableFilesBackup": True,
           "encryptionPassword": "", "storageId": None}


def download(raw, status=200):
    opener = MagicMock()
    response = opener.open.return_value.__enter__.return_value
    response.status, response.read.return_value = status, raw
    return opener


class FailureTests(unittest.TestCase):
    def setUp(self):
        # Unit doubles are not evidence from the native runtime.
        self.enterContext(patch("builtins.print"))

    def test_download_and_copy_require_intact_evidence(self):
        for problem in ("ok", "missing", "size", "digest", "symlink", "missing proof"):
            with self.subTest(problem=problem), tempfile.TemporaryDirectory() as tmp:
                work = Path(tmp)
                root = work / "clone"
                root.mkdir()
                source, proof = work / failures.ENCRYPTED, work / failures.EVIDENCE
                failures.download(download(b"opaque"), "fixture", NAME, work)
                if problem == "ok":
                    self.assertEqual(failures.copy_encrypted(work, root).read_bytes(), b"opaque")
                    continue
                if problem == "missing":
                    source.unlink()
                elif problem == "size":
                    source.write_bytes(b"")
                elif problem == "digest":
                    source.write_bytes(b"change")
                elif problem == "symlink":
                    original = source.rename(work / "renamed")
                    source.symlink_to(original)
                else:
                    proof.unlink()
                with self.assertRaises(ValueError):
                    failures.copy_encrypted(work, root)

    def test_reject_plain_zip_empty_or_non_successful_download(self):
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w") as archive:
            archive.writestr("data", b"PGDMP synthetic")
        for raw, status in ((data.getvalue(), 200), (b"", 200), (b"not an archive", 500)):
            with self.subTest(status=status), tempfile.TemporaryDirectory() as tmp, self.assertRaises(ValueError):
                failures.download(download(raw, status), "fixture", NAME, Path(tmp))

    def test_outcomes(self):
        for state, expected in (({"inProgress": False}, "completed"),
                                ({"inProgress": False, "message": "x"}, "failed")):
            call = MagicMock(side_effect=[(200, {"name": NAME, "inProgress": True}), {NAME: state}])
            self.assertEqual(failures.create(call, "fixture"), (NAME, expected))
        self.assertEqual(failures.create(MagicMock(return_value=(422, None)), "fixture"), (None, "rejected"))
        for bad in (None, {}, {"inProgress": 0}):
            with self.assertRaises(ValueError):
                failures.create(MagicMock(side_effect=[(200, {"name": NAME, "inProgress": True}), {NAME: bad}]),
                                "fixture")
        with self.assertRaises(ValueError):
            failures.create(MagicMock(return_value=(200, {"name": NAME})), "fixture")

    def test_policy_restored_even_on_failure(self):
        for problem in ("ok", "reject", "wrong-id", "bad-download", "missing-password", "restore-failed"):
            state = INITIAL.copy()
            seen = []

            def call(action, **kwargs):
                if action == failures.SETTINGS:
                    return state.copy()
                if action == failures.UPDATE:
                    values = kwargs["values"]
                    if values.get("encryptionPassword") and problem == "missing-password":
                        return
                    if values.get("storageId"):
                        if problem == "reject":
                            return 422, None
                        state["storageId"] = "2" if problem == "wrong-id" else str(values["storageId"])
                        return 204, None
                    state.update(values)
                    if problem == "restore-failed" and values.get("encryptionPassword") == "":
                        state["keep"] = 10
                    return
                if action == "backup:create":
                    seen.append(state["storageId"])
                    return 200, {"name": NAME, "inProgress": True}
                if action == "backup:status":
                    return {NAME: {"inProgress": False}}
                self.fail(action)

            with self.subTest(problem=problem), tempfile.TemporaryDirectory() as tmp:
                opener = download(b"opaque", 503 if problem == "bad-download" else 200)
                args = (call, opener, failures.BASE, "fixture", Path(tmp))
                if problem in ("ok", "reject"):
                    failures.exercise(*args)
                    self.assertEqual(seen, [None] if problem == "reject" else [None, str(failures.MISSING_STORAGE)])
                else:
                    with self.assertRaises(ValueError):
                        failures.exercise(*args)
                if problem != "restore-failed":
                    self.assertEqual(state, INITIAL)

    def test_external_target_refused(self):
        call = MagicMock()
        with self.assertRaises(ValueError):
            failures.exercise(call, None, "https://example.test/api/", "fixture", Path("."))
        call.assert_not_called()


if __name__ == "__main__":
    unittest.main()
