import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
from types import SimpleNamespace
import backup_failures_ci as failures
import native_restore_ci as restore


class RestoreTests(unittest.TestCase):
    def setUp(self):
        # Unit doubles are not evidence from the native runtime.
        self.enterContext(patch("builtins.print"))

    def test_evidence_round_trip_and_archive_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work / restore.ARCHIVE).write_bytes(b"synthetic backup")
            pg = Mock(side_effect=lambda query: query.encode())
            restore.save_evidence(work, "uploads/test.txt", pg)
            data = restore.read_evidence(work)
            self.assertEqual(data["attachment"], "uploads/test.txt")
            self.assertEqual(set(data["tables"]), set(restore.TABLES))
            self.assertEqual(pg.call_count, 4)
            (work / restore.ARCHIVE).write_bytes(b"changed backup")
            with self.assertRaises(ValueError): restore.read_evidence(work)

    def test_invalid_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work / restore.ARCHIVE).write_bytes(b"synthetic backup")
            restore.save_evidence(work, "uploads/test.txt", lambda sql: b"row")
            path = work / restore.EVIDENCE
            record = json.loads(path.read_text())
            for changes in [{"schema":True}, {"attachment":"../escape"}, {"tables":{}}, {"archive_sha256":"x"}]:
                path.write_text(json.dumps(dict(record, **changes)))
                with self.subTest(changes=changes), self.assertRaises(ValueError):
                    restore.read_evidence(work)

    def test_restore_effects_and_failure(self):
        for failure in (None, "missing", "wrong", "opaque", "lost-file", "plain", "changed"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmp:
                work = Path(tmp)
                root = work / "core-first-activation"
                upload = root / "storage/uploads/test.txt"
                upload.parent.mkdir(parents=True)
                upload.write_bytes(restore.PAYLOAD)
                (work / restore.ARCHIVE).write_bytes(b"native backup")
                if failure != "missing":
                    blob = b"downloaded bytes"
                    (work / failures.ENCRYPTED).write_bytes(blob)
                    (work / failures.EVIDENCE).write_text(json.dumps({
                        "size": len(blob), "sha256": hashlib.sha256(blob).hexdigest(),
                    }))
                state = {"modified": False}
                attempts = []

                def pg(sql):
                    if sql.startswith("WITH changed AS (UPDATE"):
                        state["modified"] = True
                        return b"1\n"
                    return (sql + (" changed" if state["modified"] and '"departments"' in sql else "")).encode()

                restore.save_evidence(work, "uploads/test.txt", pg)

                def cli(action, path, expected=0):
                    self.assertEqual(action, "restore")
                    attempts.append(Path(path).name)
                    self.assertTrue(state["modified"])
                    self.assertFalse(upload.exists())
                    if expected is None:
                        if failure == "changed":
                            state["modified"] = False
                        return SimpleNamespace(returncode=0)
                    if failure != "plain":
                        state["modified"] = False
                        upload.write_bytes(restore.PAYLOAD)

                def password_restore(*, wrong):
                    attempts.append("wrong" if wrong else "correct")
                    if wrong and failure == "wrong":
                        upload.write_bytes(restore.PAYLOAD)
                    elif not wrong and failure != "opaque":
                        state["modified"] = False
                        if failure != "lost-file":
                            upload.write_bytes(restore.PAYLOAD)

                options = dict(pg=pg, cli=cli, password_restore=password_restore)
                if failure:
                    with self.assertRaises(ValueError):
                        restore.exercise(work, root, **options)
                    if failure == "missing":
                        self.assertFalse(attempts)
                        self.assertFalse(state["modified"])
                else:
                    restore.exercise(work, root, **options)
                    self.assertEqual(upload.read_bytes(), restore.PAYLOAD)
                    self.assertEqual(attempts, ["invalid-restore.nbdata", failures.ENCRYPTED,
                                               "wrong", "correct", restore.ARCHIVE])

    def test_wrong_clone_refused(self):
        pg, cli = Mock(), Mock()
        with self.assertRaises(ValueError): restore.exercise(Path("/tmp/source"), Path("/tmp/source"), pg=pg, cli=cli, password_restore=Mock())
        pg.assert_not_called()
        cli.assert_not_called()


if __name__ == "__main__":
    unittest.main()
