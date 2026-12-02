import json
import os
from pathlib import Path
import tempfile
from unittest.mock import patch
import unittest
import update_log_access as access


class LogAccessTests(unittest.TestCase):
    def test_grant_scope_expiration_and_no_raw_token(self):
        operation = "a" * 32
        token, record = access.issue(operation, now=100)
        self.assertNotIn(token, json.dumps(record))
        self.assertTrue(access.allows(record, token, operation, now=100))
        self.assertTrue(access.allows(record, token, operation, now=3699))
        self.assertFalse(access.allows(record, token, operation, now=3700))
        self.assertFalse(access.allows(record, token, operation, now=99))
        self.assertFalse(access.allows(record, token, "b" * 32, now=100))
        self.assertFalse(access.allows(record, "x" * 43, operation, now=100))
        self.assertFalse(access.allows(record, token + "\n", operation, now=100))

    def test_invalid_grant_is_denied(self):
        operation = "a" * 32
        token, record = access.issue(operation, now=100)
        for bad in (None, {}, dict(record, scope="apply"), dict(record, schema=True),
                    dict(record, expires=999999), dict(record, issued=True),
                    dict(record, secret=token), dict(record, digest=[])):
            self.assertFalse(access.allows(bad, token, operation, now=100))
        with self.assertRaises(ValueError):
            access.issue("../operation", now=100)

    def test_projection_only_selected_operation_complete_rows(self):
        operation = "a" * 32
        row = dict(operation=operation, time="2026-12-02T12:00:00+00:00", event="started",
                   previous="0.1.0", target="0.1.2", password="secret", backup="/root/private")
        def line(item):
            return json.dumps(item).encode() + b"\n"
        raw = (line(row) + line(dict(row, operation="b" * 32)) + line(dict(row, event="migrating"))
               + line(dict(row, event=[])) + line(dict(row, target="0.0.9"))
               + line(dict(row, time="2026-02-30T12:00:00+00:00"))
               + line(dict(row, event="updated"))[:-1])
        result = access.project(raw, operation)
        self.assertEqual([item["event"] for item in result], ["started", "migrating"])
        self.assertEqual(set(result[0]), {"time", "event", "previous", "target"})
        self.assertNotIn("secret", json.dumps(result))
        self.assertNotIn("/root/private", json.dumps(result))

    def test_bounds_and_duplicate_json(self):
        operation = "a" * 32
        row = dict(operation=operation, time="2026-12-02T12:00:00+00:00", event="updated",
                   previous="0.1.0", target="0.1.2")
        raw = json.dumps(row).encode() + b"\n"
        self.assertEqual(len(access.project(raw * 110, operation)), 100)
        self.assertEqual(access.project(raw.replace(b'"event":', b'"event":"started","event":'), operation), [])
        with self.assertRaises(ValueError):
            access.project(b"x" * 65537, operation)


class StoreTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.store = access.GrantStore(self.root)
        # Only synthetic filesystem tests relax the parent chain check;
        # read fixtures emulate protected reads, no real host paths modified.
        check = patch.object(self.store, "check_directory")
        check.start()
        self.addCleanup(check.stop)
        def read(path, limit, **kwargs):
            if path != self.store.path:
                raise AssertionError("Unexpected read")
            return path.read_bytes()
        reader = patch.object(access, "read_protected", side_effect=read)
        self.reader = reader.start()
        self.addCleanup(reader.stop)

    def test_grant_persistence_expiration_and_revoke(self):
        op = "a"*32
        token = self.store.create(op, now=100)
        self.assertEqual(self.store.path.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(token, self.store.path.read_text())
        self.assertTrue(access.allows(self.store.read(), token, op, now=101))
        with self.assertRaises(ValueError):
            self.store.create("b"*32, now=101)
        self.assertFalse(self.store.revoke("b"*32))
        self.assertTrue(self.store.revoke(op))
        self.assertIsNone(self.store.read())
        next_token = self.store.create("b"*32, now=200)
        self.assertNotEqual(token, next_token)
        self.store.create(op, now=3800)
        self.assertEqual(self.store.read()["operation"], op)

    def test_bad_grant_blocks_creation(self):
        self.store.path.write_text('{"schema":1,"schema":1}')
        with self.assertRaises(ValueError):
            self.store.create("a"*32, now=100)
        self.assertIsNone(self.store.read_log("x"*43, "a"*32, now=100))
        self.assertEqual(self.store.path.read_text(), '{"schema":1,"schema":1}')

    def test_log_read_only_after_valid_grant_and_recheck(self):
        op = "a"*32
        token = self.store.create(op, now=100)
        row = dict(operation=op, event="started", previous="0.1.0", target="0.1.2",
                   time="2026-12-02T12:00:00+00:00", secret="private")
        raw = (json.dumps(row) + "\n").encode()
        stored = self.store.path.read_bytes()
        def read(path, limit, **kwargs):
            if path == self.store.path:
                return stored
            self.assertEqual(limit, 65536)
            self.assertTrue(kwargs["tail"] and kwargs["private"])
            return raw
        self.reader.side_effect = read
        self.reader.reset_mock()
        self.assertIsNone(self.store.read_log(token, "b"*32, now=101))
        self.reader.assert_called_once()
        self.assertEqual(self.store.read_log(token, op, now=101), access.project(raw, op))
        self.reader.side_effect = [stored, raw, FileNotFoundError()]
        self.assertIsNone(self.store.read_log(token, op, now=101))

    def test_real_directory_policy_rejects_tmp_parent(self):
        store = access.GrantStore(self.root)
        with self.assertRaises(ValueError):
            store.check_directory()


if __name__ == "__main__":
    unittest.main()
