import json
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


if __name__ == "__main__":
    unittest.main()
