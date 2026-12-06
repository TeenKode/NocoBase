import unittest
from unittest.mock import Mock
from backup_acl_ci import exercise


class BackupACLTests(unittest.TestCase):
    def setUp(self):
        self.record = {"name": "backup_20261206_123456_1234.nbdata", "inProgress": False}
        self.requests = []

    def fake(self, action, **kwargs):
        self.requests.append((action, kwargs))
        if kwargs["token"] == "root":
            self.assertEqual(action, "backup:list")
            return [self.record]
        self.assertEqual(kwargs["expected"], (401, 403))

    def test_both_roles_and_download_methods(self):
        exercise(self.fake, "root", "reader")
        self.assertEqual(len(self.requests), 20)
        for token in (None, "reader"):
            actual = [kw for action, kw in self.requests if action == "backups:download" and kw["token"] == token]
            self.assertEqual(len(actual), 2)
            self.assertEqual({kw.get("post", False) for kw in actual}, {False, True})
            self.assertTrue(all(kw["query"] == {"filterByTk": self.record["name"]} for kw in actual))

    def test_refuse_absent_or_unfinished_archive(self):
        for rows in (None, [], [dict(self.record, inProgress=True)], [dict(self.record, name="../bad.nbdata")]):
            call = Mock(return_value=rows)
            with self.subTest(rows=rows), self.assertRaises(AssertionError):
                exercise(call, "root", "reader")
            call.assert_called_once_with("backup:list", token="root")

    def test_denial_failure_propagates(self):
        def denied(action, **kwargs):
            if kwargs["token"] == "reader":
                raise AssertionError("unexpected success")
            return self.fake(action, **kwargs)
        with self.assertRaisesRegex(AssertionError, "unexpected success"):
            exercise(denied, "root", "reader")

    def test_detect_inventory_change(self):
        count = 0
        def changed(action, **kwargs):
            nonlocal count
            if kwargs["token"] == "root":
                count += 1
                if count == 2:
                    return []
            return self.fake(action, **kwargs)
        with self.assertRaisesRegex(AssertionError, "inventory changed"):
            exercise(changed, "root", "reader")


if __name__ == "__main__":
    unittest.main()
