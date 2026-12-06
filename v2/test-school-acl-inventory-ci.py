import unittest
from unittest.mock import Mock
import school_acl_inventory_ci as inventory


class InventoryTests(unittest.TestCase):
    def test_full_inventory(self):
        calls = []
        def call(action, **kwargs):
            calls.append((action, kwargs))
            if kwargs["token"] == "root":
                return []
            self.assertEqual(kwargs["expected"], (401,403))
        inventory.exercise(call, "root", "reader", [("schoolSites",), ("schoolPeople",), ("schoolAssignments",)])
        self.assertEqual(len(calls), 13)
        self.assertFalse(any(a.startswith("schoolSites:") and k["token"] == "reader" for a,k in calls))
        self.assertEqual(sum(k["token"] == "root" for _,k in calls), 3)

    def test_invalid_inventory(self):
        for rows in ([], [("schoolPeople",)], [("schoolSites",), ("schoolSites",)], [("schoolSites",),("../../x",)]):
            call = Mock()
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                inventory.exercise(call, "root", "reader", rows)
            call.assert_not_called()

    def test_missing_resource_fails_before_denial(self):
        call = Mock(return_value=None)
        with self.assertRaises(ValueError):
            inventory.exercise(call, "root", "reader", [("schoolSites",)])
        call.assert_called_once_with("schoolSites:list", token="root")

    def test_unexpected_permission_propagates(self):
        def call(action, **kwargs):
            if kwargs["token"] == "root": return []
            if kwargs["token"] == "reader": raise AssertionError("unexpected permission")
        with self.assertRaisesRegex(AssertionError, "unexpected permission"):
            inventory.exercise(call, "root", "reader", [("schoolSites",),("schoolPeople",)])


if __name__ == "__main__":
    unittest.main()
