import os
from pathlib import Path
import runpy
import tempfile
import unittest

measure = runpy.run_path(str(Path(__file__).with_name("dependency-footprint.py")))["measure"]


class FootprintTests(unittest.TestCase):
    def test_inventory_without_following_links(self):
        with tempfile.TemporaryDirectory() as temp:
            parent = Path(temp)
            root = parent / "node_modules"
            root.mkdir()
            package = root / "package"
            package.mkdir()
            (package / "addon.node").write_bytes(b"123")
            (parent / "outside").mkdir()
            (parent / "outside" / "unmeasured").write_bytes(b"large")
            (root / "inside").symlink_to("package")
            (root / "outside-link").symlink_to(parent / "outside")
            (root / "missing").symlink_to("missing-target")
            os.link(package / "addon.node", package / "copy")
            os.mkfifo(root / "fifo")
            result = measure(root)
            self.assertEqual(result["entries"], 7)
            self.assertEqual(result["directories"], 1)
            self.assertEqual(result["regular_files"], 2)
            self.assertEqual(result["regular_bytes"], 6)
            self.assertEqual(result["symlinks"], 3)
            self.assertEqual(result["external_symlinks"], 1)
            self.assertEqual(result["unresolved_symlinks"], 1)
            self.assertEqual(result["hardlinked_regular_entries"], 2)
            self.assertEqual(result["native_addons"], 1)
            self.assertEqual(result["special_entries"], 1)
            self.assertFalse(result["exceeds_v010_member_limit"])
            self.assertFalse(result["exceeds_v010_unpacked_limit"])

    def test_reject_link_as_root(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            (path / "target").mkdir()
            (path / "link").symlink_to(path / "target")
            with self.assertRaises(ValueError):
                measure(path / "link")


if __name__ == "__main__":
    unittest.main()
