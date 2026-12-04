"""Regression tests for the acceptance archive's inactive component inventory."""
import hashlib
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("inactive_inventory", ROOT / "v2/check-inactive-bundle-inventory.py")
inventory = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inventory)


class InventoryTests(unittest.TestCase):
    def create(self, root, scenario):
        archive = root / "candidate.tar.gz"
        contents = {name: (ROOT / name).read_bytes() for name in inventory.FILES}
        sums = "".join(f"{hashlib.sha256(data).hexdigest()}  ./{name}\n" for name, data in sorted(contents.items()))
        if scenario == "checksum":
            sums = sums.replace(hashlib.sha256(contents[inventory.FILES[0]]).hexdigest(), "0" * 64)
        if scenario == "missing":
            del contents[inventory.FILES[0]]
        if scenario == "changed":
            contents[inventory.FILES[0]] += b"tampered"
        if scenario == "extra":
            contents["deploy/otkrytie-update-broker.extra"] = b"extra"
        contents["SHA256SUMS"] = sums.encode()
        with tarfile.open(archive, "w:gz") as tar:
            for name, data in contents.items():
                info = tarfile.TarInfo("./" + name)
                if scenario == "symlink" and name == inventory.FILES[0]:
                    info.type = tarfile.SYMTYPE
                    info.linkname = "other"
                    tar.addfile(info)
                else:
                    info.size = len(data)
                    tar.addfile(info, io.BytesIO(data))
                if scenario == "duplicate" and name == inventory.FILES[0]:
                    tar.addfile(info, io.BytesIO(data))
        return archive

    def test_exact_inventory_and_refusals(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            archive = self.create(root, "clean")
            self.assertEqual(inventory.inspect(archive)[0], 6)
            for case in ("checksum", "missing", "changed", "extra", "symlink", "duplicate"):
                with self.subTest(case=case):
                    archive = self.create(root, case)
                    with self.assertRaises(ValueError):
                        inventory.inspect(archive)


if __name__ == "__main__":
    unittest.main()
