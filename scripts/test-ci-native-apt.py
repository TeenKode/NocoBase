from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import ci_native_apt as apt


class NativeAptTests(unittest.TestCase):
    def test_only_requested_dependencies_and_private_sources(self):
        for pg, nginx in ((True, True), (False, True), (True, False), (False, False)):
            with self.subTest(pg=pg, nginx=nginx):
                calls = []

                def inspect(argv, *, check):
                    self.assertTrue(check)
                    self.assertEqual(argv[:2], ["sudo", "apt-get"])
                    self.assertIn("Dir::Etc::sourceparts=-", argv)
                    self.assertIn("APT::Get::List-Cleanup=false", argv)
                    source = next(arg for arg in argv if arg.startswith("Dir::Etc::sourcelist="))
                    path = Path(source.split("=", 1)[1])
                    self.assertEqual(path.parent.parent, Path("/tmp"))
                    lines = path.read_text().splitlines()
                    self.assertEqual(len(lines), 3 + pg)
                    self.assertTrue(all(line.startswith("deb [signed-by=") for line in lines))
                    self.assertNotIn("microsoft", " ".join(lines))
                    self.assertEqual(any("noble-pgdg" in line for line in lines), pg)
                    calls.append((path, argv))

                with patch.object(apt, "pgdg_key") as key, patch.object(apt.subprocess, "run", inspect):
                    apt.install(postgres=pg, nginx=nginx)
                self.assertEqual(key.call_count, int(pg))
                if not (pg or nginx):
                    self.assertFalse(calls)
                    continue
                self.assertEqual(len(calls), 2)
                self.assertEqual(calls[0][0], calls[1][0])
                self.assertFalse(calls[0][0].exists())
                self.assertEqual(calls[0][1][-2:], ["--error-on=any", "update"])
                self.assertIn("install", calls[1][1])
                for package in ("postgresql-17", "postgresql-client-17"):
                    self.assertEqual(package in calls[1][1], pg)
                self.assertEqual("nginx" in calls[1][1], nginx)

    def test_only_one_pinned_primary_key(self):
        good = "pub:::::::::\nfpr:::::::::" + apt.PGDG_FINGERPRINT + ":\n"
        with tempfile.TemporaryDirectory() as temp, patch.object(apt.subprocess, "run"), \
                patch.object(apt.subprocess, "check_output") as gpg:
            key = Path(temp) / "key.asc"
            key.touch()
            for invalid in ("", good + good, good.replace(apt.PGDG_FINGERPRINT, "0" * 40)):
                gpg.return_value = invalid
                with self.assertRaises(ValueError):
                    apt.pgdg_key(key)
            gpg.return_value = good + "sub:::::::::\nfpr:::::::::0123:\n"
            apt.pgdg_key(key)


if __name__ == "__main__":
    unittest.main()
