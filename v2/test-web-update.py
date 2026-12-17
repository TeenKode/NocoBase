import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch
import web_update as web


class WebUpdateTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / "VERSION").write_text("0.1.30\n")
        for name, value in (("ETC", self.root), ("BACKUPS", self.root / "backups")):
            patcher = patch.object(web, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = patch.object(web, "OperationStore")
        self.store = patcher.start()
        self.store.return_value.read.return_value = None
        self.addCleanup(patcher.stop)
        patcher = patch.object(web, "select_preview", return_value={"version": "0.1.31"})
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = patch.object(web, "inventory")
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_refusals(self):
        for target in ("0.1.30", "0.1.29", "0.1.32", "../x", "0.1.31;id", None):
            with self.assertRaises(web.Refused):
                web.check_target(target)
        self.store.return_value.read.return_value = {"phase": "migrating"}
        with self.assertRaises(web.Refused):
            web.check_target("0.1.31")

    def test_launch_keeps_session_out_of_arguments(self):
        process = MagicMock()
        process.wait.return_value = 0
        with patch.object(web.subprocess, "run", return_value=MagicMock(returncode=3)), \
                patch.object(web.subprocess, "Popen", return_value=process) as popen:
            web.launch("0.1.31", "secret.token")
        self.assertNotIn("secret.token", " ".join(popen.call_args.args[0]))
        process.stdin.write.assert_called_once_with(b"secret.token")

    def test_second_launch_refused(self):
        with patch.object(web.subprocess, "run", return_value=MagicMock(returncode=0)), \
                patch.object(web.subprocess, "Popen") as popen:
            with self.assertRaises(web.Refused):
                web.launch("0.1.31", "token")
        popen.assert_not_called()

    def test_runner_verifies_before_running_target(self):
        updater = MagicMock()
        updater.staged_bundle.side_effect = ValueError("bad signature")
        with patch.object(web, "read_session", return_value="token"), \
                patch.object(web, "load_updater", return_value=updater), \
                patch.object(web.tempfile, "TemporaryDirectory") as temporary, \
                patch.object(web.subprocess, "run") as run:
            temporary.return_value.__enter__.return_value = str(self.root)
            with self.assertRaises(ValueError):
                web.run_update("0.1.31", io.BytesIO(b"token"))
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
