"""Run read-only preflight regressions without root or real service changes."""
from pathlib import Path
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent

class PreflightTests(unittest.TestCase):
    def run_guard(self, body, ok):
        result = subprocess.run(
            ["bash", "-c", 'source "$1/install-preflight.sh"\n' + body, "test", str(HERE)],
            capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(result.returncode == 0, ok, result.stderr)
        return result

    def test_existing_paths_and_dangling_symlinks(self):
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory)
            (p / "existing").mkdir()
            (p / "broken").symlink_to(p / "absent")
            import shlex
            for name in ("existing", "broken"):
                self.run_guard("v2_check_paths " + shlex.quote(str(p / name)), False)
            self.run_guard("v2_check_paths " + shlex.quote(str(p / "absent")), True)

    def test_clean_host_includes_new_log_and_broker_artifacts(self):
        result = self.run_guard("v2_check_paths() { printf '%s\\n' \"$@\"; return 1; }; v2_check_clean_host", False)
        for path in ("/run/otkrytie-update-log", "/run/otkrytie-update-log.sock",
                     "/etc/systemd/system/otkrytie-update-log.service",
                     "/etc/systemd/system/otkrytie-update-log.socket",
                     "/run/otkrytie-update-broker.sock", "/var/cache/otkrytie-update-preflight",
                     "/etc/systemd/system/otkrytie-update-verify.service",
                     "/etc/systemd/system/otkrytie-update-verify.socket",
                     "/run/otkrytie-update-verify.sock"):
            self.assertIn(path, result.stdout.splitlines())

    def test_inert_inventory_missing_and_symlink_refused(self):
        import shlex
        names = ("v2/update_broker.py", "v2/update_verify_web.py",
                 "deploy/otkrytie-update-broker.service", "deploy/otkrytie-update-broker.socket",
                 "deploy/otkrytie-update-verify.service", "deploy/otkrytie-update-verify.socket")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name in names:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"synthetic")
            command = "v2_check_inert_inventory " + shlex.quote(str(root))
            self.run_guard(command, True)
            target = root / "bootstrap"
            target.mkdir()
            stage = "v2_stage_inert_inventory " + shlex.quote(str(root)) + " " + shlex.quote(str(target))
            self.run_guard(stage, True)
            for name in names:
                destination = target / (Path(name).name if name.startswith("v2/") else "units/" + Path(name).name)
                self.assertEqual(destination.read_bytes(), (root / name).read_bytes())
                self.assertEqual(destination.stat().st_mode & 0o777, 0o644)
            self.assertEqual((target / "units").stat().st_mode & 0o777, 0o755)
            self.run_guard(stage, False)
            for name in names:
                path = root / name
                path.unlink()
                self.run_guard(command, False)
                path.symlink_to(root / "v2/update_verify_web.py")
                self.run_guard(command, False)
                path.unlink()
                path.write_bytes(b"synthetic")
                duplicate = root / "hardlink-test"
                duplicate.hardlink_to(path)
                self.run_guard(command, False)
                duplicate.unlink()

    def test_inert_systemd_conflicts_fail_closed(self):
        safe = "v2_check_paths() { return 0; }; systemctl() { printf 'LoadState=not-found\\nActiveState=inactive\\n'; }; "
        self.run_guard(safe + "v2_check_inert_conflicts", True)
        self.run_guard("v2_check_paths() { return 0; }; systemctl() { return 1; }; v2_check_inert_conflicts", False)
        self.run_guard("v2_check_paths() { return 0; }; systemctl() { printf 'LoadState=loaded\\nActiveState=inactive\\n'; }; v2_check_inert_conflicts", False)
        self.run_guard("v2_check_paths() { return 0; }; systemctl() { printf 'bad\\n'; }; v2_check_inert_conflicts", False)
        self.run_guard("v2_check_paths() { case \"$1\" in */otkrytie-update-verify.socket) return 1;; *) return 0;; esac; }; systemctl() { printf 'LoadState=not-found\\nActiveState=inactive\\n'; }; v2_check_inert_conflicts", False)
        inventory = self.run_guard("v2_check_paths() { printf '%s\\n' \"$@\"; return 0; }; systemctl() { printf 'LoadState=not-found\\nActiveState=inactive\\n'; }; v2_check_inert_conflicts", True).stdout.splitlines()
        for directory in ("/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"):
            for name in ("otkrytie-update-broker.socket", "otkrytie-update-verify.service"):
                self.assertIn(directory + "/" + name, inventory)
                self.assertIn(directory + "/" + name + ".d", inventory)
        self.assertIn("/run/otkrytie-update-verify.sock", inventory)

    def test_system_identities(self):
        prefix = "v2_check_paths() { return 0; }\n"
        self.run_guard(prefix + "getent() { return 2; }; v2_check_clean_host", True)
        self.run_guard(prefix + "getent() { return 0; }; v2_check_clean_host", False)
        self.run_guard(prefix + "getent() { return 3; }; v2_check_clean_host", False)

    def test_ports_fail_closed(self):
        self.run_guard("ss() { return 0; }; v2_check_ports 443 13000 13001", True)
        self.run_guard("ss() { echo occupied; }; v2_check_ports 443", False)
        self.run_guard("ss() { return 1; }; v2_check_ports 443", False)
        self.run_guard("ss() { return 0; }; v2_check_ports 65536", False)
        self.run_guard("ss() { return 0; }; v2_check_ports '0;bad'", False)

    def test_database_checks(self):
        base = """
pg_isready() { return 0; }
runuser() {
  case "$*" in
    *server_version_num*) echo "${TEST_VERSION:-170007}";;
    *pg_roles*) printf '%s' "${TEST_ROLE:-}";;
    *pg_database*) printf '%s' "${TEST_DB:-}";;
    *'SHOW port'*) echo "${TEST_PORT:-5432}";;
    *) return 1;;
  esac
}
"""
        for setup, ok in [("", True), ("TEST_VERSION=160001", False),
                          ("TEST_ROLE=otkrytie", False), ("TEST_DB=otkrytie", False),
                          ("TEST_PORT=5433", False)]:
            self.run_guard(base + "\n" + setup + "\nv2_check_database", ok)
        self.run_guard(base + "\nrunuser() { return 1; }; v2_check_database", False)
        self.run_guard(base + "\npg_isready() { return 1; }; v2_check_database", False)

if __name__ == "__main__":
    unittest.main()
