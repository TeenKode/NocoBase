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
                     "/run/otkrytie-update-broker.sock", "/var/cache/otkrytie-update-preflight"):
            self.assertIn(path, result.stdout.splitlines())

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
