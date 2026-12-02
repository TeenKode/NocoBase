"""Drive the signed installer through a real terminal in the CI container."""
import io
import os
import secrets
import sys

import pexpect


def main(instance, version, fingerprint):
    password = "Пароль# " + secrets.token_hex(12)
    child = pexpect.spawn(
        "sudo", ["incus", "exec", instance, "-t", "--", "bash",
                 f"/root/otkrytie-{version}-install.sh", "--install",
                 f"/root/otkrytie-{version}-signed.zip", version, fingerprint],
        encoding="utf-8", timeout=600, env=dict(os.environ, TERM="dumb"),
    )
    diagnostics = io.StringIO()
    child.logfile_read = diagnostics
    try:
        checked_interaction(child, version, password)
    except (ValueError, pexpect.ExceptionPexpect):
        output = diagnostics.getvalue().replace(password, "[masked]")
        if output:
            print(output[-6000:], file=sys.stderr)
        raise
    finally:
        child.close()
    if child.exitstatus != 0:
        raise ValueError("Installer did not exit successfully")


def checked_interaction(child, version, password):
    child.expect_exact("Логин администратора [nocobase]: ")
    child.sendline("SchoolLxc")
    child.expect_exact("Пароль (Enter для генерации): ")
    child.sendline(password)
    child.expect_exact("Повторите пароль: ")
    child.sendline(password)
    child.expect_exact(f"NocoBase «Открытие» {version} установлен.")
    if password in child.before:
        raise ValueError("Password echoed by the installer")
    child.expect_exact("Логин администратора: SchoolLxc")
    child.expect_exact("/etc/otkrytie/initial-login.txt")
    child.expect(pexpect.EOF)


if __name__ == "__main__":
    try:
        main(*sys.argv[1:])
    except (ValueError, pexpect.ExceptionPexpect) as exc:
        # Deadline diagnostics must never include captured installer output or secrets.
        sys.exit(f"Interactive installation failed during terminal checks ({type(exc).__name__})")
