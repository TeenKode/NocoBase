"""Install native dependencies on the disposable Ubuntu 24.04 runner only."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

MIRRORS = Path("/etc/apt/apt-mirrors.txt")
UBUNTU_KEY = Path("/usr/share/keyrings/ubuntu-archive-keyring.gpg")
PGDG_FINGERPRINT = "B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8"


def pgdg_key(path):
    subprocess.run(["curl", "--fail", "--silent", "--show-error", "--location",
                    "--proto", "=https", "--proto-redir", "=https", "--retry", "3",
                    "https://www.postgresql.org/media/keys/ACCC4CF8.asc", "-o", path], check=True)
    keys = subprocess.check_output(["gpg", "--batch", "--show-keys", "--with-colons", path], text=True)
    records = [line.split(":") for line in keys.splitlines()]
    fingerprints = [row[9] for row in records if row[0] == "fpr"]
    if sum(row[0] == "pub" for row in records) != 1 or fingerprints[:1] != [PGDG_FINGERPRINT]:
        raise ValueError("Unexpected PostgreSQL APT signing key")
    path.chmod(0o644)


def install(*, postgres, nginx):
    packages = []
    if postgres:
        packages.extend(["postgresql-17", "postgresql-client-17"])
    if nginx:
        packages.append("nginx")
    if not packages:
        return
    # Keep the runner's Ubuntu mirrors but ignore unrelated third-party sources
    # (including Microsoft). Do not edit global source files or keyrings.
    mirror = "mirror+file:" + str(MIRRORS) if MIRRORS.is_file() else "https://archive.ubuntu.com/ubuntu"
    with tempfile.TemporaryDirectory(prefix="otkrytie-apt-", dir="/tmp") as temp:
        root = Path(temp)
        sources = root / "sources.list"
        lines = [f"deb [signed-by={UBUNTU_KEY}] {mirror} {suite} main universe"
                 for suite in ("noble", "noble-updates", "noble-security")]
        if postgres:
            key = root / "pgdg.asc"
            pgdg_key(key)
            lines.append(f"deb [signed-by={key}] https://apt.postgresql.org/pub/repos/apt noble-pgdg main")
        sources.write_text("\n".join(lines) + "\n", encoding="ascii")
        sources.chmod(0o644)
        root.chmod(0o755)  # Only public keys and metadata; _apt must be able to read them.
        apt = ["sudo", "apt-get", "-o", f"Dir::Etc::sourcelist={sources}",
               "-o", "Dir::Etc::sourceparts=-", "-o", "APT::Get::List-Cleanup=false",
               "-o", "Acquire::Retries=3"]
        subprocess.run([*apt, "--error-on=any", "update"], check=True)
        subprocess.run([*apt, "install", "-y", "--no-install-recommends", *packages], check=True)


if __name__ == "__main__":
    if (os.environ.get("GITHUB_ACTIONS"), os.environ.get("RUNNER_ENVIRONMENT")) != ("true", "github-hosted"):
        raise SystemExit("Disposable GitHub-hosted runner only")
    install(postgres=not all(os.access(f"/usr/lib/postgresql/17/bin/{name}", os.X_OK)
                             for name in ("postgres", "psql")),
            nginx=shutil.which("nginx") is None)
