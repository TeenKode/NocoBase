"""Print a root command pinned to a version, launcher SHA-256 and signing key."""
import argparse
import re
import shlex

REPOSITORY = "https://github.com/TeenKode/NocoBase/releases/download"


def install_command(version, launcher_hash, fingerprint):
    if not re.fullmatch(r"0\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})", version):
        raise ValueError("Expected explicit release version")
    for value in (launcher_hash, fingerprint):
        if not re.fullmatch(r"[a-f0-9]{64}", value):
            raise ValueError("Expected a lowercase SHA-256 digest")
    # Keep a real terminal for the verified launcher's interactive prompts.
    # The release page presents a single shell command without a script pipe.
    one_line = ("set -eu; test \"$EUID\" -eq 0 || { echo \"Запустите от root.\" >&2; exit 1; }; "
                "export PATH=/usr/sbin:/usr/bin:/sbin:/bin; umask 077; "
                "if ! command -v curl >/dev/null || ! test -s /etc/ssl/certs/ca-certificates.crt; then "
                "apt-get update; DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends curl ca-certificates; fi; "
                "tmp=$(mktemp /root/.otkrytie-install.XXXXXXXX); trap \"rm -f -- $tmp\" EXIT; "
                "curl -q -fsSL --proto \"=https\" --proto-redir \"=https\" --connect-timeout 15 "
                "--max-time 90 --max-filesize 1048576 \"$1\" -o \"$tmp\"; "
                "printf \"%s  %s\\n\" \"$2\" \"$tmp\" | sha256sum --strict -c -; "
                "bash \"$tmp\" --install --release \"$3\" \"$4\"")
    url = f"{REPOSITORY}/v{version}/otkrytie-{version}-install.sh"
    return shlex.join(["bash", "-c", one_line, "otkrytie", url, launcher_hash, version, fingerprint])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("launcher_sha256")
    parser.add_argument("signing_fingerprint")
    args = parser.parse_args()
    try:
        print(install_command(args.version, args.launcher_sha256, args.signing_fingerprint))
    except ValueError as exc:
        parser.exit(2, f"{exc}\n")
