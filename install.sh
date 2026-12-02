#!/usr/bin/env bash
# Fixed, previously signed test prerelease. No automatic latest or unsigned code.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
unset BASH_ENV ENV PYTHONPATH PYTHONHOME
mode="${1:---install}"
[[ $# -le 1 && ( "$mode" == --install || "$mode" == --verify-only ) ]] || {
  echo 'Usage: bash install.sh [--verify-only]' >&2
  exit 2
}
version=0.1.0
fingerprint=27a90f6c5774d4a601499b493dd4a72d1e22d76dc82617fc53cfa5979ca38516
base=https://github.com/TeenKode/NocoBase/releases/download/v0.1.0
if [[ "$mode" == --install ]]; then
  [[ $EUID == 0 ]] || { echo 'Run as root on a clean Debian 13 LXC'; exit 1; }
  source /etc/os-release
  [[ "$ID" == debian && "$VERSION_ID" == 13 && "$(uname -m)" == x86_64 ]] || {
    echo 'Debian 13 amd64 required'; exit 1;
  }
  [[ -d /root && ! -L /root && -O /root ]]
  perms="$(stat -c '%a' /root)"
  (( (8#$perms & 022) == 0 ))
  for path in /opt/otkrytie /opt/otkrytie-node /etc/otkrytie /var/lib/otkrytie; do
    [[ ! -e "$path" && ! -L "$path" ]] || { echo "Existing installation: $path"; exit 1; }
  done
  stage="$(mktemp -d /root/.otkrytie-download.XXXXXXXX)"
  trap 'rm -rf -- "$stage"' EXIT
  if ! command -v curl >/dev/null || [[ ! -s /etc/ssl/certs/ca-certificates.crt ]]; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    apt-get install -y --no-install-recommends curl ca-certificates
  fi
else
  stage="$(mktemp -d /tmp/.otkrytie-download.XXXXXXXX)"
fi
trap 'rm -rf -- "$stage"' EXIT
download() {
  curl -q --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --connect-timeout 20 --max-time 600 --retry 2 --max-filesize "$3" \
    "$base/$1" -o "$stage/$2"
}
echo 'Downloading pinned, signed test prerelease 0.1.0...'
download otkrytie-0.1.0-install.sh launcher.sh 1048576
download otkrytie-0.1.0-signed.zip artifact.zip 104857600
(
  cd "$stage"
  printf '%s\n' \
    '5affa1184aba0dfaf4f49942436e70c89aeb5e82d2090aa60ccb1c93ac527f73  launcher.sh' \
    '31d00e1c232b8d3d0476a1ecc79ee621da7dfbd6a9ac55076636c11a6da4220d  artifact.zip' \
    | sha256sum --strict -c -
)
# Launcher verifies the Ed25519 signature and refuses an incorrect version.
bash "$stage/launcher.sh" "$mode" "$stage/artifact.zip" "$version" "$fingerprint"
