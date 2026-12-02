#!/usr/bin/env bash
# Stable clean-install entry point; choose a published V2 release, then verify it.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
unset BASH_ENV ENV PYTHONPATH PYTHONHOME
mode="${1:---install}"
[[ $# -le 1 && ( "$mode" == --install || "$mode" == --verify-only ) ]] || {
  echo 'Usage: bash install.sh [--verify-only]' >&2
  exit 2
}
# Optional read-only token for CI metadata checks, never for installation.
api_token=""
if [[ "$mode" == --verify-only ]]; then
  api_token="${OTKRYTIE_RELEASE_API_TOKEN:-}"
fi
unset OTKRYTIE_RELEASE_API_TOKEN
fingerprint=27a90f6c5774d4a601499b493dd4a72d1e22d76dc82617fc53cfa5979ca38516
base=https://github.com/TeenKode/NocoBase/releases/download
# Trusted verifier anchor. Future compatible ZIPs are verified with this launcher.
verifier_version=0.1.0
verifier_sha256=5affa1184aba0dfaf4f49942436e70c89aeb5e82d2090aa60ccb1c93ac527f73
# Match the independently pinned verifier's MAX_ARCHIVE + ZIP overhead.
archive_max_bytes=1074790400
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
  if ! command -v curl >/dev/null || ! command -v python3 >/dev/null || [[ ! -s /etc/ssl/certs/ca-certificates.crt ]]; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    apt-get install -y --no-install-recommends curl ca-certificates python3
  fi
else
  stage="$(mktemp -d /tmp/.otkrytie-download.XXXXXXXX)"
fi
trap 'rm -rf -- "$stage"' EXIT
download() {
  curl -q --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --connect-timeout 20 --max-time 600 --retry 2 --max-filesize "$3" \
    "$1" -o "$stage/$2"
}
# Metadata requests use a fixed host, no redirects and no token in argv.
download_metadata() {
  local page="$1" output="$2"
  local url="https://api.github.com/repos/TeenKode/NocoBase/releases?per_page=100&page=$page"
  local -a args=( -q --fail --silent --show-error --proto '=https'
    --connect-timeout 20 --max-time 90 --retry 2 --max-filesize 16777216
    --header 'Accept: application/vnd.github+json' --header 'X-GitHub-Api-Version: 2022-11-28'
    "$url" -o "$stage/$output" )
  if [[ -n "$api_token" ]]; then
    [[ "$api_token" =~ ^[A-Za-z0-9._~+/-]+=*$ ]] || {
      echo 'Invalid release API token format' >&2; return 1;
    }
    printf 'Authorization: Bearer %s\n' "$api_token" | curl "${args[@]}" --header @-
  else
    curl "${args[@]}"
  fi
}
# Metadata is inert; it may select only an exact version and a transport checksum.
# The Ed25519 key and executable verifier are never taken from that metadata.
command -v python3 >/dev/null || { echo 'Python 3 is required for --verify-only' >&2; exit 1; }
pages=()
for page in $(seq 1 10); do
  name="releases-$page.json"
  if ! download_metadata "$page" "$name"; then
    echo 'Cannot read release inventory. GitHub API may be rate-limited; retry later or use the verified command from the explicit release page.' >&2
    exit 1
  fi
  pages+=("$stage/$name")
  count="$(python3 -I -c 'import json,sys; x=json.load(open(sys.argv[1])); assert isinstance(x,list) and len(x)<=100; print(len(x))' "$stage/$name")"
  if (( count < 100 )); then break; fi
  if (( page == 10 )); then echo 'Release inventory exceeds supported page limit' >&2; exit 1; fi
done
unset api_token
selection="$(python3 -I - "${pages[@]}" <<'PY_RELEASE_SELECTOR'
import json
import re
import sys
from pathlib import Path

REPOSITORY = "https://github.com/TeenKode/NocoBase/releases/download"


def select_release(releases):
    candidates = {}
    for item in releases:
        if not isinstance(item, dict) or item.get("draft") is not False:
            continue
        tag = item.get("tag_name")
        if not isinstance(tag, str):
            continue
        match = re.fullmatch(r"v(0)\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})", tag)
        if not match:
            continue
        version = tuple(map(int, match.groups()))
        if version < (0, 1, 0):
            continue
        if version in candidates:
            raise ValueError("Duplicate release version")
        candidates[version] = item
    if not candidates:
        raise ValueError("No published compatible release (>= 0.1.0)")
    version = ".".join(map(str, max(candidates)))
    name = f"otkrytie-{version}-signed.zip"
    url = f"{REPOSITORY}/v{version}/{name}"
    assets = candidates[max(candidates)].get("assets")
    if not isinstance(assets, list):
        raise ValueError("Missing release assets")
    matches = [a for a in assets if isinstance(a, dict) and a.get("name") == name]
    if len(matches) != 1:
        raise ValueError("Latest release has missing or duplicate signed archive")
    asset = matches[0]
    digest = asset.get("digest")
    if (asset.get("state") != "uploaded" or asset.get("browser_download_url") != url
            or not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest)):
        raise ValueError("Latest release has invalid archive metadata")
    return version, digest[7:]


if __name__ == "__main__":
    releases = []
    for path in sys.argv[1:]:
        page = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(page, list):
            raise ValueError("Unexpected GitHub release response")
        releases.extend(page)
    print(*select_release(releases))
PY_RELEASE_SELECTOR
)"
read -r version archive_sha256 <<< "$selection"
[[ "$version" =~ ^0\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$ && "$archive_sha256" =~ ^[0-9a-f]{64}$ ]]
echo "Installing or verifying published signed release $version..."
download "$base/v$verifier_version/otkrytie-$verifier_version-install.sh" launcher.sh 1048576
download "$base/v$version/otkrytie-$version-signed.zip" artifact.zip "$archive_max_bytes"
(
  cd "$stage"
  printf '%s  %s\n' "$verifier_sha256" launcher.sh "$archive_sha256" artifact.zip | sha256sum --strict -c -
)
# The pinned launcher checks the selected version and independent Ed25519 key.
bash "$stage/launcher.sh" "$mode" "$stage/artifact.zip" "$version" "$fingerprint"
