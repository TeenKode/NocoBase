#!/usr/bin/env bash
# Additional acceptance for the 0.1.0 school prototype on a disposable runner.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted && $# == 5 ]]
source_dir="$(cd "$(dirname "$0")/.." && pwd -P)"
instance="$1"
candidate="$2"
key="$3"
launcher="$4"
version="$5"

sudo incus file push -q --uid=0 --gid=0 --mode=0600 "$source_dir/v2/test-installed-tls-web.py" \
  "$instance/root/acceptance/v2/test-installed-tls-web.py"
sudo incus exec "$instance" -T -- bash -ec '
  source /root/acceptance/scripts/native-install-helpers.sh
  python3 /root/acceptance/v2/test-installed-tls-web.py "$(detect_native_ipv4)"
'

work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/source" "$work/delivery"
old=0.0.5
curl -q -fsSL --proto '=https' --proto-redir '=https' --retry 2 --max-time 120 \
  "https://github.com/TeenKode/NocoBase/releases/download/v$old/otkrytie-$old-signed.zip" -o "$work/old.zip"
printf '%s  %s\n' fe84a5fc6f1522d579ef210eb34800efb4daaf1a6c2973758015ee78ff6b3fcb "$work/old.zip" \
  | sha256sum --strict -c -
unzip -q "$work/old.zip" "otkrytie-$old-preview.tar.gz" SHA256SUMS -d "$work/source"
openssl pkey -in "$key" -pubout -out "$work/source/release.pub"
fingerprint="$(openssl pkey -pubin -in "$work/source/release.pub" -outform DER | sha256sum | cut -d' ' -f1)"
openssl pkeyutl -sign -rawin -inkey "$key" -in "$work/source/SHA256SUMS" -out "$work/source/SHA256SUMS.sig"
python3 "$source_dir/v2/pack-delivery.py" --signed "$work/source" --launcher "$launcher" --output "$work/delivery" --version "$old"
bash "$source_dir/v2/test-installed-upgrade.sh" "$work/delivery" "$candidate" "$fingerprint" "$version"
