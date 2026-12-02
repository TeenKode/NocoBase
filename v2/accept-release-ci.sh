#!/usr/bin/env bash
# Full install of a signed test bundle in a new unprivileged Debian 13 LXC.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted && $# == 2 ]]
source_dir="$(cd "$(dirname "$0")/.." && pwd -P)"
bundle="$(realpath -e "$1")"
launcher="$(realpath -e "$2")"
work="$(mktemp -d)"
instance=otkrytie-acceptance
cleanup() {
  sudo incus delete "$instance" --force >/dev/null 2>&1 || true
  rm -rf -- "$work"
}
trap cleanup EXIT
umask 077
version="$(cat "$source_dir/VERSION")"
install -d "$work"/{key,delivery}
openssl genpkey -algorithm Ed25519 -out "$work/key/private.pem"
openssl pkey -in "$work/key/private.pem" -pubout -out "$work/release.pub"
fingerprint="$(openssl pkey -pubin -in "$work/release.pub" -outform DER | sha256sum | cut -d' ' -f1)"
cp -- "$bundle/SHA256SUMS" "$bundle/otkrytie-$version-preview.tar.gz" "$work/"
openssl pkeyutl -sign -rawin -inkey "$work/key/private.pem" -in "$work/SHA256SUMS" -out "$work/SHA256SUMS.sig"
mkdir "$work/signed"
mv "$work"/{release.pub,SHA256SUMS,SHA256SUMS.sig,"otkrytie-$version-preview.tar.gz"} "$work/signed/"
python3 "$source_dir/v2/pack-delivery.py" --signed "$work/signed" --launcher "$launcher" --output "$work/delivery" --version "$version"
sudo incus launch images:debian/13 "$instance" -q -c security.privileged=false -c security.nesting=true
inside() { sudo incus exec "$instance" -- "$@"; }
wait_for_systemd() {
  inside timeout 90 bash -ec '
    until systemctl show -p SystemState --value >/dev/null 2>&1; do sleep 1; done
    state="$(systemctl is-system-running --wait || true)"
    [[ "$state" == running || "$state" == degraded ]]
  '
}
wait_for_systemd
inside awk '$1 == 0 && $2 > 0 {ok=1} END {exit !ok}' /proc/self/uid_map
inside bash -ec '
  for i in {1..30}; do
    if ip -4 route show default | grep -q . && timeout 3 bash -c ":</dev/tcp/deb.debian.org/80" 2>/dev/null; then
      exit 0
    fi
    sleep 1
  done
  echo "The Debian LXC cannot reach the configured package repository" >&2
  exit 1
'
sudo incus file push "$work/delivery/otkrytie-$version-"* "$instance/root/" -q --uid=0 --gid=0 --mode=0600
inside install -d -m 0700 /root/acceptance
tar -C "$source_dir" -cf - VERSION scripts/native-install-helpers.sh \
  v2/{accept-installed-lxc.sh,api-readiness.py,initial_login.py,install-preflight.sh,test-native-api.py} \
  | sudo incus exec "$instance" -T -- tar -C /root/acceptance -xf -
if ! python3 "$source_dir/v2/test-interactive-install.py" "$instance" "$version" "$fingerprint"; then
  inside systemctl show otkrytie.service otkrytie-gateway.service postgresql.service \
    -p Id -p ActiveState -p SubState -p Result -p ExecMainStatus
  exit 1
fi
inside bash /root/acceptance/v2/accept-installed-lxc.sh --disposable-lxc
inside bash -ec '
  export GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted
  export NOCOBASE_TEST_HTTPS_CA=/etc/otkrytie/tls.crt
  source /root/acceptance/scripts/native-install-helpers.sh
  export NOCOBASE_TEST_HTTPS_HOST="$(detect_native_ipv4)" NOCOBASE_TEST_HTTPS_PORT=443
  export INIT_ROOT_USERNAME="$(sed -n "s/^Username: //p" /etc/otkrytie/initial-login.txt)"
  export INIT_ROOT_PASSWORD="$(sed -n "s/^Password: //p" /etc/otkrytie/initial-login.txt)"
  python3 /root/acceptance/v2/test-native-api.py "$@"
' create
echo 'Restarting the entire Debian LXC'
sudo incus restart "$instance"
wait_for_systemd
# systemd can reach running before the Type=simple app opens its listener.
inside python3 /root/acceptance/v2/api-readiness.py --port 13000 --wait 180
inside bash /root/acceptance/v2/accept-installed-lxc.sh --disposable-lxc
inside bash -ec '
  export GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted
  export NOCOBASE_TEST_HTTPS_CA=/etc/otkrytie/tls.crt
  source /root/acceptance/scripts/native-install-helpers.sh
  export NOCOBASE_TEST_HTTPS_HOST="$(detect_native_ipv4)" NOCOBASE_TEST_HTTPS_PORT=443
  export INIT_ROOT_USERNAME="$(sed -n "s/^Username: //p" /etc/otkrytie/initial-login.txt)"
  export INIT_ROOT_PASSWORD="$(sed -n "s/^Password: //p" /etc/otkrytie/initial-login.txt)"
  python3 /root/acceptance/v2/test-native-api.py --verify-restart
'
if inside bash "/root/otkrytie-$version-install.sh" --install "/root/otkrytie-$version-signed.zip" "$version" "$fingerprint"; then
  echo 'Repeated full installer accepted an existing installation' >&2
  exit 1
fi
if [[ -f "$source_dir/v2/accept-prototype-ci.sh" ]]; then
  bash "$source_dir/v2/accept-prototype-ci.sh" "$instance" "$work/delivery" "$work/key/private.pem" "$launcher" "$version"
fi
echo 'Unprivileged Debian 13 LXC: interactive install, reboot, persisted records and full repeat refusal passed'
