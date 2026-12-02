#!/usr/bin/env bash
# Acceptance of a NEW, synthetic-only test LXC, after signed installation.
# Restarts services. Never run on an operational installation.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ $# == 1 && $1 == --disposable-lxc && $EUID == 0 ]] || { echo 'Requires root and --disposable-lxc' >&2; exit 2; }
[[ "$(systemd-detect-virt --container)" == lxc ]]
source /etc/os-release
[[ "$ID" == debian && "$VERSION_ID" == 13 ]]
# Reject a privileged container: uid 0 must map to nonzero host uid.
awk '$1 == 0 && $2 > 0 {ok=1} END {exit !ok}' /proc/self/uid_map
here="$(cd "$(dirname "$0")/.." && pwd -P)"
source "$here/scripts/native-install-helpers.sh"
version="$(cat "$here/VERSION")"
[[ "$version" =~ ^0\.[0-9]+\.[0-9]+$ ]]
[[ "$(cat /etc/otkrytie/VERSION)" == "$version" ]]
[[ "$(readlink -f /opt/otkrytie/current)" == "/opt/otkrytie/releases/$version/app" ]]
[[ "$(systemctl show otkrytie.service -p User --value)" == otkrytie ]]
[[ "$(stat -c '%a %U %G' /etc/otkrytie/runtime.env)" == '640 root otkrytie' ]]
[[ "$(stat -c '%a %U' /etc/otkrytie/initial-login.txt)" == '600 root' ]]
[[ "$(stat -c '%a %U' /etc/otkrytie/tls.key)" == '600 root' ]]
[[ "$(stat -c '%a %U' /etc/otkrytie/release.pub)" == '644 root' ]]
[[ "$(runuser -u postgres -- psql -XAt -v ON_ERROR_STOP=1 -d otkrytie -c 'SHOW server_encoding')" == UTF8 ]]
[[ "$(runuser -u postgres -- psql -XAt -v ON_ERROR_STOP=1 -c "SELECT rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls FROM pg_roles WHERE rolname='otkrytie'")" == f ]]
runuser -u otkrytie -- test ! -w /opt/otkrytie/current/node_modules
runuser -u otkrytie -- test ! -r /etc/otkrytie/tls.key
runuser -u otkrytie -- test ! -r /etc/otkrytie/initial-login.txt
runuser -u otkrytie -- test -w /var/lib/otkrytie/storage
[[ "$(ss -H -ltn 'sport = :13000' | awk '{print $4}')" == 127.0.0.1:13000 ]]
listeners="$(ss -H -ltn 'sport = :5432' | awk '{print $4}')"
[[ -n "$listeners" ]]
while IFS= read -r address; do
  [[ "$address" == 127.0.0.1:5432 || "$address" == '[::1]:5432' ]]
done <<< "$listeners"
host="$(detect_native_ipv4)"
check() {
  systemctl is-active --quiet otkrytie.service otkrytie-gateway.service
  systemctl is-enabled --quiet otkrytie.service
  systemctl is-enabled --quiet otkrytie-gateway.service
  python3 "$here/v2/api-readiness.py" --host "$host" --port 443 --ca /etc/otkrytie/tls.crt \
    --initial-login /etc/otkrytie/initial-login.txt
}
check
before="$(sha256sum /etc/otkrytie/runtime.env /etc/otkrytie/VERSION /etc/otkrytie/release.pub)"
systemctl restart otkrytie.service
systemctl restart otkrytie-gateway.service
check
[[ "$before" == "$(sha256sum /etc/otkrytie/runtime.env /etc/otkrytie/VERSION /etc/otkrytie/release.pub)" ]]
# Read-only repeat-install gate (full repeated signed install is a separate test).
source "$here/v2/install-preflight.sh"
if v2_check_clean_host >/dev/null 2>&1; then
  echo 'Existing installation incorrectly passed clean-host check' >&2
  exit 1
fi
echo 'Disposable Debian 13 LXC: version, ownership, loopback, HTTPS, ACL, restart and clean-host refusal passed'
