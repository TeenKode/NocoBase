#!/usr/bin/env bash
# The caller supplies signed synthetic bundles with the same ephemeral test key.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted && $# == 4 ]]
past="$1"
candidate="$2"
fingerprint="$3"
version="$4"
instance=otkrytie-upgrade
cleanup() { sudo incus delete "$instance" -q --force >/dev/null 2>&1 || true; }
trap cleanup EXIT
sudo incus launch images:debian/13 "$instance" -q -c security.privileged=false -c security.nesting=true
inside() { sudo incus exec "$instance" -T -- "$@"; }
inside timeout 90 bash -ec '
  until systemctl show -p SystemState --value >/dev/null 2>&1; do sleep 1; done
  state="$(systemctl is-system-running --wait || true)"
  [[ "$state" == running || "$state" == degraded ]]
  until ip -4 route show default | grep -q .; do sleep 1; done
'
sudo incus file push -q --uid=0 --gid=0 --mode=0600 \
  "$past/otkrytie-0.0.5-signed.zip" "$candidate/otkrytie-$version-signed.zip" \
  "$candidate/otkrytie-$version-install.sh" "$instance/root/"
inside bash "/root/otkrytie-$version-install.sh" --install /root/otkrytie-0.0.5-signed.zip 0.0.5 "$fingerprint"
inside install -d -m 0700 /root/otkrytie-backup
inside bash -ec '
  runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -d otkrytie \
    -c "CREATE TABLE ci_upgrade_probe (value text PRIMARY KEY); ALTER TABLE ci_upgrade_probe OWNER TO otkrytie; INSERT INTO ci_upgrade_probe VALUES (\$\$retained\$\$)"
  printf "%s\n" "synthetic attachment" > /var/lib/otkrytie/storage/ci-probe.txt
  cp -p /etc/otkrytie/initial-login.txt /root/initial-original.txt
  printf "%s\n" "Username: nocobase" "Password: wrong-password-for-acceptance" > /etc/otkrytie/initial-login.txt
'
invoke_update() {
  inside bash "/root/otkrytie-$version-install.sh" --update "/root/otkrytie-$version-signed.zip" "$version" "$fingerprint" \
    --backup-dir /root/otkrytie-backup
}
check_data() {
  inside runuser -u postgres -- psql -XAt -v ON_ERROR_STOP=1 -d otkrytie -c 'SELECT value FROM ci_upgrade_probe' | grep -Fx retained
  inside cat /var/lib/otkrytie/storage/ci-probe.txt | grep -Fx 'synthetic attachment'
}
sudo incus snapshot create "$instance" rollback-fixture
if invoke_update; then
  echo 'Update unexpectedly accepted invalid maintenance credentials' >&2
  exit 1
fi
inside cat /etc/otkrytie/VERSION | grep -Fx 0.0.5
inside grep -F '"event": "rolled_back"' /var/lib/otkrytie-updates/history.jsonl
check_data
# Restore only the disposable CI fixture, dropping all test artifacts of the failed attempt.
sudo incus snapshot restore "$instance" rollback-fixture
inside timeout 90 bash -c 'until systemctl is-active --quiet otkrytie-gateway.service; do sleep 1; done'
inside cp -p /root/initial-original.txt /etc/otkrytie/initial-login.txt
invoke_update
inside cat /etc/otkrytie/VERSION | grep -Fx "$version"
inside grep -F '"event": "updated"' /var/lib/otkrytie-updates/history.jsonl
check_data
inside systemctl is-active otkrytie-tls.socket
echo 'Signed update preserved PostgreSQL data and files; failed update restored both'
