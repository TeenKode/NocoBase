#!/usr/bin/env bash
# Developer acceptance candidate: execute ONLY from a verified local root-owned tree.
# OS prerequisites and Node/Yarn must already be installed. No V3 upgrade or cleanup.
set -euo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
[[ $# == 1 && $1 == --preview-local ]] || { echo 'Usage: install-native-preview.sh --preview-local' >&2; exit 2; }
[[ $EUID == 0 ]] || { echo 'Run as root' >&2; exit 1; }
here="$(cd "$(dirname "$0")/.." && pwd -P)"
# Don't execute installer source that can be changed by an unprivileged user.
python3 - "$here" <<'PY'
import os, stat, sys
from pathlib import Path
root = Path(sys.argv[1])
for path in (root, *root.parents):
    s = path.lstat()
    if s.st_uid or s.st_mode & 0o022 or not stat.S_ISDIR(s.st_mode):
        raise SystemExit("Installer source must have protected root-owned ancestors")
for folder in (root / "v2", root / "scripts", root / "deploy"):
    for path in (folder, *folder.rglob("*")):
        s = path.lstat()
        if s.st_uid or s.st_mode & 0o022 or not (stat.S_ISDIR(s.st_mode) or stat.S_ISREG(s.st_mode)):
            raise SystemExit("Unprotected installer source")
PY
source "$here/v2/install-preflight.sh"
source "$here/scripts/native-install-helpers.sh"
v2_check_platform
exec 9>/run/lock/otkrytie-install.lock
flock -n 9
v2_check_clean_host
for cmd in node npm npx yarn python3 psql createdb pg_isready openssl curl runuser systemctl ss ip nginx; do
  command -v "$cmd" >/dev/null || { echo "Missing prerequisite: $cmd" >&2; exit 1; }
done
node -e 'if (+process.versions.node.split(".")[0] !== 24) process.exit(1)'
[[ "$(yarn --version)" == 1.22.22 ]] || exit 1
nodebin="$(readlink -f "$(command -v node)")"
[[ "$nodebin" == /usr/bin/* || "$nodebin" == /usr/local/bin/* ]] || { echo 'Install Node system-wide first' >&2; exit 1; }
v2_check_ports 443 13000 13001
v2_check_database
# Do not change global PostgreSQL settings or accept a network-exposed cluster.
listeners="$(ss -H -ltn 'sport = :5432' | awk '{print $4}')"
[[ -n "$listeners" ]]
while IFS= read -r address; do
  [[ "$address" == 127.0.0.1:5432 || "$address" == '[::1]:5432' ]] || { echo 'PostgreSQL must listen on loopback only' >&2; exit 1; }
done <<< "$listeners"
public_ip="$(detect_native_ipv4)"
[[ "$public_ip" != 127.0.0.1 ]] || { echo 'No LAN IPv4 detected' >&2; exit 1; }
# The original installed app version remains V3; never label this candidate as a release.
# Use a dedicated preview staging path; final versioned release packing is still required.
app_root=/opt/otkrytie/releases/v2-preview
app="$app_root/app"
started=0
gateway_started=0
success=0
cleanup() {
  local rc=$?
  if (( success == 0 )); then
    if (( gateway_started == 1 )); then systemctl disable --now otkrytie-gateway.service >/dev/null 2>&1 || true; fi
    if (( started == 1 )); then systemctl disable --now otkrytie.service >/dev/null 2>&1 || true; fi
    echo 'Preview install incomplete; created state retained. Do not retry on this host without review.' >&2
  fi
  return "$rc"
}
trap cleanup EXIT
dbpass="$(openssl rand -hex 32)"
admin="$(openssl rand -hex 24)"
useradd --system --user-group --home-dir /var/lib/otkrytie --shell /usr/sbin/nologin otkrytie
install -d -m 0755 /opt/otkrytie/releases
install -d -m 0750 -o otkrytie -g otkrytie "$app_root" /var/lib/otkrytie
install -d -m 0700 /etc/otkrytie
# Only curated source files, no secrets, symlinks or arbitrary repository files.
install -d -m 0755 /opt/otkrytie/bootstrap /opt/otkrytie/bootstrap/dependencies
install -m 0644 "$here/v2/"{PLATFORM_VERSION,plugin-profile.json,bootstrap-app.py,configure-plugins.py,install-locked-dependencies.sh,prepare-locked-dependencies.py,check-dependency-metadata.py} /opt/otkrytie/bootstrap/
install -m 0644 "$here/v2/dependencies/"{package.json,yarn.lock,SHA256SUMS} /opt/otkrytie/bootstrap/dependencies/
# Deliver initial login in a root-only file, never stdout or command arguments.
printf 'Username: nocobase\nPassword: %s\n' "$admin" > /etc/otkrytie/initial-login.txt
printf "CREATE ROLE otkrytie LOGIN PASSWORD '%s' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;\n" "$dbpass" | runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 >/dev/null
create_native_database otkrytie otkrytie
export DB_PASSWORD="$dbpass" INIT_ROOT_PASSWORD="$admin"
runuser -u otkrytie --preserve-environment -- env HOME=/var/lib/otkrytie USER=otkrytie LOGNAME=otkrytie python3 /opt/otkrytie/bootstrap/bootstrap-app.py \
  --app "$app" --runtime /var/lib/otkrytie/runtime.env --storage /var/lib/otkrytie/storage \
  --database otkrytie --db-user otkrytie --port 13000
unset DB_PASSWORD INIT_ROOT_PASSWORD dbpass admin
# Freeze the release only after native CLI initialization.
generated=(tsconfig.paths.json node_modules/@nocobase/app/dist/client/index.html node_modules/@nocobase/app/dist/client/index.html.tpl)
for path in "${generated[@]}"; do
  [[ -f "$app/$path" && ! -L "$app/$path" ]]
done
chown -hR root:root "$app_root"
chmod -R a+rX,go-w "$app_root"
for path in "${generated[@]}"; do
  chown otkrytie:otkrytie "$app/$path"
  chmod 0644 "$app/$path"
done
install -m 0640 -o root -g otkrytie /var/lib/otkrytie/runtime.env /etc/otkrytie/runtime.env
rm -- /var/lib/otkrytie/runtime.env
chown root:otkrytie /etc/otkrytie
chmod 0750 /etc/otkrytie
ln -s "$app" /opt/otkrytie/current
# Use the existing service contract; only substitute the verified system Node path.
sed -e "s|/opt/otkrytie-node/bin/node|$nodebin|" \
    -e 's|PATH=/opt/otkrytie-node/bin:/usr/bin:/bin|PATH=/usr/local/bin:/usr/bin:/bin|' \
    "$here/v2/deploy/otkrytie.service" > /etc/systemd/system/otkrytie.service
chmod 0644 /etc/systemd/system/otkrytie.service
install -m 0644 "$here/deploy/otkrytie-gateway.service" /etc/systemd/system/
systemctl daemon-reload
started=1
systemctl enable --now otkrytie.service
ready=0
for attempt in $(seq 1 120); do
  if systemctl is-active --quiet otkrytie.service && curl --noproxy '*' -fsS --max-time 5 http://127.0.0.1:13000/ >/dev/null; then ready=1; break; fi
  sleep 2
done
[[ "$ready" == 1 ]]
[[ "$(ss -H -ltn 'sport = :13000' | awk '{print $4}')" == 127.0.0.1:13000 ]]
python3 "$here/v2/gateway.py" --host "$public_ip"
gateway_started=1
systemctl enable --now otkrytie-gateway.service
curl --noproxy '*' --cacert /etc/otkrytie/tls.crt --retry 5 --retry-connrefused --retry-delay 1 --max-time 10 -fsS "https://$public_ip/" >/dev/null
success=1
printf 'Preview: https://%s/\nInitial login (root only): /etc/otkrytie/initial-login.txt\nTrust /etc/otkrytie/tls.crt; rotate the initial password. Test LAN only, synthetic data only.\n' "$public_ip"
