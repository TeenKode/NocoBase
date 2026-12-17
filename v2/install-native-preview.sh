#!/usr/bin/env bash
# Developer acceptance candidate: execute ONLY from a verified local root-owned tree.
# Requires a verified local bundle (including runtime). No V3 upgrade or cleanup.
set -euo pipefail
set +x
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
[[ $# == 1 && $1 == --preview-local ]] || { echo 'Usage: install-native-preview.sh --preview-local' >&2; exit 2; }
[[ $EUID == 0 ]] || { echo 'Run as root' >&2; exit 1; }
here="$(cd "$(dirname "$0")/.." && pwd -P)"
# Validate local source before executing any helpers. This works without Python
# on a minimal Debian system. The outer archive must already be trusted.
for dir in "$here" /; do
  while :; do
    [[ -d "$dir" && ! -L "$dir" && -O "$dir" ]] || exit 1
    mode="$(stat -c '%a' "$dir")"
    (( (8#$mode & 022) == 0 )) || { echo 'Unprotected source ancestor' >&2; exit 1; }
    [[ "$dir" == / ]] && break
    dir="$(dirname "$dir")"
  done
done
for folder in v2 scripts deploy; do
  [[ -d "$here/$folder" && ! -L "$here/$folder" ]]
  unsafe="$(find "$here/$folder" \( ! -uid 0 -o -perm /022 -o \( ! -type d ! -type f \) \) -print -quit)"
  [[ -z "$unsafe" ]] || { echo 'Unprotected installer source' >&2; exit 1; }
done
for file in VERSION .node-version SHA256SUMS; do
  [[ -f "$here/$file" && ! -L "$here/$file" && -O "$here/$file" ]]
  mode="$(stat -c '%a' "$here/$file")"
  (( (8#$mode & 022) == 0 ))
done
(cd "$here" && sha256sum --strict -c SHA256SUMS >/dev/null)
source "$here/v2/install-preflight.sh"
v2_check_inert_inventory "$here"
source "$here/scripts/native-install-helpers.sh"
source "$here/v2/prepare-system.sh"
v2_check_platform
exec 9>/run/lock/otkrytie-install.lock
flock -n 9
v2_check_clean_host
v2_check_inert_conflicts
credentials="$(python3 "$here/v2/initial_login.py")"
admin_user="${credentials%%$'\n'*}"
admin="${credentials#*$'\n'}"
unset credentials
v2_install_os_packages
v2_check_ports 443 13000 13001
v2_check_database
node_version="$(cat "$here/.node-version")"
v2_install_bundled_runtime "$here/runtime" "$node_version"
for cmd in node npm npx yarn python3 psql createdb pg_isready openssl curl runuser systemctl ss ip nginx; do
  command -v "$cmd" >/dev/null || { echo "Missing prerequisite: $cmd" >&2; exit 1; }
done
[[ "$(node --version)" == "v$node_version" && "$(yarn --version)" == 1.22.22 ]]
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
version="$(cat "$here/VERSION")"
[[ "$version" =~ ^0\.[0-9]+\.[0-9]+$ ]]
app_root="/opt/otkrytie/releases/$version"
app="$app_root/app"
started=0
gateway_started=0
tls_started=0
updates_started=0
log_started=0
success=0
cleanup() {
  local rc=$?
  if (( success == 0 )); then
    if (( log_started == 1 )); then
      systemctl disable --now otkrytie-update-log.socket >/dev/null 2>&1 || true
      systemctl stop otkrytie-update-log.service >/dev/null 2>&1 || true
    fi
    if (( updates_started == 1 )); then
      systemctl disable --now otkrytie-update-status.socket >/dev/null 2>&1 || true
      systemctl stop otkrytie-update-status.service >/dev/null 2>&1 || true
    fi
    if (( tls_started == 1 )); then
      systemctl disable --now otkrytie-tls.socket >/dev/null 2>&1 || true
      systemctl stop otkrytie-tls.service >/dev/null 2>&1 || true
    fi
    if (( gateway_started == 1 )); then systemctl disable --now otkrytie-gateway.service >/dev/null 2>&1 || true; fi
    if (( started == 1 )); then systemctl disable --now otkrytie.service >/dev/null 2>&1 || true; fi
    echo 'Preview install incomplete; created state retained. Do not retry on this host without review.' >&2
  fi
  return "$rc"
}
trap cleanup EXIT
dbpass="$(openssl rand -hex 32)"
useradd --system --user-group --home-dir /var/lib/otkrytie --shell /usr/sbin/nologin otkrytie
install -d -m 0755 /opt/otkrytie/releases
install -d -m 0750 -o otkrytie -g otkrytie "$app_root" /var/lib/otkrytie
install -d -m 0700 /etc/otkrytie
# Only curated source files, no secrets, symlinks or arbitrary repository files.
install -d -m 0755 /opt/otkrytie/bootstrap /opt/otkrytie/bootstrap/dependencies
install -m 0644 "$here/v2/"{PLATFORM_VERSION,plugin-profile.json,bootstrap-app.py,configure-plugins.py,install-locked-dependencies.sh,prepare-locked-dependencies.py,check-dependency-metadata.py,gateway.py,gateway_tls.py,initial_login.py,api-readiness.py,school-model.py,domain_period_inventory.py,school_period_migration.py,period_migration_admission.py,install-signed-preview.py,update-v2.py,gateway_tls_web.py,tls-web.html,tls-web.js,update_status.py,release_metadata.py,update_status_web.py,update-web.html,update-web.js,update-web.css,maintenance_gateway.py,update_operation.py,start_guard.py,start_guard_install.py,update_auth.py,update_log_access.py,update_log_web.py,web_update.py} /opt/otkrytie/bootstrap/
# Copy verified files as inert data, without installing systemd units.
v2_stage_inert_inventory "$here" /opt/otkrytie/bootstrap
install -d -m 0755 "$app_root/bootstrap"
cp -a /opt/otkrytie/bootstrap/. "$app_root/bootstrap/"
install -m 0644 "$here/v2/dependencies/"{package.json,yarn.lock,SHA256SUMS} /opt/otkrytie/bootstrap/dependencies/
install -m 0644 "$here/v2/dependencies/SHA256SUMS" "$app_root/bootstrap/dependencies/"
# Deliver initial login in a root-only file, never stdout or command arguments.
printf 'Username: %s\nPassword: %s\n' "$admin_user" "$admin" > /etc/otkrytie/initial-login.txt
printf "CREATE ROLE otkrytie LOGIN PASSWORD '%s' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;\n" "$dbpass" | runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 >/dev/null
create_native_database otkrytie otkrytie
export DB_PASSWORD="$dbpass" INIT_ROOT_USERNAME="$admin_user" INIT_ROOT_PASSWORD="$admin"
runuser -u otkrytie --preserve-environment -- env HOME=/var/lib/otkrytie USER=otkrytie LOGNAME=otkrytie python3 /opt/otkrytie/bootstrap/bootstrap-app.py \
  --app "$app" --runtime /var/lib/otkrytie/runtime.env --storage /var/lib/otkrytie/storage \
  --database otkrytie --db-user otkrytie --port 13000
unset DB_PASSWORD INIT_ROOT_USERNAME INIT_ROOT_PASSWORD dbpass admin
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
install -m 0644 "$here/v2/deploy/otkrytie.service" /etc/systemd/system/otkrytie.service
install -m 0644 "$here/deploy/"{otkrytie-gateway.service,otkrytie-tls.service,otkrytie-tls.socket,otkrytie-update-status.service,otkrytie-update-status.socket,otkrytie-update-log.service,otkrytie-update-log.socket} /etc/systemd/system/
# Install the stable root-only guard before the first application start.
python3 - "$here/v2" <<'PYTHON_START_GUARD'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import start_guard_install
source = Path(sys.argv[1])
start_guard_install.stage(source)
start_guard_install.install_dropin()
PYTHON_START_GUARD
systemctl daemon-reload
condition="$(systemctl show --property=ExecConditionEx --value otkrytie.service)"
python3 - "$here/v2" "$condition" <<'PYTHON_VERIFY_GUARD'
import sys
sys.path.insert(0, sys.argv[1])
import start_guard_install
start_guard_install.verify_effective_condition(sys.argv[2])
PYTHON_VERIFY_GUARD
started=1
systemctl enable --now otkrytie.service
ready=0
for attempt in $(seq 1 120); do
  if systemctl is-active --quiet otkrytie.service && curl --noproxy '*' -fsS --max-time 5 http://127.0.0.1:13000/ >/dev/null; then ready=1; break; fi
  sleep 2
done
[[ "$ready" == 1 ]]
python3 "$here/v2/api-readiness.py" --port 13000
[[ "$(ss -H -ltn 'sport = :13000' | awk '{print $4}')" == 127.0.0.1:13000 ]]
# Create the native school schema over loopback before exposing any gateway.
printf 'Настраиваем школьные реестры локально…\n'
python3 "$here/v2/school-model.py" --host 127.0.0.1 --port 13000 --local-http \
  --initial-login /etc/otkrytie/initial-login.txt
systemctl stop otkrytie.service
python3 - "$here/v2" <<'PYTHON_PERIOD_ADMISSION'
import sys
sys.path.insert(0, sys.argv[1])
from period_migration_admission import execute
execute()
PYTHON_PERIOD_ADMISSION
systemctl start otkrytie.service
ready=0
for attempt in $(seq 1 120); do
  if systemctl is-active --quiet otkrytie.service && curl --noproxy '*' -fsS --max-time 5 http://127.0.0.1:13000/ >/dev/null; then ready=1; break; fi
  sleep 2
done
[[ "$ready" == 1 ]]
python3 "$here/v2/api-readiness.py" --port 13000
[[ "$(ss -H -ltn 'sport = :13000' | awk '{print $4}')" == 127.0.0.1:13000 ]]
python3 "$here/v2/gateway.py" --host "$public_ip" --tls-web --updates-web --log-web
tls_started=1
systemctl enable --now otkrytie-tls.socket
updates_started=1
systemctl enable --now otkrytie-update-status.socket
log_started=1
systemctl enable --now otkrytie-update-log.socket
gateway_started=1
systemctl enable --now otkrytie-gateway.service
curl --noproxy '*' --cacert /etc/otkrytie/tls.crt --retry 5 --retry-connrefused --retry-delay 1 --max-time 10 -fsS "https://$public_ip/" >/dev/null
python3 "$here/v2/api-readiness.py" --host "$public_ip" --port 443 --ca /etc/otkrytie/tls.crt --initial-login /etc/otkrytie/initial-login.txt
printf '%s\n' "$version" > /etc/otkrytie/VERSION
chmod 0644 /etc/otkrytie/VERSION
# Verify the actual dedicated socket, not a fallback NocoBase HTML page.
python3 - "$here/v2" "$public_ip" <<'PYTHON_STATUS'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from gateway_tls import leaf_der, wait_for_gateway
certificate = leaf_der(Path("/etc/otkrytie/tls.crt").read_bytes())
wait_for_gateway(sys.argv[2], 443, certificate, None, path="/_otkrytie/updates",
                 header=("X-Otkrytie-Updates", "1"))
# GET is intentionally not a journal read, but proves the exact service.
wait_for_gateway(sys.argv[2], 443, certificate, None, path="/_otkrytie/updates/log",
                 header=("X-Otkrytie-Updates", "1"), expected_status=405)
PYTHON_STATUS
success=1
printf '\nNocoBase «Открытие» %s установлен.\n' "$version"
printf 'Вход в систему: https://%s/\nЛогин администратора: %s\n' "$public_ip" "$admin_user"
printf 'Данные для первого входа: sudo cat /etc/otkrytie/initial-login.txt\n'
printf 'Сертификат для доверия в браузере: /etc/otkrytie/tls.crt\n'
printf 'Веб-загрузка сертификата: https://%s/_otkrytie/tls\n' "$public_ip"
printf 'Панель диагностики обновлений: https://%s/_otkrytie/updates\n' "$public_ip"
printf 'Состояние служб: systemctl status otkrytie otkrytie-gateway postgresql\n'
