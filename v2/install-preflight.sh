#!/usr/bin/env bash
# Read-only guards for a clean V2 install. Source from a root installer.
# No cleanup, package installation, database creation or service changes.
v2_fail() { printf '%s\n' "$*" >&2; return 1; }

v2_check_platform() {
  [[ $EUID == 0 ]] || { v2_fail 'Run as root'; return 1; }
  local ID='' VERSION_ID=''
  source /etc/os-release || return 1
  [[ $ID == debian && $VERSION_ID == 13 && $(uname -m) == x86_64 ]] ||
    { v2_fail 'Debian 13 amd64 required'; return 1; }
  [[ -d /run/systemd/system ]] || { v2_fail 'systemd required'; return 1; }
}

v2_check_paths() {
  local path
  for path in "$@"; do
    if [[ -e "$path" || -L "$path" ]]; then
      v2_fail "Existing installation or incomplete attempt: $path"; return 1
    fi
  done
}

v2_check_clean_host() {
  v2_check_paths /opt/otkrytie /opt/otkrytie-node /etc/otkrytie /var/lib/otkrytie \
    /var/lib/otkrytie-updates /etc/.otkrytie-tls-rollback \
    /etc/systemd/system/otkrytie.service /etc/systemd/system/otkrytie.service.d /run/otkrytie-start-permit.json \
    /etc/systemd/system/otkrytie-monitor.service \
    /etc/systemd/system/otkrytie-updater.socket /etc/systemd/system/otkrytie-updater@.service \
    /etc/systemd/system/otkrytie-gateway.service /etc/systemd/system/otkrytie-tls.socket \
    /etc/systemd/system/otkrytie-tls.service /etc/systemd/system/otkrytie-tls@.service \
    /etc/systemd/system/otkrytie-update-status.service /etc/systemd/system/otkrytie-update-status.socket \
    /run/otkrytie-update-status.sock /run/otkrytie-update-log.sock /run/otkrytie-update-log \
    /etc/systemd/system/otkrytie-update-log.service /etc/systemd/system/otkrytie-update-log.socket \
    /etc/systemd/system/otkrytie-update-broker.service /etc/systemd/system/otkrytie-update-broker.socket \
    /run/otkrytie-update-broker.sock /var/cache/otkrytie-update-preflight || return 1
  local name db result
  for name in otkrytie otkrytie-monitor; do
    for db in passwd group; do
      if getent "$db" "$name" >/dev/null; then
        v2_fail "Existing system identity: $db $name"; return 1
      else
        result=$?
        [[ $result == 2 ]] || { v2_fail 'Cannot verify system identities'; return 1; }
      fi
    done
  done
}

v2_check_ports() {
  local port listeners
  command -v ss >/dev/null || { v2_fail 'ss required'; return 1; }
  for port in "$@"; do
    [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] && (( port <= 65535 )) ||
      { v2_fail 'Invalid TCP port'; return 1; }
    listeners="$(ss -H -ltn "sport = :$port")" ||
      { v2_fail 'Cannot inspect TCP listeners'; return 1; }
    [[ -z "$listeners" ]] || { v2_fail "TCP port $port already occupied"; return 1; }
  done
}

# After PostgreSQL packages/startup, but BEFORE creating any app resources.
v2_check_database() {
  local version role db listener
  command -v pg_isready >/dev/null && command -v runuser >/dev/null ||
    { v2_fail 'PostgreSQL tooling required'; return 1; }
  pg_isready -h 127.0.0.1 -p 5432 >/dev/null ||
    { v2_fail 'Local PostgreSQL is not ready'; return 1; }
  version="$(runuser -u postgres -- psql -XAt -v ON_ERROR_STOP=1 -c 'SHOW server_version_num')" || return 1
  [[ $version =~ ^17[0-9]{4}$ ]] || { v2_fail 'PostgreSQL 17 required'; return 1; }
  role="$(runuser -u postgres -- psql -XAt -v ON_ERROR_STOP=1 -c "SELECT rolname FROM pg_roles WHERE rolname='otkrytie'")" || return 1
  [[ -z "$role" ]] || { v2_fail 'Existing application DB role'; return 1; }
  db="$(runuser -u postgres -- psql -XAt -v ON_ERROR_STOP=1 -c "SELECT datname FROM pg_database WHERE datname='otkrytie'")" || return 1
  [[ -z "$db" ]] || { v2_fail 'Existing application database'; return 1; }
  # Check the socket-connected server reports the expected local port.
  # The installer must also verify the TCP connection to this cluster.
  listener="$(runuser -u postgres -- psql -XAt -v ON_ERROR_STOP=1 -c 'SHOW port')" || return 1
  [[ $listener == 5432 ]] || { v2_fail 'Unexpected PostgreSQL port'; return 1; }
}
