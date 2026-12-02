#!/usr/bin/env bash
# Shared by the native installer and its regression tests.
create_native_database() {
  # Never inherit SQL_ASCII from a minimal Debian installation's template1.
  runuser -u postgres -- createdb --template=template0 --encoding=UTF8 --locale=C.UTF-8 --owner="$1" -- "$2"
}

run_native_cli() {
  local nodebin="$1"
  shift
  # Retain database/config variables, but never root's home or XDG paths.
  runuser -u otkrytie --preserve-environment -- env \
    LANG=C.UTF-8 LC_ALL=C.UTF-8 PGCLIENTENCODING=UTF8 \
    HOME=/var/lib/otkrytie USER=otkrytie LOGNAME=otkrytie \
    XDG_DATA_HOME=/var/lib/otkrytie/.local/share \
    XDG_CONFIG_HOME=/var/lib/otkrytie/.config \
    XDG_CACHE_HOME=/var/lib/otkrytie/.cache \
    XDG_STATE_HOME=/var/lib/otkrytie/.local/state \
    "$nodebin" dist/cli/index.js "$@"
}

detect_native_ipv4() {
  local address
  # Prefer the source address of the default route (no packets are sent).
  address="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="src") {print $(i+1); exit}}' || true)"
  if [[ -z $address ]]; then
    address="$(ip -o -4 addr show scope global | awk 'NR==1 {split($4,a,"/"); print a[1]}')"
  fi
  # An isolated acceptance container may have only loopback.
  printf '%s\n' "${address:-127.0.0.1}"
}

valid_preview_admin_password() {
  [[ ${#1} -ge 8 ]]
}
