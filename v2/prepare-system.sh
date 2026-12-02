#!/usr/bin/env bash
# Source under the installer lock after clean-host and bundle checks.
# Only Debian's configured signed APT repositories; no remote setup scripts.
v2_install_os_packages() {
  local pkg state
  local -a missing=()
  local nginx_present=0
  if systemctl is-active --quiet nginx.service || systemctl is-enabled --quiet nginx.service; then
    v2_fail 'Existing active/enabled nginx; dedicated clean LXC required'; return 1
  fi
  if [[ "$(dpkg-query -W -f='${db:Status-Status}' nginx 2>/dev/null || true)" == installed ]]; then
    nginx_present=1
  fi
  if command -v ss >/dev/null; then
    v2_check_ports 443 13000 13001 || return 1
    if (( nginx_present == 0 )); then v2_check_ports 80 || return 1; fi
  fi
  for pkg in postgresql-17 postgresql-client-17 python3 openssl curl iproute2 util-linux ca-certificates libstdc++6 libatomic1 nginx; do
    state="$(dpkg-query -W -f='${db:Status-Status}' "$pkg" 2>/dev/null || true)"
    if [[ "$state" != installed ]]; then missing+=("$pkg"); fi
  done
  if (( ${#missing[@]} )); then
    printf 'Installing Debian prerequisites: %s\n' "${missing[*]}"
    LC_ALL=C.UTF-8 LANG=C.UTF-8 DEBIAN_FRONTEND=noninteractive apt-get update || return 1
    LC_ALL=C.UTF-8 LANG=C.UTF-8 DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${missing[@]}" || return 1
  fi
  # Disable only the default nginx instance newly installed by this operation.
  if (( nginx_present == 0 )); then systemctl disable --now nginx.service || return 1; fi
  systemctl enable --now postgresql.service || return 1
}
v2_install_bundled_runtime() {
  local root="$1" version="$2"
  v2_check_paths /opt/otkrytie-node || return 1
  python3 "$here/v2/validate-runtime.py" "$root" --version "$version" --root-owned || return 1
  install -d -m 0755 /opt/otkrytie-node || return 1
  cp -a "$root/." /opt/otkrytie-node/ || return 1
  python3 "$here/v2/validate-runtime.py" /opt/otkrytie-node --version "$version" --root-owned || return 1
  export PATH=/opt/otkrytie-node/bin:/usr/sbin:/usr/bin:/sbin:/bin
  [[ "$(node --version)" == "v$version" && "$(yarn --version)" == 1.22.22 ]] || return 1
}
