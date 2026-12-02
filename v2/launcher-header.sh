#!/usr/bin/env bash
# Generated standalone launcher. Trust its digest independently BEFORE running.
# Only the ZIP data is untrusted; the launcher itself is executable code.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
unset PYTHONPATH PYTHONHOME BASH_ENV ENV
mode="$1"
[[ $# == 4 && ( "$mode" == --install || "$mode" == --verify-only ) ]] || {
  echo 'Usage: bash install-preview.sh --install|--verify-only ARTIFACT.zip VERSION TRUSTED_KEY_SHA256' >&2
  exit 2
}
artifact="$(realpath -e -- "$2")"
version="$3"
fingerprint="$4"
[[ -f "$artifact" && ! -L "$2" && "$version" =~ ^0\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$ && "$fingerprint" =~ ^[0-9a-f]{64}$ ]] || {
  echo 'Invalid artifact, version or independently trusted fingerprint' >&2
  exit 2
}
if [[ "$mode" == --install ]]; then
  [[ $EUID == 0 ]] || { echo 'Run on a clean Debian 13 LXC as root' >&2; exit 1; }
  base=/root
  [[ -d "$base" && ! -L "$base" && -O "$base" ]]
  permissions="$(stat -c '%a' "$base")"
  (( (8#$permissions & 022) == 0 ))
else
  base=/tmp
fi
stage="$(mktemp -d "$base/.otkrytie-launch.XXXXXXXX")"
trap 'rm -rf -- "$stage"' EXIT
# Embedded verifier and read-only preflight are written below by the builder.
