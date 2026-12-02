if [[ "$mode" == --install ]]; then
  source "$stage/preflight.sh"
  v2_check_platform
  exec 8>/run/lock/otkrytie-launch.lock
  flock -n 8
  v2_check_clean_host
  if command -v ss >/dev/null; then v2_check_ports 443 13000 13001; fi
  # Only minimal verifier prerequisites are installed before signature verification.
  # The archive cannot choose packages or run any code before verification.
  missing=()
  for package in python3 openssl ca-certificates; do
    status="$(dpkg-query -W -f='${db:Status-Status}' "$package" 2>/dev/null || true)"
    [[ "$status" == installed ]] || missing+=("$package")
  done
  if (( ${#missing[@]} )); then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    apt-get install -y --no-install-recommends "${missing[@]}"
  fi
  /usr/bin/python3 -I "$stage/verifier.py" --artifact-zip "$artifact" --version "$version" --fingerprint "$fingerprint" --install
else
  /usr/bin/python3 -I "$stage/verifier.py" --artifact-zip "$artifact" --version "$version" --fingerprint "$fingerprint"
fi
