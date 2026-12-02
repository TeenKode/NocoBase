#!/usr/bin/env bash
# Assemble the small standalone launcher from reviewed source; no downloads.
set -euo pipefail
umask 022
[[ $# == 1 && ! -e "$1" && ! -L "$1" ]]
here="$(cd "$(dirname "$0")" && pwd -P)"
out="$1"
for source in install-signed-preview.py install-preflight.sh; do
  if grep -Fxq OTKRYTIE_EMBEDDED_SOURCE "$here/$source"; then exit 1; fi
done
(
  set -o noclobber
  {
    cat "$here/launcher-header.sh"
        printf '%s\n' 'cat > "$stage/verifier.py" <<'"'"'OTKRYTIE_EMBEDDED_SOURCE'"'"''
    cat "$here/install-signed-preview.py"
    printf '\nOTKRYTIE_EMBEDDED_SOURCE\n'
        printf '%s\n' 'cat > "$stage/preflight.sh" <<'"'"'OTKRYTIE_EMBEDDED_SOURCE'"'"''
    cat "$here/install-preflight.sh"
    printf '\nOTKRYTIE_EMBEDDED_SOURCE\n'
    cat "$here/launcher-footer.sh"
  } > "$out"
)
bash -n "$out"
sha256sum "$out"
