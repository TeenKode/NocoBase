#!/usr/bin/env bash
# Shared build/clean-install step. Never execute package lifecycle scripts as root.
set -euo pipefail
umask 077
[[ $# == 1 ]] || { echo 'Usage: install-locked-dependencies.sh NEW_APP_DIRECTORY' >&2; exit 2; }
[[ $EUID != 0 ]] || { echo 'Use a non-root build/application account' >&2; exit 1; }
source_dir="$(cd -- "$(dirname -- "$0")" && pwd -P)"
[[ -d "$1" && ! -L "$1" ]] || { echo 'Expected generated application directory' >&2; exit 1; }
cd -- "$1"
[[ ! -e node_modules && ! -L node_modules ]] || { echo 'Fresh application required (node_modules exists)' >&2; exit 1; }
node -e 'if (+process.versions.node.split(".")[0] !== 24) process.exit(1)'
[[ "$(yarn --version)" == 1.22.22 ]] || { echo 'Yarn 1.22.22 required' >&2; exit 1; }
python3 "$source_dir/prepare-locked-dependencies.py" --source "$source_dir/dependencies" --app "$PWD"
yarn install --production --frozen-lockfile --non-interactive --registry https://registry.npmjs.org
sha256sum -c "$source_dir/dependencies/SHA256SUMS"
version="$(cat "$source_dir/PLATFORM_VERSION")"
node -e 'for(const p of ["@nocobase/app","@nocobase/plugin-departments","@nocobase/plugin-acl","@nocobase/plugin-users"]){if(require(p+"/package.json").version !== process.argv[1]) throw Error(p+" version mismatch")}' "$version"
