#!/usr/bin/env bash
# Build an unsigned CI-only acceptance candidate. Never publish as a release.
set -euo pipefail
umask 022
[[ $# == 1 && -d "$1" ]] || { echo 'Usage: build-preview-bundle.sh OUTPUT_DIRECTORY' >&2; exit 2; }
[[ $EUID != 0 ]] || { echo 'Build as non-root' >&2; exit 1; }
here="$(cd "$(dirname "$0")/.." && pwd -P)"
out="$(cd "$1" && pwd -P)"
version="$(cat "$here/VERSION")"
node_version="$(cat "$here/.node-version")"
[[ "$version" =~ ^0\.[0-9]+\.[0-9]+$ && "$(node --version)" == "v$node_version" && "$(yarn --version)" == 1.22.22 ]]
nodebin="$(readlink -f "$(command -v node)")"
nodehome="$(dirname "$(dirname "$nodebin")")"
global="$(npm root -g)"
stage="$(mktemp -d)"
trap 'rm -rf -- "$stage"' EXIT
bundle="$stage/bundle"
mkdir -p "$bundle/"{v2/dependencies,v2/deploy,scripts,deploy,runtime/bin,runtime/lib/node_modules}
install -m 0644 "$here/VERSION" "$here/.node-version" "$bundle/"
install -m 0644 "$here/v2/"{PLATFORM_VERSION,plugin-profile.json,bootstrap-app.py,configure-plugins.py,install-locked-dependencies.sh,prepare-locked-dependencies.py,check-dependency-metadata.py,install-preflight.sh,install-native-preview.sh,prepare-system.sh,validate-runtime.py,gateway.py,gateway_tls.py,initial_login.py,api-readiness.py,school-model.py,domain_period_inventory.py,school_period_migration.py,period_migration_admission.py,install-signed-preview.py,update-v2.py,gateway_tls_web.py,tls-web.html,tls-web.js,update_status.py,release_metadata.py,update_status_web.py,update-web.html,update-web.js,update-web.css,maintenance_gateway.py,update_operation.py,start_guard.py,start_guard_install.py,update_auth.py,update_log_access.py,update_log_web.py,web_update.py,update_broker.py,update_verify_web.py,INSTALLER.md} "$bundle/v2/"
install -m 0644 "$here/v2/dependencies/"{package.json,yarn.lock,SHA256SUMS,PROVENANCE.json} "$bundle/v2/dependencies/"
install -m 0644 "$here/v2/deploy/otkrytie.service" "$bundle/v2/deploy/"
install -m 0644 "$here/scripts/native-install-helpers.sh" "$bundle/scripts/"
install -m 0644 "$here/deploy/"{otkrytie-gateway.service,otkrytie-tls.service,otkrytie-tls.socket,otkrytie-update-status.service,otkrytie-update-status.socket,otkrytie-update-log.service,otkrytie-update-log.socket,otkrytie-update-broker.service,otkrytie-update-broker.socket,otkrytie-update-verify.service,otkrytie-update-verify.socket} "$bundle/deploy/"
install -m 0755 "$nodebin" "$bundle/runtime/bin/node"
install -m 0644 "$nodehome/LICENSE" "$bundle/runtime/LICENSE"
cp -a "$nodehome/lib/node_modules/npm" "$global/yarn" "$bundle/runtime/lib/node_modules/"
for license in LICENSE lib/node_modules/npm/LICENSE lib/node_modules/yarn/LICENSE; do
  [[ -s "$bundle/runtime/$license" && ! -L "$bundle/runtime/$license" ]]
done
ln -s ../lib/node_modules/npm/bin/npm-cli.js "$bundle/runtime/bin/npm"
ln -s ../lib/node_modules/npm/bin/npx-cli.js "$bundle/runtime/bin/npx"
ln -s ../lib/node_modules/yarn/bin/yarn.js "$bundle/runtime/bin/yarn"
ln -s ../lib/node_modules/yarn/bin/yarn.js "$bundle/runtime/bin/yarnpkg"
chmod -R go-w "$bundle"
python3 "$here/v2/validate-runtime.py" "$bundle/runtime" --version "$node_version"
(
  cd "$bundle"
  find . -type f -print0 | sort -z | xargs -0 sha256sum > "$stage/SHA256SUMS"
)
install -m 0644 "$stage/SHA256SUMS" "$bundle/SHA256SUMS"
(cd "$bundle" && sha256sum --strict -c SHA256SUMS >/dev/null)
name="otkrytie-$version-preview.tar.gz"
[[ ! -e "$out/$name" && ! -L "$out/$name" && ! -e "$out/SHA256SUMS" && ! -L "$out/SHA256SUMS" ]]
tar -czf "$stage/$name" -C "$bundle" .
mkdir "$stage/extracted"
tar -xzf "$stage/$name" --no-same-owner --no-same-permissions -C "$stage/extracted"
(cd "$stage/extracted" && sha256sum --strict -c SHA256SUMS >/dev/null)
python3 "$here/v2/validate-runtime.py" "$stage/extracted/runtime" --version "$node_version"
export PATH="$stage/extracted/runtime/bin:/usr/bin:/bin"
[[ "$(node --version)" == "v$node_version" && "$(yarn --version)" == 1.22.22 ]]
npm --version >/dev/null
npx --version >/dev/null
(set -o noclobber; cat "$stage/$name" > "$out/$name")
(cd "$out" && sha256sum "$name" > SHA256SUMS)
echo 'Unsigned acceptance bundle built and verified'
