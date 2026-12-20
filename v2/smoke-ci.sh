#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]] || { echo 'Disposable GitHub runner only' >&2; exit 1; }
cd "$(dirname "$0")"
source_dir=$PWD
version=$(cat PLATFORM_VERSION)
[[ "$version" =~ ^2\.[0-9]+\.[0-9]+$ ]]
work=$(sudo mktemp -d /opt/otkrytie-v2-ci.XXXXXX)
sudo chown "$(id -u):$(id -g)" "$work"
pid=''
unit=''
gateway_unit=''
verify_gateway_unit=''
broker_fixture_unit=''
status_fixture=0
start_guard_fixture=0
cleanup() {
  if [[ -n "$broker_fixture_unit" ]]; then sudo systemctl stop "$broker_fixture_unit" 2>/dev/null || true; fi
  if [[ -n "$pid" ]]; then kill -- "-$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
  if [[ -n "$gateway_unit" ]]; then sudo systemctl stop "$gateway_unit" 2>/dev/null || true; fi
  if [[ -n "$verify_gateway_unit" ]]; then sudo systemctl stop "$verify_gateway_unit" 2>/dev/null || true; fi
  if (( start_guard_fixture == 1 )); then
    sudo systemctl stop otkrytie-ci-start-guard.service 2>/dev/null || true
    sudo rm -f -- /etc/systemd/system/otkrytie-ci-start-guard.service /run/otkrytie-start-permit.json
    sudo rm -rf -- /etc/systemd/system/otkrytie-ci-start-guard.service.d
    sudo systemctl daemon-reload
  fi
  if (( status_fixture == 1 )); then
    sudo systemctl stop otkrytie-update-verify.socket otkrytie-update-verify.service 2>/dev/null || true
    sudo systemctl stop otkrytie-update-log.socket otkrytie-update-log.service 2>/dev/null || true
    sudo systemctl stop otkrytie-update-broker.socket otkrytie-update-broker.service 2>/dev/null || true
    sudo systemctl stop otkrytie-update-status.socket otkrytie-update-status.service 2>/dev/null || true
    sudo rm -f -- /etc/systemd/system/otkrytie-update-{status,broker,log,verify}.{socket,service}
    sudo rm -rf -- /var/cache/otkrytie-update-preflight /run/otkrytie-update-log /var/lib/otkrytie-updates
    sudo systemctl daemon-reload
    # These fixed paths were checked absent on this disposable runner.
    sudo rm -rf -- /opt/otkrytie /etc/otkrytie /var/lib/otkrytie
  fi
  if [[ -n "$unit" ]]; then sudo systemctl stop "$unit" 2>/dev/null || true; fi
  # Only this freshly created disposable CI directory, never an install path.
  if [[ -e "$work/.retain-private-pre-xlsx" || -L "$work/.retain-private-pre-xlsx" ]]; then
    echo 'Private workbook runtime retained after uncertain shutdown; no force' >&2
    return 1
  fi
  [[ "$work" == /opt/otkrytie-v2-ci.* ]] && sudo rm -rf -- "$work"
}
trap cleanup EXIT
db_password=$(openssl rand -hex 24)
root_username=School_ci
root_password="Тест #= $(openssl rand -hex 24)"
echo "::add-mask::$db_password"
echo "::add-mask::$root_password"
sudo -u postgres psql -X -v ON_ERROR_STOP=1 -c "CREATE ROLE otkrytie_v2_ci LOGIN PASSWORD '$db_password' NOSUPERUSER NOCREATEDB NOCREATEROLE;"
sudo -u postgres createdb -T template0 -E UTF8 -O otkrytie_v2_ci otkrytie_v2_ci
sudo -u postgres psql -XAt -v ON_ERROR_STOP=1 -d otkrytie_v2_ci -c 'SHOW server_encoding' | grep -Fx UTF8
export DB_PASSWORD="$db_password" INIT_ROOT_USERNAME="$root_username" INIT_ROOT_PASSWORD="$root_password"
export APP_ENV_PATH="$work/runtime.env" STORAGE_PATH="$work/storage"
python3 "$source_dir/bootstrap-app.py" --app "$work/app" --runtime "$APP_ENV_PATH" \
  --storage "$STORAGE_PATH" --database otkrytie_v2_ci --db-user otkrytie_v2_ci --port 13000
cd "$work/app"
test ! -e .env
# Read actual pinned dependencies after bootstrap/profile initialization, but
# before the first long-lived native listener. No private SBOM is uploaded.
python3 -B "$source_dir/installed_npm_inventory_ci.py" "$work"
if grep -q '^INIT_ROOT_PASSWORD=' "$APP_ENV_PATH"; then
  echo 'Bootstrap secret remained in runtime' >&2
  exit 1
fi
sudo -u postgres psql -XAt -v ON_ERROR_STOP=1 -d otkrytie_v2_ci -c "SELECT to_regclass('public.departments') IS NOT NULL" | grep -Fx t
start_server() {
  env -u INIT_ROOT_PASSWORD -u DB_PASSWORD setsid yarn start --launch-mode node >"$work/server.log" 2>&1 &
  pid=$!
  for attempt in $(seq 1 120); do
    if curl --noproxy '*' -fsS --max-time 5 http://127.0.0.1:13000/ -o "$work/index.html"; then
      test -s "$work/index.html"
      kill -0 "$pid"
      local listeners
      listeners="$(ss -H -ltn 'sport = :13000' | awk '{print $4}')"
      [[ "$listeners" == '127.0.0.1:13000' ]] || { echo 'Unexpected V2 listener' >&2; return 1; }
      python3 "$source_dir/api-readiness.py" --port 13000
      return 0
    fi
    kill -0 "$pid" || { echo 'Server exited before readiness' >&2; return 1; }
    sleep 2
  done
  echo 'Server readiness timeout' >&2
  return 1
}
start_server
echo 'V2 native startup and loopback listener passed'
python3 "$source_dir/test-native-api.py"
# CF-02: use the real Community Backup Manager API, not a replacement backup
# implementation. All data and credentials below belong to this disposable
# fixture. No dump, token, archive or raw CLI error is exported to CI artifacts.
python3 - "$source_dir/test-native-api.py" "$work" <<'PYTHON_CORE_BACKUP'
import json
import os
import pathlib
import re
import runpy
import subprocess
import sys
import time
import urllib.parse
import urllib.request
import zipfile

sys.path.insert(0, str(pathlib.Path(sys.argv[1]).resolve().parent))
import backup_attachment_ci
import backup_failures_ci
import backup_modes_ci
import native_restore_ci

api = runpy.run_path(sys.argv[1])
call, opener = api["call"], api["opener"]
assert api["BASE"] == "http://127.0.0.1:13000/api/"
work = pathlib.Path(sys.argv[2]).resolve()
assert work.parent == pathlib.Path("/opt") and work.name.startswith("otkrytie-v2-ci.")
assert os.geteuid() != 0
token = call("auth:signIn", values={"account": os.environ["INIT_ROOT_USERNAME"],
                                    "password": os.environ["INIT_ROOT_PASSWORD"]})["token"]
attachment_name = backup_attachment_ci.upload(opener, api["BASE"], token)
call("backup:list", expected=(401, 403))
call("backup:create", post=True, expected=(401, 403))
created = call("backup:create", token=token, post=True, expected=(200, 201))
name = created["name"]
assert isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,160}\.nbdata", name)
assert created["inProgress"] is True
deadline = time.monotonic() + 180
while time.monotonic() < deadline:
    state = call("backup:status", token=token, query={"name": name}).get(name)
    assert isinstance(state, dict) and type(state.get("inProgress")) is bool
    # Failure and completion share inProgress=false. Reject error messages.
    assert not state.get("message"), "Native backup reported an error"
    if state["inProgress"] is False:
        break
    time.sleep(1)
else:
    raise AssertionError("Native backup did not complete")
call("backup:status", query={"name": name}, expected=(401, 403))
call("backup:download", query={"name": name}, expected=(401, 403))
request = urllib.request.Request(api["BASE"] + "backup:download?" + urllib.parse.urlencode({"name": name}),
                                 headers={"Authorization": "Bearer " + token, "X-Authenticator": "basic"})
archive = work / "core-first-backup.nbdata"
dump = work / "core-first-backup.pg"
limit = 128 * 1024 * 1024
with opener.open(request, timeout=30) as response, native_restore_ci.private_output(archive) as out:
    assert response.status == 200
    payload = response.read(limit + 1)
    assert 0 < len(payload) <= limit
    out.write(payload)
# Verify ZIP CRC and bounded content before extracting a single known member.
with zipfile.ZipFile(archive) as z:
    names = z.namelist()
    assert len(names) == len(set(names))
    assert "_metadata.json" in names and "data" in names
    assert sum(x.file_size for x in z.infolist()) <= 256 * 1024 * 1024
    assert z.testzip() is None
    metadata = json.loads(z.read("_metadata.json"))
    assert metadata["version"] == "2.2.53"
    assert metadata["database"]["dialect"] == "postgres"
    assert metadata["enableFilesBackup"] is True
    assert backup_attachment_ci.verify(z, attachment_name)
    print("CF-02: native uploaded attachment SHA-256 verified in backup archive")
    with z.open("data") as src, dump.open("xb") as dst:
        while chunk := src.read(1024 * 1024):
            dst.write(chunk)
with dump.open("rb") as src:
    assert src.read(5) == b"PGDMP"
# The plugin produces a standard PostgreSQL custom dump. Rehearse it in a
# different new database, never restore over the running source fixture.
def pg(args, *, input_file=None, capture=False):
    result = subprocess.run(["sudo", "-u", "postgres", *args], stdin=input_file,
                            stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=180, check=False)
    assert result.returncode == 0, f"Native backup rehearsal {args[0]} failed ({result.returncode})"
    return result.stdout

target = "otkrytie_v2_cf_backup"
pg(["createdb", "-T", "template0", "-E", "UTF8", target])
try:
    with dump.open("rb") as src:
        pg(["pg_restore", "--exit-on-error", "--single-transaction", "--no-owner",
            "--no-privileges", "-d", target], input_file=src)
    sql = """SELECT count(*), md5(coalesce(string_agg(row_to_json(d)::text, '|' ORDER BY id), ''))
             FROM public.departments d"""
    source = pg(["psql", "-XAt", "-v", "ON_ERROR_STOP=1", "-d", "otkrytie_v2_ci", "-c", sql], capture=True)
    restored = pg(["psql", "-XAt", "-v", "ON_ERROR_STOP=1", "-d", target, "-c", sql], capture=True)
    assert source == restored and int(source.split(b"|", 1)[0]) >= 2
    # The native ACL tables are restored as data too. This is a row equality
    # check, not proof of restored application-level authorization.
    for table in ("roles", "users", "attachments"):
        query = f"SELECT count(*), md5(coalesce(string_agg(row_to_json(t)::text, '|' ORDER BY row_to_json(t)::text), '')) FROM public.{table} t"
        assert pg(["psql", "-XAt", "-d", "otkrytie_v2_ci", "-c", query], capture=True) == pg(
            ["psql", "-XAt", "-d", target, "-c", query], capture=True)
    native_restore_ci.save_evidence(work, attachment_name, lambda query: pg(["psql", "-XAt", "-v", "ON_ERROR_STOP=1", "-d", target, "-c", query], capture=True))
finally:
    pg(["dropdb", target])
    dump.unlink()
    # Keep the exact verified archive only inside the disposable work directory for CF-02 restore.
print("CF-02: native Backup Manager API, guest denial, ZIP integrity and separate PostgreSQL restore verified")
backup_modes_ci.exercise(call, opener, api["BASE"], token)
def source_query(sql):
    return pg(["psql", "-XAt", "-v", "ON_ERROR_STOP=1", "-d", "otkrytie_v2_ci", "-c", sql], capture=True)

baseline = native_restore_ci.read_evidence(work)["tables"]
if (source_query(f"SELECT count(*) FROM public.storages WHERE id={backup_failures_ci.MISSING_STORAGE}").strip() != b"0"
        or native_restore_ci.snapshot(source_query) != baseline):
    raise ValueError("Unexpected password-backup source fixture")
backup_failures_ci.exercise(call, opener, api["BASE"], token, work)
if native_restore_ci.snapshot(source_query) != baseline:
    raise ValueError("Password-backup source data changed")
PYTHON_CORE_BACKUP
# Restart with the same external runtime configuration and database.
kill -- "-$pid"
wait "$pid" || true
pid=''
for attempt in $(seq 1 30); do
  [[ -z "$(ss -H -ltn 'sport = :13000')" ]] && break
  sleep 1
done
# CF-01: the pinned cli-v1 implements --skip-code-update as runAppCommand
# ('upgrade'), unlike nb app upgrade which manages the runtime itself.
# Exercise the official in-place migration command while the app is stopped.
# This is a same-version rehearsal; cross-version migrations remain unproven.
[[ -z "$(ss -H -ltn 'sport = :13000')" ]]
# Two independent native scheduled-backup lanes, before any stock upgrade and
# before later workbook/key fixtures. Nothing is started on the primary or restored databases.
python3 -B "$source_dir/scheduled_backup_runtime_ci.py" "$work"
before_contract=$(sha256sum package.json yarn.lock)
node -e 'for (const name of ["@nocobase/cli-v1","@nocobase/cli"]) { if (require(name+"/package.json").version !== "2.2.53") process.exit(1); }'
# Do not expose the application while upstream upgrade can reactivate excluded
# plugins (observed in CI #164). All migration and repair subprocesses use the
# same non-root loopback-only systemd sandbox on the disposable runner.
core_first_offline() {
  sudo systemd-run --quiet --wait --pipe --collect --uid="$(id -u)" --gid="$(id -g)" \
    --working-directory="$PWD" --property=IPAddressDeny=any --property=IPAddressAllow=localhost \
    --property=NoNewPrivileges=yes --property=CapabilityBoundingSet= \
    --property=RuntimeMaxSec=600 --property=UMask=0077 \
    /usr/bin/env -i "PATH=$PATH" "HOME=$STORAGE_PATH" "APP_ENV_PATH=$APP_ENV_PATH" \
    "STORAGE_PATH=$STORAGE_PATH" APP_ENV=production APP_HOST=127.0.0.1 APP_PORT=13000 CI=true "$@"
}
# Verify enforcement, not just the presence of unit properties. Use a listener
# on a non-loopback address of this runner; no external network probe.
python3 - <<'PYTHON_CORE_NETWORK'
import ipaddress
import json
import os
import socket
import subprocess

addresses = json.loads(subprocess.check_output(["ip", "-j", "-4", "address", "show", "scope", "global"]))
host = next(a["local"] for dev in addresses for a in dev.get("addr_info", [])
            if a.get("family") == "inet" and not ipaddress.ip_address(a["local"]).is_loopback)
with socket.socket() as listener:
    listener.bind((host, 0))
    listener.listen(4)
    port = listener.getsockname()[1]
    with socket.create_connection((host, port), timeout=3):
        connection, _ = listener.accept()
        connection.close()
    probe = """import socket, sys
try:
    with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=3):
        sys.exit(1)
except OSError:
    sys.exit(0)
"""
    result = subprocess.run(["sudo", "systemd-run", "--quiet", "--wait", "--pipe", "--collect",
                             "--uid=" + str(os.getuid()), "--gid=" + str(os.getgid()),
                             "--property=IPAddressDeny=any", "--property=IPAddressAllow=localhost",
                             "--property=NoNewPrivileges=yes", "--property=CapabilityBoundingSet=",
                             "--property=RuntimeMaxSec=15", "/usr/bin/python3", "-c", probe, host, str(port)],
                            check=False, timeout=30)
    assert result.returncode == 0, "Non-loopback network restriction failed"
print("CF-01: non-loopback TCP denied by transient service")
PYTHON_CORE_NETWORK
if ! core_first_offline "$(command -v node)" "$PWD/node_modules/@nocobase/cli-v1/bin/index.js" \
    upgrade --skip-code-update >"$work/core-first-upgrade.log" 2>&1; then
  echo 'CF-01: official pinned migration command failed' >&2
  exit 1
fi
[[ "$(sha256sum package.json yarn.lock)" == "$before_contract" ]]
[[ -z "$(ss -H -ltn 'sport = :13000')" ]]
echo 'CF-01: pinned official same-version migration completed without a listener or lockfile change'
# Read-only inventory is mandatory. Only the known pinned-version drift may
# proceed to repair; unexpected failures must abort, not start the server.
if profile_result=$(core_first_offline "$(command -v python3)" "$source_dir/configure-plugins.py" --app "$PWD" 2>&1); then
  echo 'CF-01: profile already matches after upgrade'
else
  if ! grep -Fxq 'Plugin state mismatch: missing active=; unexpectedly active=@nocobase/plugin-ai, @nocobase/plugin-mcp-server' <<<"$profile_result"; then
    echo 'CF-01: unexpected plugin profile failure after migration' >&2
    exit 1
  fi
  # Only this throwaway synthetic database: reuse the existing initialization
  # implementation to exercise native pm disable. Do not introduce a
  # production repair mode or change the meaning of --fresh-install.
  core_first_offline "$(command -v python3)" "$source_dir/configure-plugins.py" \
    --app "$PWD" --fresh-install >"$work/core-first-profile-repair.log" 2>&1
  echo 'CF-01: known preset drift repaired using native pm'
fi
core_first_offline "$(command -v python3)" "$source_dir/configure-plugins.py" \
  --app "$PWD" >"$work/core-first-profile-verify.log" 2>&1
[[ "$(sha256sum package.json yarn.lock)" == "$before_contract" ]]
[[ -z "$(ss -H -ltn 'sport = :13000')" ]]
echo 'CF-01: allowed profile verified before restart'

# CF-03: import and replace a synthetic local tgz using the actual pinned nb
# command. An isolated storage root and HOME prevent touching the active app
# plugin registry or CLI auth store. No package is enabled by this experiment.
python3 - "$work" <<'PYTHON_CORE_PLUGIN'
import hashlib
import io
import json
import os
import pathlib
import subprocess
import sys
import tarfile

work = pathlib.Path(sys.argv[1]).resolve()
assert work.parent == pathlib.Path("/opt") and work.name.startswith("otkrytie-v2-ci.")
assert os.geteuid() != 0
assert pathlib.Path.cwd() == work / "app"
root = work / "core-first-plugin"
root.mkdir(mode=0o700)
home = root / "home"
home.mkdir(mode=0o700)
storage = root / "storage"
storage.mkdir(mode=0o700)
cli = pathlib.Path.cwd() / "node_modules/@nocobase/cli/bin/run.js"
assert cli.is_file()
env = {"PATH": os.environ["PATH"], "HOME": str(home), "CI": "true",
       "XDG_CONFIG_HOME": str(home / ".config"), "XDG_CACHE_HOME": str(home / ".cache")}
name = "@otkrytie/plugin-ci-core-first"
out = storage / "plugins" / name

def make_archive(version):
    archive = root / (version + ".tgz")
    manifest = {"name": name, "version": version, "license": "Apache-2.0",
                "main": "dist/server/index.js", "nocobase": {"editionLevel": 0}}
    members = {"package/package.json": json.dumps(manifest).encode(),
               "package/dist/server/index.js": b"module.exports = {};\n"}
    with tarfile.open(archive, "w:gz") as tar:
        for path, payload in members.items():
            entry = tarfile.TarInfo(path)
            entry.size = len(payload)
            entry.mode = 0o644
            tar.addfile(entry, io.BytesIO(payload))
    return archive, hashlib.sha256(archive.read_bytes()).hexdigest()

def invoke(archive):
    return subprocess.run(["node", str(cli), "plugin", "import", "--storage-path", str(storage), str(archive)],
                          env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          timeout=60, check=False).returncode

for version in ("0.0.1", "0.0.2"):
    archive, digest = make_archive(version)
    assert hashlib.sha256(archive.read_bytes()).hexdigest() == digest
    assert invoke(archive) == 0, "Native local plugin import failed"
    assert json.loads((out / "package.json").read_text())["version"] == version
    assert (out / "dist/server/index.js").read_bytes() == b"module.exports = {};\n"
# Invalid archive must fail without replacing the previously imported version.
bad = root / "broken.tgz"
bad.write_bytes(b"not a gzip archive")
assert invoke(bad) != 0
assert json.loads((out / "package.json").read_text())["version"] == "0.0.2"
assert not (pathlib.Path(os.environ["STORAGE_PATH"]) / "plugins" / name).exists()
print("CF-03: native local plugin import/replacement and malformed-archive refusal verified")
PYTHON_CORE_PLUGIN
# Separate disposable copy; never activate experimental plugins in the source fixture.
python3 "$source_dir/plugin_activation_ci.py" "$work"
start_server
python3 "$source_dir/test-native-api.py" --verify-restart
echo 'V2 restart and persisted department checks passed'
kill -- "-$pid"
wait "$pid" || true
pid=''
for attempt in $(seq 1 30); do
  [[ -z "$(ss -H -ltn 'sport = :13000')" ]] && break
  sleep 1
done
python3 "$source_dir/configure-plugins.py" --app "$PWD"
# Exercise the candidate service's exact write exceptions on the installed V2
# tree. No broad writable release directory, no root application process.
generated=(tsconfig.paths.json node_modules/@nocobase/app/dist/client/index.html node_modules/@nocobase/app/dist/client/index.html.tpl)
for path in "${generated[@]}"; do
  [[ -f "$path" && ! -L "$path" ]] || { echo "Missing generated file: $path" >&2; exit 1; }
done
sudo chown -hR root:root "$PWD"
sudo chmod -R a+rX,go-w "$PWD"
for path in "${generated[@]}"; do
  sudo chown "$(id -u):$(id -g)" "$path"
  sudo chmod 0644 "$path"
done
sudo chown "root:$(id -g)" "$APP_ENV_PATH"
sudo chmod 0640 "$APP_ENV_PATH"
start_restricted_fixture() {
  sudo systemd-run --unit="$unit" --uid="$(id -u)" --gid="$(id -g)" \
    --working-directory="$PWD" \
    --setenv="PATH=$PATH" --setenv="HOME=$STORAGE_PATH" \
    --setenv="APP_ENV_PATH=$APP_ENV_PATH" --setenv="STORAGE_PATH=$STORAGE_PATH" \
    --setenv=APP_HOST=127.0.0.1 --setenv=APP_PORT=13000 --setenv=APP_ENV=production \
    --property=ProtectSystem=strict --property=ProtectHome=yes --property=PrivateTmp=yes \
    --property=NoNewPrivileges=yes --property=UMask=0077 --property=KillMode=control-group \
    --property=CapabilityBoundingSet= \
    --property="ReadWritePaths=$STORAGE_PATH $PWD/${generated[0]} $PWD/${generated[1]} $PWD/${generated[2]}" \
    "$(command -v node)" "$PWD/node_modules/@nocobase/cli-v1/bin/index.js" start --launch-mode node
  ready=0
  for attempt in $(seq 1 120); do
    if curl --noproxy '*' -fsS --max-time 5 http://127.0.0.1:13000/ -o "$work/index.html"; then
      test -s "$work/index.html"
      sudo systemctl is-active --quiet "$unit"
      ready=1
      break
    fi
    if sudo systemctl is-failed --quiet "$unit"; then
      echo 'Restricted systemd service failed; inspect permission diagnostics' >&2
      # No raw runtime journal export: startup logs may contain credentials.
      exit 1
    fi
    sleep 2
  done
  [[ "$ready" == 1 ]] || { echo 'Restricted systemd service readiness timeout' >&2; exit 1; }
  [[ "$(ss -H -ltn 'sport = :13000' | awk '{print $4}')" == '127.0.0.1:13000' ]]
  python3 "$source_dir/api-readiness.py" --port 13000
  python3 "$source_dir/test-native-api.py" --verify-restart
}
unit=otkrytie-v2-smoke.service
start_restricted_fixture
echo 'Restricted non-root systemd startup and persisted API checks passed'
# Test the actual HTTPS proxy against the protected native service.
# Only the diagnostics filesystem is synthetic; the HTTP endpoint, ACL and
# production service/socket are real. No second application or container.
conflict_found=0
for path in /opt/otkrytie /etc/otkrytie /var/lib/otkrytie /var/lib/otkrytie-updates \
  /etc/systemd/system/otkrytie-update-status.service /etc/systemd/system/otkrytie-update-status.socket \
  /run/otkrytie-update-status.sock /run/otkrytie-update-broker.sock /var/cache/otkrytie-update-preflight \
  /etc/systemd/system/otkrytie-update-broker.service /etc/systemd/system/otkrytie-update-broker.socket \
  /run/otkrytie-update-verify.sock /etc/systemd/system/otkrytie-update-verify.service /etc/systemd/system/otkrytie-update-verify.socket \
  /run/otkrytie-update-log /run/otkrytie-update-log.sock \
  /etc/systemd/system/otkrytie-update-log.service /etc/systemd/system/otkrytie-update-log.socket; do
  if [[ -e "$path" || -L "$path" ]]; then
    printf 'Existing host diagnostics fixture path: %s\n' "$path" >&2
    conflict_found=1
  fi
done
printf 'Preflight path scan completed; conflicts=%s\n' "$conflict_found"
if (( conflict_found != 0 )); then
  exit 1
fi
# Verify the actual manager's status format for missing inactive units.
bash -c 'source "$1/install-preflight.sh"; v2_check_inert_conflicts' _ "$source_dir"
echo 'Systemd conflict guard accepts absent units on hosted runner'
export OTKRYTIE_CI_VERSION="$(cat "$source_dir/../VERSION")"
[[ "$OTKRYTIE_CI_VERSION" =~ ^0\.[0-9]+\.[0-9]+$ ]]
printf 'Diagnostics fixture version validated: %s\n' "$OTKRYTIE_CI_VERSION"
status_fixture=1
sudo install -d -m 0755 "/opt/otkrytie/releases/$OTKRYTIE_CI_VERSION/"{app,bootstrap} /etc/otkrytie /var/lib/otkrytie
printf 'Diagnostics fixture directories created\n'
sudo install -m 0644 "$source_dir/"{gateway.py,gateway_tls.py,gateway_tls_web.py,update_status.py,release_metadata.py,web_update.py,update_status_web.py,update-web.html,update-web.js,update-web.css,update_broker.py,update_auth.py,update_operation.py,maintenance_gateway.py,initial_login.py,update-v2.py,update_log_access.py,update_log_web.py,update_verify_web.py} "/opt/otkrytie/releases/$OTKRYTIE_CI_VERSION/bootstrap/"
printf 'Verification bridge bootstrap files installed\n'
sudo ln -s "/opt/otkrytie/releases/$OTKRYTIE_CI_VERSION/app" /opt/otkrytie/current
printf '%s\n' "$OTKRYTIE_CI_VERSION" | sudo tee /etc/otkrytie/VERSION >/dev/null
sudo chmod 0644 /etc/otkrytie/VERSION
sudo install -m 0644 "$source_dir/../deploy/"otkrytie-update-{status,broker,log,verify}.{service,socket} /etc/systemd/system/
printf 'Diagnostics systemd units installed\n'
sudo systemctl daemon-reload
# Existing units are now a real conflict, even before socket activation.
if bash -c 'source "$1/install-preflight.sh"; v2_check_inert_conflicts' _ "$source_dir"; then
  echo 'Systemd conflict guard accepted installed fixture units' >&2; exit 1
fi
echo 'Systemd conflict guard rejects real installed units'
# The verification bridge uses only inherited/broker AF_UNIX sockets.
verify_unit_state="$(sudo systemctl show --property=LoadState,FragmentPath --value otkrytie-update-verify.service)"
verify_families="$(sudo systemctl show --property=RestrictAddressFamilies --value otkrytie-update-verify.service)"
printf 'Verification unit loaded state/path: %s\n' "$verify_unit_state"
printf 'Verification unit effective address families: <%s>\n' "$verify_families"
[[ "$verify_families" == "AF_INET AF_UNIX" ]]
sudo systemctl start otkrytie-update-status.socket
sudo systemctl start otkrytie-update-broker.socket
sudo systemctl start otkrytie-update-log.socket
sudo systemctl start otkrytie-update-verify.socket
[[ "$(sudo stat -c '%a %U %G' /run/otkrytie-update-verify.sock)" == '660 root www-data' ]]
# Dedicated bridge activation without network downloads or apply.
code="$(sudo -u www-data curl --unix-socket /run/otkrytie-update-verify.sock --max-time 15 -sS -o /dev/null -w '%{http_code}' -X POST -H 'Origin: https://school.example' -H 'X-Otkrytie-Origin: https://school.example' -H 'X-Otkrytie-Version: 0.1.2' -H 'Authorization: Bearer invalid' http://localhost/_otkrytie/updates/verify)"
[[ "$code" == 403 ]]
sudo systemctl is-active --quiet otkrytie-update-verify.service
code="$(sudo -u www-data curl --unix-socket /run/otkrytie-update-verify.sock --max-time 15 -sS -o /dev/null -w '%{http_code}' -X POST http://localhost/_otkrytie/updates/apply)"
[[ "$code" == 404 ]]
echo 'Verified separate verification HTTP socket, unauthorized refusal and absent apply route'
[[ "$(sudo stat -c '%a %U %G' /run/otkrytie-update-log.sock)" == '660 root www-data' ]]
sudo test -S /run/otkrytie-update-status.sock
[[ "$(sudo stat -c '%a %U %G' /run/otkrytie-update-status.sock)" == '660 root www-data' ]]
[[ "$(sudo stat -c '%a %U %G' /run/otkrytie-update-broker.sock)" == '600 root root' ]]
# Real broker activation: no release download, no privileged action.
sudo python3 - <<'PYTHON_BROKER'
import json
import socket
def request(payload):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(20)
        client.connect("/run/otkrytie-update-broker.sock")
        client.sendall(json.dumps(payload).encode() + b"\n")
        with client.makefile("rb") as stream:
            return json.loads(stream.readline(4096))
assert request({"action": "apply", "version": "0.1.2", "session": "invalid"})["state"] == "invalid_request"
denied = request({"action": "verify", "version": "0.1.2", "session": "invalid"})
assert denied["state"] == "denied" and denied["apply_enabled"] is False
PYTHON_BROKER
sudo -u www-data python3 - <<'PYTHON_BROKER_DENY'
import socket
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
    try:
        client.connect("/run/otkrytie-update-broker.sock")
    except PermissionError:
        pass
    else:
        raise AssertionError("Non-root connected to update broker")
PYTHON_BROKER_DENY
sudo systemctl is-active --quiet otkrytie-update-broker.service
[[ "$(sudo stat -c '%a %U %G' /var/cache/otkrytie-update-preflight)" == '700 root root' ]]
[[ -z "$(sudo find /var/cache/otkrytie-update-preflight -mindepth 1 -maxdepth 1 -print -quit)" ]]
echo 'Verified actual root-only broker socket, invalid ACL refusal and no apply action'
# Simulate a protected orphan after the previous service cgroup has stopped.
sudo systemctl stop otkrytie-update-broker.service
sudo install -d -m 0700 /var/cache/otkrytie-update-preflight/.job-abcdefgh
sudo python3 - "/opt/otkrytie/releases/$OTKRYTIE_CI_VERSION/bootstrap" <<'PYTHON_STATE'
import sys
sys.path.insert(0, sys.argv[1])
import update_broker as broker
broker.write_state({"schema":1,"job":"a"*32,"target":"0.1.2","state":"running",
                    "started_at":broker.stamp(),"finished_at":None})
PYTHON_STATE
sudo systemctl start otkrytie-update-broker.service
sudo python3 - "/opt/otkrytie/releases/$OTKRYTIE_CI_VERSION/bootstrap" <<'PYTHON_STATE_CHECK'
import sys
import time
sys.path.insert(0, sys.argv[1])
import update_broker as broker
for _ in range(50):
    state = broker.read_state()
    if state and state["state"] == "interrupted":
        break
    time.sleep(0.1)
else:
    raise AssertionError("Broker did not mark interrupted verification")
assert not (broker.STAGING / ".job-abcdefgh").exists()
assert state["job"] == "a"*32
PYTHON_STATE_CHECK
echo 'Verified broker startup recovery of orphan staging and interrupted state'

# Real process-group interruption, with a CI-only authorization stub and an
# inert child. The transient service is NOT the production broker unit. Stop
# both production fixture endpoints before it can touch the same cache.
sudo systemctl stop otkrytie-update-broker.socket otkrytie-update-broker.service
broker_fixture_unit="otkrytie-ci-broker-interrupt-$$.service"
sudo systemd-run --unit="$broker_fixture_unit" --property=KillMode=control-group \
  --property=TimeoutStopSec=10 --property=IPAddressDeny=any \
  --setenv=OTKRYTIE_CI_BROKER_FIXTURE=1 \
  /usr/bin/python3 -B "$source_dir/broker-interruption-ci.py"
fixture_pid="$(sudo systemctl show "$broker_fixture_unit" --property=MainPID --value)"
fixture_cgroup="$(sudo systemctl show "$broker_fixture_unit" --property=ControlGroup --value)"
[[ "$fixture_pid" =~ ^[1-9][0-9]*$ && "$fixture_cgroup" == /* ]]
sudo python3 - "$source_dir" "$fixture_pid" "$fixture_cgroup" >"$work/broker-interrupt.json" <<'PYTHON_RUNNING'
import json, os, sys, time
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import update_broker as broker
parent, group = int(sys.argv[2]), sys.argv[3]
for _ in range(100):
    jobs = list(broker.STAGING.glob('.job-*'))
    if len(jobs) == 1 and (jobs[0] / 'fixture-ready.json').exists():
        break
    time.sleep(.1)
else:
    raise AssertionError('Fixture worker did not start')
ready = json.loads((jobs[0] / 'fixture-ready.json').read_text())
child = ready['pid']
assert ready['parent'] == parent and child != parent
for pid in (parent, child):
    os.kill(pid, 0)
    assert Path(f'/proc/{pid}/cgroup').read_text().strip() == '0::' + group
state = broker.read_state()
assert state['state'] == 'running' and state['target'] == '0.1.2' and state['finished_at'] is None
print(json.dumps({'parent': parent, 'child': child, 'group': group,
                  'job_dir': jobs[0].name, 'state': state}))
PYTHON_RUNNING
sudo systemctl stop "$broker_fixture_unit"
sudo python3 - "$source_dir" "$work/broker-interrupt.json" <<'PYTHON_STOPPED'
import json, sys, time
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import update_broker as broker
snapshot = json.loads(Path(sys.argv[2]).read_text())
for _ in range(100):
    if all(not Path(f'/proc/{snapshot[key]}').exists() for key in ('parent', 'child')):
        break
    time.sleep(.1)
else:
    raise AssertionError('Fixture parent or worker survived cgroup stop')
procs = Path('/sys/fs/cgroup' + snapshot['group'] + '/cgroup.procs')
assert not procs.exists() or not procs.read_text().strip()
assert broker.read_state() == snapshot['state']
assert (broker.STAGING / snapshot['job_dir'] / 'fixture-ready.json').is_file()
PYTHON_STOPPED
sudo systemctl start otkrytie-update-broker.socket
sudo systemctl start otkrytie-update-broker.service
sudo python3 - "$source_dir" "$work/broker-interrupt.json" <<'PYTHON_RECOVERED'
import json, sys, time
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import update_broker as broker
snapshot = json.loads(Path(sys.argv[2]).read_text())
for _ in range(100):
    state = broker.read_state()
    if state and state['state'] == 'interrupted':
        break
    time.sleep(.1)
else:
    raise AssertionError('Broker failed to recover interrupted worker')
for key in ('schema', 'job', 'target', 'started_at'):
    assert state[key] == snapshot['state'][key]
assert state['finished_at'] is not None
assert not (broker.STAGING / snapshot['job_dir']).exists()
PYTHON_RECOVERED
echo 'Verified real cgroup stop of inert worker and broker startup recovery'

# Use a real native root session, but select the installed version. The
# broker must refuse it before release metadata, downloads or target writes.
sudo --preserve-env=INIT_ROOT_USERNAME,INIT_ROOT_PASSWORD,OTKRYTIE_CI_VERSION python3 - "$source_dir" <<'PYTHON_VERIFY_AUTHORIZED'
import http.client
import json
import os
import socket
import sys
sys.path.insert(0, sys.argv[1])
from update_auth import authenticate
import update_broker as broker

class LocalHTTP(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(30)
        self.sock.connect("/run/otkrytie-update-verify.sock")

target = os.environ["OTKRYTIE_CI_VERSION"]
session = authenticate(os.environ["INIT_ROOT_USERNAME"], os.environ["INIT_ROOT_PASSWORD"])
client = LocalHTTP("localhost", timeout=30)
try:
    client.request("POST", "/_otkrytie/updates/verify", headers={
        "Origin": "https://school.example", "X-Otkrytie-Origin": "https://school.example",
        "Authorization": "Bearer " + session, "X-Otkrytie-Version": target})
    response = client.getresponse()
    assert response.status == 200
    result = json.loads(response.read(4096))
    assert result == {"schema":1, "state":"verification_refused", "target":target,
                      "signature_verified":False, "compatibility":"unknown", "apply_enabled":False}
finally:
    client.close()
state = broker.read_state()
assert state["job"] != "a"*32 and state["target"] == target
assert state["state"] == "verification_refused" and state["finished_at"] is not None
PYTHON_VERIFY_AUTHORIZED
echo 'Verified live native root ACL across HTTP bridge and broker, installed-version refusal without download'

sudo install -d -m 0700 "$work/gateway"
sudo install -d -m 0755 "$work/nginx-run"
sudo python3 "$source_dir/gateway.py" --host 127.0.0.1 --port 18443 --upstream 13000 \
  --directory "$work/gateway" --run "$work/nginx-run" --bind 127.0.0.1 --updates-web --log-web
sudo nginx -e stderr -t -c "$work/gateway/gateway.conf"
gateway_unit=otkrytie-v2-gateway-smoke.service
sudo systemd-run --unit="$gateway_unit" --property=ProtectSystem=strict \
  --property=PrivateTmp=yes --property=NoNewPrivileges=yes \
  --property="ReadWritePaths=$work/nginx-run" \
  /usr/sbin/nginx -e stderr -c "$work/gateway/gateway.conf" -g 'daemon off;'
# Copy only the public certificate for the unprivileged client.
sudo install -m 0644 "$work/gateway/tls.crt" "$work/trusted.crt"
curl --noproxy '*' --cacert "$work/trusted.crt" --retry 5 --retry-connrefused \
  --retry-delay 1 --max-time 10 -fsS https://127.0.0.1:18443/ -o "$work/index.html"
python3 "$source_dir/api-readiness.py" --port 18443 --ca "$work/trusted.crt"
NOCOBASE_TEST_HTTPS_CA="$work/trusted.crt" python3 "$source_dir/test-native-api.py" --verify-restart
[[ "$(curl --noproxy '*' --cacert "$work/trusted.crt" -s -o /dev/null -w '%{http_code}' \
  -H 'Host: unexpected.example.test' https://127.0.0.1:18443/)" == 421 ]]
printf 'Username: %s\nPassword: %s\n' "$root_username" "$root_password" > "$work/initial-login.tmp"
sudo install -m 0600 "$work/initial-login.tmp" "$work/initial-login.txt"
rm -- "$work/initial-login.tmp"
sudo python3 "$source_dir/api-readiness.py" --port 18443 --ca "$work/trusted.crt" --initial-login "$work/initial-login.txt"
sudo rm -- "$work/initial-login.txt"
NOCOBASE_TEST_HTTPS_CA="$work/trusted.crt" python3 "$source_dir/report_versions_ci.py"
# API/role tests that follow exercise real SQL constraints over HTTPS.
# The dated/people migration remains uninstalled on this source fixture.
sudo systemctl stop "$unit"
[[ -z "$(ss -H -ltn 'sport = :13000')" ]]
assert_report_sql() {
  python3 -B - "$source_dir" "$1" <<'PYTHON_REPORT_SQL'
import os
import sys
if ((os.environ.get('GITHUB_ACTIONS'), os.environ.get('RUNNER_ENVIRONMENT')) != ('true', 'github-hosted')
        or sys.argv[2] not in ('apply', 'verify')):
    raise ValueError('Only the fixed native report CI fixture is supported')
sys.path.insert(0, sys.argv[1])
from school_period_migration import report_selection_sql
print(report_selection_sql(ci_role=True, verify_only=(sys.argv[2] == 'verify')), end='')
PYTHON_REPORT_SQL
}
report_target=(sudo -u postgres psql -XqAt -v ON_ERROR_STOP=1 -d otkrytie_v2_ci)
[[ "$("${report_target[@]}" -c "SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid()")" == 0 ]]
assert_report_sql apply | "${report_target[@]}"
assert_report_sql verify | "${report_target[@]}"
unit=otkrytie-v2-smoke-report.service
start_restricted_fixture

openssl req -x509 -newkey rsa:3072 -nodes -days 2 -subj '/CN=localhost' \
  -addext 'subjectAltName=IP:127.0.0.1' -addext 'extendedKeyUsage=serverAuth' \
  -keyout "$work/replacement.key" -out "$work/replacement.crt" >/dev/null 2>&1
sudo python3 - "$source_dir" "$work" "$gateway_unit" <<'PYTHON'
from pathlib import Path
import os
import sys

sys.path.insert(0, sys.argv[1])
from gateway_tls import reload_service, replace_tls

os.umask(0o077)
work = Path(sys.argv[2])
certificate = work / "replacement.crt"
replace_tls(work / "gateway", certificate, work / "replacement.key", certificate,
            None, lambda: reload_service(sys.argv[3]))
PYTHON
NOCOBASE_TEST_HTTPS_CA="$work/replacement.crt" python3 "$source_dir/test-native-api.py" --verify-restart
# Real certificate rotation must preserve the status socket route.
curl --noproxy '*' --cacert "$work/replacement.crt" --max-time 10 -fsS \
  -D "$work/status-headers" https://127.0.0.1:18443/_otkrytie/updates -o "$work/status-page"
grep -Fi 'X-Otkrytie-Updates: 1' "$work/status-headers"
grep -F 'id="login"' "$work/status-page"
[[ "$(curl --noproxy '*' --cacert "$work/replacement.crt" --max-time 10 -s -o /dev/null -w '%{http_code}' \
  -X POST -H 'Origin: https://127.0.0.1:18443' https://127.0.0.1:18443/_otkrytie/updates/status)" == 403 ]]
sudo systemctl is-active --quiet otkrytie-update-status.service
echo 'Verified actual systemd status socket and HTTPS route after TLS rotation'
echo 'Verified TLS replacement, native authentication and persisted API records'
# CI-only, separate Nginx instance; never installed into the gateway. It uses
# the rotated certificate and the real socket bridge, without modifying the
# production-shaped gateway configuration or its maintenance/rollback parser.
sudo install -d -m 0755 "$work/nginx-verify-run"
sudo python3 - "$source_dir" "$work" <<'PYTHON_VERIFY_CONFIG'
from pathlib import Path
import sys
sys.path.insert(0, sys.argv[1])
from gateway import config
from gateway_tls import read_gateway
work = Path(sys.argv[2])
_, _, _, cert = read_gateway(work / "gateway")
base = config("127.0.0.1", 18444, 13000, work / "gateway", work / "nginx-verify-run",
              "127.0.0.1", updates_web=True, certificate_directory=cert.parent)
anchor = "        location / {\n"
assert base.count(anchor) == 1
route = """        location = /_otkrytie/updates/verify {
            client_max_body_size 1k;
            proxy_set_header X-Otkrytie-Origin https://127.0.0.1:18444;
            proxy_connect_timeout 3s;
            proxy_read_timeout 760s;
            proxy_pass http://unix:/run/otkrytie-update-verify.sock:;
        }
"""
(work / "verify-ci.conf").write_text(base.replace(anchor, route + anchor), encoding="ascii")
PYTHON_VERIFY_CONFIG
sudo nginx -e stderr -t -c "$work/verify-ci.conf"
verify_gateway_unit=otkrytie-v2-gateway-verify-ci.service
sudo systemd-run --unit="$verify_gateway_unit" --property=ProtectSystem=strict \
  --property=PrivateTmp=yes --property=NoNewPrivileges=yes \
  --property="ReadWritePaths=$work/nginx-verify-run" \
  /usr/sbin/nginx -e stderr -c "$work/verify-ci.conf" -g 'daemon off;'
curl --noproxy '*' --cacert "$work/replacement.crt" --retry 5 --retry-connrefused \
  --retry-delay 1 --max-time 10 -fsS https://127.0.0.1:18444/ -o /dev/null
OTKRYTIE_TEST_VERIFY_HTTPS=1 NOCOBASE_TEST_HTTPS_CA="$work/replacement.crt" \
  python3 "$source_dir/test-school-acl.py"
sudo systemctl stop "$verify_gateway_unit"
verify_gateway_unit=''
# Use the existing native app and HTTPS gateway, not another installation.
sudo python3 - "$source_dir" "$work" <<'PYTHON_MAINTENANCE'
from pathlib import Path
import sys
sys.path.insert(0, sys.argv[1])
from gateway_tls import read_gateway
from maintenance_gateway import render, durable_replace
directory = Path(sys.argv[2]) / "gateway"
normal, host, settings, cert = read_gateway(directory)
durable_replace(directory / "normal-ci.conf", normal.encode("ascii"))
durable_replace(directory / "maintenance-ci.conf",
                render(host, settings, cert.parent, normal).encode("ascii"))
PYTHON_MAINTENANCE
sudo nginx -e stderr -t -c "$work/gateway/maintenance-ci.conf"
sudo systemctl stop "$gateway_unit"
sudo install -m 0600 "$work/gateway/maintenance-ci.conf" "$work/gateway/gateway.conf"
gateway_unit=otkrytie-v2-gateway-maintenance.service
sudo systemd-run --unit="$gateway_unit" --property=ProtectSystem=strict \
  --property=PrivateTmp=yes --property=NoNewPrivileges=yes \
  --property="ReadWritePaths=$work/nginx-run" \
  /usr/sbin/nginx -e stderr -c "$work/gateway/gateway.conf" -g 'daemon off;'
base=https://127.0.0.1:18443
for attempt in $(seq 1 20); do
  code="$(curl --noproxy '*' --cacert "$work/replacement.crt" --max-time 3 -s -o /dev/null -w '%{http_code}' "$base/" || true)"
  [[ "$code" == 503 ]] && break
  sleep 1
done
[[ "$code" == 503 ]]
for path in / /api/departments:list /socket.io/ /api/auth:signIn; do
  [[ "$(curl --noproxy '*' --cacert "$work/replacement.crt" --max-time 5 -s -o /dev/null -w '%{http_code}' \
    -X POST -d '{}' "$base$path")" == 503 ]]
done
[[ "$(curl --noproxy '*' --cacert "$work/replacement.crt" --max-time 5 -s -o /dev/null -w '%{http_code}' \
  -H 'Connection: Upgrade' -H 'Upgrade: websocket' "$base/socket.io/")" == 503 ]]
curl --noproxy '*' --cacert "$work/replacement.crt" --max-time 5 -fsS \
  -D "$work/maintenance-headers" "$base/_otkrytie/updates" -o /dev/null
grep -Fi 'X-Otkrytie-Updates: 1' "$work/maintenance-headers"
python3 "$source_dir/api-readiness.py" --port 13000
sudo systemctl stop "$gateway_unit"
sudo install -m 0600 "$work/gateway/normal-ci.conf" "$work/gateway/gateway.conf"
gateway_unit=otkrytie-v2-gateway-restored.service
sudo systemd-run --unit="$gateway_unit" --property=ProtectSystem=strict \
  --property=PrivateTmp=yes --property=NoNewPrivileges=yes \
  --property="ReadWritePaths=$work/nginx-run" \
  /usr/sbin/nginx -e stderr -c "$work/gateway/gateway.conf" -g 'daemon off;'
curl --noproxy '*' --cacert "$work/replacement.crt" --retry 5 --retry-connrefused --retry-delay 1 --max-time 5 -fsS "$base/" -o /dev/null
NOCOBASE_TEST_HTTPS_CA="$work/replacement.crt" python3 "$source_dir/test-native-api.py" --verify-restart
echo 'Verified maintenance gate: external POST and WebSocket handshake blocked, administrative page and loopback retained, normal route restored'
# The grant fixture is created only AFTER ordinary native ACL/history tests.
# Stop the real NocoBase process, leave the HTTPS gateway and independent log
# socket running, and verify read scope, revocation and redaction.
sudo systemctl stop "$unit"
unit=''
[[ -z "$(ss -H -ltn 'sport = :13000')" ]]
sudo install -d -m 0700 /run/otkrytie-update-log /var/lib/otkrytie-updates
sudo python3 - "/opt/otkrytie/releases/$OTKRYTIE_CI_VERSION/bootstrap" "$work/replacement.crt" <<'PYTHON_LOG'
import json
import os
from pathlib import Path
import ssl
import sys
import urllib.error
import urllib.request
sys.path.insert(0, sys.argv[1])
import update_log_access as access
operation = "a" * 32
row = {"operation": operation, "time": "2026-12-02T12:00:00+00:00",
       "event": "started", "previous": "0.1.0", "target": "0.1.2",
       "backup": "/private/synthetic", "secret": "synthetic-only"}
path = Path("/var/lib/otkrytie-updates/history.jsonl")
with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as out:
    out.write(json.dumps(row) + "\n")
    out.write(json.dumps(dict(row, operation="b" * 32)) + "\n")
store = access.GrantStore()
token = store.create(operation)
origin = "https://127.0.0.1:18443"
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
    urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=sys.argv[2])))
def read(op, expected, authorization=None):
    headers = {"Origin": origin, "Authorization": authorization or ("UpdateLog " + token),
               "X-Otkrytie-Operation": op}
    request = urllib.request.Request(origin + "/_otkrytie/updates/log",
                                     headers=headers, data=b"", method="POST")
    try:
        with opener.open(request, timeout=10) as response:
            code, raw = response.status, response.read(65537)
            assert response.headers.get("Cache-Control") == "no-store"
    except urllib.error.HTTPError as error:
        with error:
            code, raw = error.code, error.read(65537)
    assert code == expected
    assert len(raw) <= 65536
    assert b"/private/synthetic" not in raw and b"synthetic-only" not in raw
    return json.loads(raw)
data = read(operation, 200)
assert len(data["entries"]) == 1 and data["entries"][0]["event"] == "started"
assert data["apply_enabled"] is False
read("b"*32, 403)
read(operation, 403, "Bearer " + token)
assert store.revoke(operation)
read(operation, 403)
PYTHON_LOG
sudo systemctl is-active --quiet otkrytie-update-log.service
echo 'Verified independent HTTPS log read after NocoBase stop, scoped grant and revocation'
sudo systemctl stop "$gateway_unit"
gateway_unit=''
# Exercise the privileged condition in a real systemd service, with no app
# start and no writes to the synthetic database. Use a stable root-only code
# directory independent of the current release symlink.
for path in /etc/systemd/system/otkrytie-ci-start-guard.service /etc/systemd/system/otkrytie-ci-start-guard.service.d /run/otkrytie-start-permit.json /etc/otkrytie/start-guard /etc/otkrytie/update-operation.json; do
  [[ ! -e "$path" && ! -L "$path" ]] || { echo 'Existing start guard fixture' >&2; exit 1; }
done
start_guard_fixture=1
# Stage the exact root-only bootstrap through the candidate installer.
sudo /usr/bin/python3 -I -B - "$source_dir" <<'PYTHON_INSTALL_GUARD'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import start_guard_install as installer
installer.stage(Path(sys.argv[1]))
installer.stage(Path(sys.argv[1]))
PYTHON_INSTALL_GUARD
# The real isolated launcher must allow an idle start.
sudo /usr/bin/python3 -I -B /etc/otkrytie/start-guard/launch.py
# Use a dedicated protected release tree: hosted runners may own /opt.
sudo install -d -m 0700 "/etc/otkrytie/start-guard/releases/$OTKRYTIE_CI_VERSION/app"
sudo ln -s "/etc/otkrytie/start-guard/releases/$OTKRYTIE_CI_VERSION/app" /etc/otkrytie/start-guard/current
sudo tee /etc/systemd/system/otkrytie-ci-start-guard.service >/dev/null <<'UNIT'
[Unit]
Description=Disposable start guard integration fixture
[Service]
Type=oneshot
RemainAfterExit=yes
User=www-data
Group=www-data
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
CapabilityBoundingSet=
ExecStart=/usr/bin/true
UNIT
# The fixture launcher changes only the synthetic release root.
sudo tee /etc/otkrytie/start-guard/fixture-launch.py >/dev/null <<'PYTHON_GUARD'
import sys
sys.path.insert(0, "/etc/otkrytie/start-guard")
from pathlib import Path
import start_guard
start_guard.ROOT = Path("/etc/otkrytie/start-guard")
raise SystemExit(start_guard.main())
PYTHON_GUARD
sudo chmod 0600 /etc/otkrytie/start-guard/fixture-launch.py
sudo /usr/bin/python3 -I -B - "$source_dir" <<'PYTHON_DROPIN'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import start_guard_install
start_guard_install.install_dropin(
    "otkrytie-ci-start-guard.service",
    launcher="/etc/otkrytie/start-guard/fixture-launch.py")
PYTHON_DROPIN
sudo systemctl daemon-reload
condition="$(sudo systemctl show --property=ExecConditionEx --value otkrytie-ci-start-guard.service)"
sudo /usr/bin/python3 -I -B - "$source_dir" "$condition" <<'PYTHON_VERIFY_DROPIN'
import sys
sys.path.insert(0, sys.argv[1])
import start_guard_install
start_guard_install.verify_effective_condition(
    sys.argv[2], "/etc/otkrytie/start-guard/fixture-launch.py")
PYTHON_VERIFY_DROPIN
sudo systemctl start otkrytie-ci-start-guard.service
sudo systemctl is-active --quiet otkrytie-ci-start-guard.service
sudo systemctl stop otkrytie-ci-start-guard.service
sudo python3 - "$OTKRYTIE_CI_VERSION" <<'PYTHON_MARKER'
import sys
sys.path.insert(0, "/etc/otkrytie/start-guard")
from pathlib import Path
from update_operation import OperationStore
store = OperationStore(Path("/etc/otkrytie"))
op = store.begin("0.1.0", sys.argv[1], b"old", b"new")
for before, after in (("prepared","isolated"),("isolated","backed_up"),("backed_up","migrating")):
    store.advance(op, before, after)
PYTHON_MARKER
sudo systemctl start otkrytie-ci-start-guard.service
! sudo systemctl is-active --quiet otkrytie-ci-start-guard.service
sudo python3 - <<'PYTHON_PERMIT'
import sys
sys.path.insert(0, "/etc/otkrytie/start-guard")
from pathlib import Path
import start_guard
start_guard.ROOT = Path("/etc/otkrytie/start-guard")
start_guard.issue()
PYTHON_PERMIT
sudo systemctl start otkrytie-ci-start-guard.service
sudo systemctl is-active --quiet otkrytie-ci-start-guard.service
sudo test ! -e /run/otkrytie-start-permit.json
sudo systemctl stop otkrytie-ci-start-guard.service
sudo systemctl start otkrytie-ci-start-guard.service
! sudo systemctl is-active --quiet otkrytie-ci-start-guard.service
# Only remove the disposable fixture marker created above.
sudo rm -- /etc/otkrytie/update-operation.json
sudo systemctl start otkrytie-ci-start-guard.service
sudo systemctl is-active --quiet otkrytie-ci-start-guard.service
sudo systemctl stop otkrytie-ci-start-guard.service
echo 'Verified systemd start guard: idle start, durable marker refusal, one-shot admission and subsequent refusal'
# Rehearse the stopped synthetic database on the existing runner; no new container.
sudo --preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT python3 -B "$source_dir/rehearse-backup-ci.py"
sudo --preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT python3 -B "$source_dir/domain_constraints_ci.py"
python3 "$source_dir/period_lifecycle_ci.py" "$work"
sudo --preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT python3 -B "$source_dir/period_admission_lifecycle_ci.py" "$work"
# Keep dependency source validation a mandatory gate, but run it after
# native tests so an unresolved source cannot hide runtime regressions.
# Only public dependency metadata; never export .env, app storage or logs.
metadata_dir="$RUNNER_TEMP/nocobase-v2-dependencies"
mkdir -p "$metadata_dir"
python3 "$source_dir/check-dependency-metadata.py" package.json yarn.lock
install -m 0644 package.json yarn.lock "$metadata_dir/"
python3 "$source_dir/dependency-footprint.py" "$PWD/node_modules" > "$metadata_dir/runtime-footprint.json"
cat "$metadata_dir/runtime-footprint.json"
python3 "$source_dir/offline-mirror-inventory.py" yarn.lock > "$metadata_dir/mirror-inventory.json"
python3 "$source_dir/offline-mirror-inventory.py" yarn.lock --summary
(cd "$metadata_dir" && sha256sum package.json yarn.lock runtime-footprint.json mirror-inventory.json > SHA256SUMS)

