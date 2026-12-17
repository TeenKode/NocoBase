"""CF-03: offline native plugin activation/upgrade on a disposable clone."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile

import backup_failures_ci
import native_restore_ci

PACKAGE = "@nocobase/plugin-ci-otkrytie-smoke"
SOURCE_DB = "otkrytie_v2_ci"
TARGET_DB = "otkrytie_v2_cf_plugin"
COLLECTION = "cfPluginRecords"


def make_archive(directory, version):
    if version not in ("0.0.1", "0.0.2", "0.0.3"):
        raise ValueError("Unknown fixture version")
    fields = '[{ type: "string", name: "label" }'
    if version != "0.0.1":
        fields += ', { type: "string", name: "note" }'
    fields += ']'
    script = '''const { Plugin } = require('@nocobase/server');
class Fixture extends Plugin {
  async load() {
    this.db.collection({ name: 'cfPluginRecords', fields: FIELDS });
  }
  async install() {
    await this.db.getRepository('cfPluginRecords').create({ values: { label: 'synthetic' } });
  }
'''.replace('FIELDS', fields)
    if version == "0.0.2":
        script += '''  async upgrade() {
    await this.db.getRepository('cfPluginRecords').update({ filter: { label: 'synthetic' }, values: { note: 'upgraded' } });
  }
'''
    if version == "0.0.3":
        # Deliberate failure: leave proof of execution, write, then throw.
        script += '''  async upgrade() {
    require('fs').writeFileSync(require('path').join(process.env.STORAGE_PATH, 'cf01-upgrade-ran'), 'ran');
    await this.db.getRepository('cfPluginRecords').update({ filter: { label: 'synthetic' }, values: { note: 'partial' } });
    throw new Error('synthetic migration failure');
  }
'''
    script += '}\nmodule.exports = Fixture;\n'
    manifest = {"name": PACKAGE, "version": version, "license": "Apache-2.0",
                "main": "dist/server/index.js", "nocobase": {"editionLevel": 0, "supportedVersions": ["2.x"]},
                "peerDependencies": {"@nocobase/server": "2.2.53"}}
    path = directory / ("fixture-" + version + ".tgz")
    with tarfile.open(path, "x:gz") as archive:
        for name, payload in {"package/package.json": json.dumps(manifest).encode(),
                              "package/dist/server/index.js": script.encode()}.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(payload)
            entry.mode = 0o644
            archive.addfile(entry, io.BytesIO(payload))
    return path, hashlib.sha256(path.read_bytes()).hexdigest()


def clone_runtime(raw):
    # This is a synthetic file from bootstrap-app.py, never a production .env.
    fields = {}
    for line in raw.splitlines():
        key, sep, value = line.partition("=")
        if not sep or key in fields:
            raise ValueError("Unexpected runtime format")
        fields[key] = value
    expected = {"DB_DATABASE": SOURCE_DB, "DB_USER": SOURCE_DB, "DB_HOST": "127.0.0.1", "DB_PORT": "5432", "APP_HOST": "127.0.0.1", "APP_PORT": "13000"}
    if any(fields.get(k) != v for k, v in expected.items()):
        raise ValueError("Expected disposable source runtime")
    fields["DB_DATABASE"] = TARGET_DB
    fields["APP_PORT"] = "13002"
    return "".join(f"{key}={value}\n" for key, value in fields.items())


def assert_contained_links(root):
    root = root.resolve(strict=True)
    for directory, dirs, files in os.walk(root, followlinks=False):
        for name in dirs + files:
            path = Path(directory) / name
            if path.is_symlink() and not path.resolve(strict=True).is_relative_to(root):
                raise ValueError("Clone contains an external symlink")


def run(command, *, capture=False, timeout=180, expected=0, payload=None):
    result = subprocess.run(command, stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=timeout, check=False, input=payload)
    if expected is None:
        return result
    if (result.returncode == 0) != (expected == 0):
        raise RuntimeError("Unexpected synthetic fixture command result")
    return result.stdout


def pg(database, sql):
    if database not in (SOURCE_DB, TARGET_DB):
        raise ValueError("Unexpected fixture database")
    return run(["sudo", "-u", "postgres", "psql", "-XAt", "-v", "ON_ERROR_STOP=1", "-d", database, "-c", sql], capture=True)


def fingerprint(database):
    result = []
    for table in ("departments", "roles", "users", "attachments", "applicationPlugins"):
        query = f'SELECT count(*), md5(coalesce(string_agg(row_to_json(t)::text, \'|\' ORDER BY row_to_json(t)::text), \'\')) FROM public."{table}" t'
        result.append(pg(database, query))
    return result


def node_on_clone(root, *args, expected=0, payload=None):
    app, runtime, storage, home = (root / name for name in ("app", "runtime.env", "storage", "home"))
    command = ["sudo", "systemd-run", "--quiet", "--wait", "--pipe", "--collect",
               "--uid=" + str(os.getuid()), "--gid=" + str(os.getgid()), "--working-directory=" + str(app),
               "--property=IPAddressDeny=any", "--property=IPAddressAllow=localhost",
               "--property=NoNewPrivileges=yes", "--property=CapabilityBoundingSet=", "--property=PrivateTmp=yes",
               "--property=ProtectSystem=strict", "--property=ReadWritePaths=" + str(root),
               "--property=RuntimeMaxSec=180", "--property=UMask=0077", "/usr/bin/env", "-i",
               "PATH=" + os.environ["PATH"], "HOME=" + str(home), "APP_ENV_PATH=" + str(runtime),
               "STORAGE_PATH=" + str(storage), "NODE_PATH=" + str(app / "node_modules"),
               "APP_ENV=production", "APP_HOST=127.0.0.1", "APP_PORT=13002", "CI=true", "node", *args]
    return run(command, capture=True, timeout=200, expected=expected, payload=payload)


def cli(root, *args, expected=0):
    node = str(root / "app/node_modules/@nocobase/cli-v1/bin/index.js")
    return node_on_clone(root, node, *args, expected=expected)


def restore_password(root, *, wrong):
    if type(wrong) is not bool:
        raise ValueError("Unexpected synthetic password mode")
    script = Path(__file__).resolve().parent / "fixtures/restore-password-ci.cjs"
    password = backup_failures_ci.PASSWORD + ("-wrong" if wrong else "")
    result = node_on_clone(root, "--env-file=" + str(root / "runtime.env"), str(script),
                           "wrong" if wrong else "correct", payload=password.encode("ascii"), expected=None)
    lines = result.stdout.splitlines()
    if result.returncode != 0:
        phases = ("clone", "modules", "database", "input", "application", "manager", "wrong", "correct", "cleanup")
        phase = next((name for name in phases if ("CF02_FAILURE:" + name).encode() in lines), "runner")
        raise RuntimeError("Native password check failed at stage: " + phase)
    sentinel = b"CF02_PASSWORD_REFUSED" if wrong else b"CF02_RESTORE_RETURNED"
    if lines.count(sentinel) != 1:
        raise ValueError("Native password check did not produce the required evidence")


def check_plugin(root, version):
    target = root / "storage/plugins" / PACKAGE
    link = root / "app/node_modules" / PACKAGE
    if not link.is_symlink() or link.resolve(strict=True) != target.resolve(strict=True):
        raise ValueError("Native local plugin link differs")
    manifest = json.loads((target / "package.json").read_text())
    if manifest["name"] != PACKAGE or manifest["version"] != version:
        raise ValueError("Native local plugin version differs")


def exercise_failed_migration(root, first):
    """CF-01 negative case: observe a failing upgrade, never trust its exit code."""
    marker = root / "storage/cf01-upgrade-ran"
    if marker.exists() or marker.is_symlink():
        raise ValueError("Non-fresh failed migration fixture")
    archive, sha = make_archive(root, "0.0.3")
    if hashlib.sha256(archive.read_bytes()).hexdigest() != sha:
        raise ValueError("Synthetic migration archive changed")
    cli(root, "pm", "pull", str(archive))
    check_plugin(root, "0.0.3")
    result = cli(root, "upgrade", "--skip-code-update", expected=None)
    if not marker.is_file() or marker.is_symlink() or marker.read_bytes() != b"ran":
        raise ValueError("Failing migration was not executed")
    row = pg(TARGET_DB, 'SELECT id,label,note FROM public."cfPluginRecords"').strip()
    prefix = first.strip() + b"|"
    if row not in (prefix + b"upgraded", prefix + b"partial"):
        raise ValueError("Failed migration damaged the fixture record")
    state = pg(TARGET_DB, f"""SELECT version,enabled,installed FROM public."applicationPlugins"
                              WHERE "packageName"='{PACKAGE}' """).strip()
    if state != b"0.0.2|t|t":
        raise ValueError("Failed migration unexpectedly changed the installed plugin state")
    print(f"CF-01 OBSERVED: failed migration exit={result.returncode} "
          f"note={row[len(prefix):].decode()} plugin={state.decode()}")


def main(work):
    if (os.environ.get("GITHUB_ACTIONS"), os.environ.get("RUNNER_ENVIRONMENT")) != ("true", "github-hosted") or os.geteuid() == 0:
        raise ValueError("Disposable non-root GitHub runner only")
    work = Path(work).resolve(strict=True)
    if work.parent != Path("/opt") or not work.name.startswith("otkrytie-v2-ci.") or Path.cwd() != work / "app":
        raise ValueError("Unexpected disposable work directory")
    if (Path(os.environ["APP_ENV_PATH"]) != work / "runtime.env" or Path(os.environ["STORAGE_PATH"]) != work / "storage"):
        raise ValueError("Unexpected disposable runtime")
    if run(["ss", "-H", "-ltn", "sport = :13000"], capture=True).strip():
        raise ValueError("Source fixture must be stopped")
    if run(["ss", "-H", "-ltn", "sport = :13002"], capture=True).strip():
        raise ValueError("Clone port must be unused")
    before = fingerprint(SOURCE_DB)
    root = work / "core-first-activation"
    root.mkdir(mode=0o700)
    (root / "home").mkdir(mode=0o700)
    for name in ("app", "storage"):
        run(["cp", "-a", "--reflink=auto", str(work / name), str(root / name)], timeout=180)
        assert_contained_links(root / name)
    with (root / "runtime.env").open("x") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(clone_runtime((work / "runtime.env").read_text()))
    run(["sudo", "-u", "postgres", "createdb", "-T", SOURCE_DB, "-O", SOURCE_DB, TARGET_DB])
    try:
        assert fingerprint(TARGET_DB) == before
        original_contract = [(root / "app" / name).read_bytes() for name in ("package.json", "yarn.lock")]
        for version in ("0.0.1", "0.0.2"):
            archive, sha = make_archive(root, version)
            assert hashlib.sha256(archive.read_bytes()).hexdigest() == sha
            cli(root, "pm", "pull", str(archive))
            check_plugin(root, version)
            if version == "0.0.1":
                cli(root, "pm", "enable", PACKAGE)
                first = pg(TARGET_DB, 'SELECT id,label FROM public."cfPluginRecords"')
                assert first.strip().endswith(b"|synthetic") and len(first.splitlines()) == 1
            else:
                cli(root, "upgrade", "--skip-code-update")
                assert pg(TARGET_DB, 'SELECT id,label,note FROM public."cfPluginRecords"').strip() == first.strip() + b"|upgraded"
            assert pg(TARGET_DB, f'''SELECT version,enabled,installed FROM public."applicationPlugins" WHERE "packageName"='{PACKAGE}' ''').strip() == (version + "|t|t").encode()
        bad = root / "broken.tgz"
        bad.write_bytes(b"not a gzip archive")
        # CI #169 exposed a pinned upstream false-success return. Record the
        # actual exit status, then require unchanged installed bytes and data.
        # Production admission must validate the signed package before pull;
        # this experimental observation is not permission to trust exit zero.
        rejected = cli(root, "pm", "pull", str(bad), expected=None)
        if rejected.returncode == 0:
            print("CF-03 GAP: malformed pm pull returned exit zero; independent package verification required")
        else:
            print("CF-03: malformed pm pull returned nonzero")
        check_plugin(root, "0.0.2")
        assert pg(TARGET_DB, 'SELECT id,label,note FROM public."cfPluginRecords"').strip() == first.strip() + b"|upgraded"
        assert [(root / "app" / name).read_bytes() for name in ("package.json", "yarn.lock")] == original_contract
        assert not run(["ss", "-H", "-ltn", "sport = :13002"], capture=True).strip()
        print("CF-03: native plugin activation and offline upgrade preserved fixture ID")
        # Run the failure last. Never repair partial writes using SQL and then
        # count them as a successful rollback. The whole clone is disposable.
        exercise_failed_migration(root, first)
        if fingerprint(SOURCE_DB) != before:
            raise ValueError("Failed migration changed the source fixture")
        native_restore_ci.exercise(work, root, pg=lambda sql: pg(TARGET_DB, sql),
                                   password_restore=lambda *, wrong: restore_password(root, wrong=wrong),
                                   cli=lambda *args, **kwargs: cli(root, *args, **kwargs))
        if fingerprint(SOURCE_DB) != before:
            raise ValueError("Native restore changed the source fixture")
    finally:
        run(["sudo", "-u", "postgres", "dropdb", TARGET_DB])
    print("CF-03: local native plugin activation and offline upgrade preserved fixture ID and source database")


if __name__ == "__main__":
    main(sys.argv[1])
