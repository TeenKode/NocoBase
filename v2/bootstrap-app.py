"""Shared fresh V2 application initialization, using only official CLI operations.

The caller provisions an empty dedicated PostgreSQL database and a non-root
account. This component does not install OS packages or expose a listener.
Never run it against an existing application or database.
"""
import argparse
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent

def fresh_paths(app, runtime, storage):
    paths = [app, runtime, storage]
    for path in paths:
        if not path.is_absolute() or path.parent.resolve(strict=True) != path.parent:
            raise ValueError("Use absolute paths under existing real directories")
        if path.exists() or path.is_symlink():
            raise ValueError("Fresh path required: " + path.name)
    for i, first in enumerate(paths):
        for second in paths[i + 1:]:
            if first == second or first in second.parents or second in first.parents:
                raise ValueError("Application, runtime and storage paths must be separate")
    # The generator manifest includes the project name, so preserve the
    # name used by the reviewed lockfile even in a versioned release directory.
    if app.name != "app":
        raise ValueError("Generated application directory must be named app")

def clean_environment():
    # Keep deployment credentials and arbitrary APP/DB overrides away from
    # generator/package lifecycle scripts. No inherited NODE_OPTIONS or tokens.
    keys = ("PATH", "HOME", "LANG", "LC_ALL", "TZ", "CI", "SSL_CERT_FILE",
            "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS")
    env = {key: os.environ[key] for key in keys if key in os.environ}
    env["PATH"] = env.get("PATH", "/usr/bin:/bin")
    return env

def checked(command, cwd, env, stage, timeout=600):
    print(stage, flush=True)
    result = subprocess.run(command, cwd=cwd, env=env, capture_output=True,
                            text=True, timeout=timeout)
    if result.returncode:
        # CLI output may contain credentials, don't put raw output in CI.
        raise RuntimeError(f"{stage} failed (exit {result.returncode})")
    return result.stdout

def validate_inputs(database, user, port, db_password, root_password):
    for value in (database, user):
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,62}", value):
            raise ValueError("Invalid PostgreSQL identifier")
    if not 1024 <= port <= 65535:
        raise ValueError("Invalid application port")
    for value in (db_password, root_password):
        if not re.fullmatch(r"[a-f0-9]{32,128}", value):
            raise ValueError("Expected generated hexadecimal secret")
    if db_password == root_password:
        raise ValueError("Database and initial administrator secrets must differ")

def verify_empty_db(database, user, password, cwd, env):
    # Read-only query to ensure the actual local TCP database is empty,
    # UTF8, PostgreSQL 17 and owned by the intended unprivileged login.
    sql = """SELECT current_database(), current_user, current_setting('server_encoding'),
    current_setting('server_version_num'), (d.datdba = r.oid)::text,
    (r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls)::text,
    (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
       WHERE n.nspname NOT IN ('pg_catalog','information_schema')
         AND n.nspname NOT LIKE 'pg_toast%' AND n.nspname NOT LIKE 'pg_temp_%'
         AND c.relkind IN ('r','p','v','m','S','f'))
    FROM pg_database d, pg_roles r
    WHERE d.datname=current_database() AND r.rolname=current_user"""
    result = checked(["psql", "-XAt", "-w", "-v", "ON_ERROR_STOP=1",
                      "-h", "127.0.0.1", "-p", "5432", "-d", database,
                      "-U", user, "-c", sql], cwd, dict(env, PGPASSWORD=password),
                     "Verify empty PostgreSQL database", timeout=30)
    fields = result.strip().split("|")
    if (len(fields) != 7 or fields[:3] != [database, user, "UTF8"]
            or not re.fullmatch(r"17[0-9]{4}", fields[3])
            or fields[4:] != ["true", "false", "0"]):
        raise ValueError("Database is not an empty dedicated UTF8 PostgreSQL 17 database")

def runtime_values(database, user, port, db_password, root_password):
    return {
        "APP_ENV": "production",
        "APP_HOST": "127.0.0.1",
        "APP_PORT": str(port),
        "APP_KEY": secrets.token_hex(64),
        "API_BASE_PATH": "/api/",
        "DB_DIALECT": "postgres",
        "DB_HOST": "127.0.0.1",
        "DB_PORT": "5432",
        "DB_DATABASE": database,
        "DB_USER": user,
        "DB_PASSWORD": db_password,
        "DB_LOGGING": "off",
        "INIT_ROOT_USERNAME": "nocobase",
        "INIT_ROOT_EMAIL": "admin@nocobase.com",
        "INIT_ROOT_NICKNAME": "Administrator",
        "INIT_ROOT_PASSWORD": root_password,
    }

def write_runtime(path, values, *, replace=False):
    data = "".join(f"{key}={value}\n" for key, value in values.items())
    if not replace:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as out:
            out.write(data)
        return
    # Atomic replacement in the same directory; no partially written secret file.
    fd, temp = tempfile.mkstemp(prefix=".runtime-", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as out:
            out.write(data)
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--app", type=Path, required=True)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--storage", type=Path, required=True)
    parser.add_argument("--database", required=True)
    parser.add_argument("--db-user", required=True)
    parser.add_argument("--port", type=int, default=13000)
    args = parser.parse_args()
    if os.geteuid() == 0:
        raise ValueError("Run as a dedicated non-root application user")
    os.umask(0o077)
    fresh_paths(args.app, args.runtime, args.storage)
    db_password = os.environ["DB_PASSWORD"]
    root_password = os.environ["INIT_ROOT_PASSWORD"]
    validate_inputs(args.database, args.db_user, args.port, db_password, root_password)
    env = clean_environment()
    verify_empty_db(args.database, args.db_user, db_password, args.app.parent, env)
    version = (HERE / "PLATFORM_VERSION").read_text().strip()
    if not re.fullmatch(r"2\.[0-9]+\.[0-9]+", version):
        raise ValueError("Expected pinned stable V2 version")
    checked(["npx", "--yes", "create-nocobase-app@" + version,
             "app", "-d", "postgres", "--skip-dev-dependencies"],
            args.app.parent, env, "Generate native NocoBase application")
    # The upstream template includes a default administrator password.
    # Remove it before installing dependencies or exposing the application.
    generated = args.app / ".env"
    if not generated.is_file() or generated.is_symlink():
        raise ValueError("Unexpected generated environment file")
    generated.unlink()
    checked(["bash", str(HERE / "install-locked-dependencies.sh"), str(args.app)],
            args.app.parent, env, "Install reviewed dependencies")
    args.storage.mkdir(mode=0o700)
    values = runtime_values(args.database, args.db_user, args.port, db_password, root_password)
    write_runtime(args.runtime, values)
    app_env = dict(env, APP_ENV_PATH=str(args.runtime), STORAGE_PATH=str(args.storage))
    checked(["yarn", "nocobase", "install", "--lang=ru-RU"], args.app,
            app_env, "Initialize native database")
    checked(["python3", str(HERE / "configure-plugins.py"), "--app", str(args.app),
             "--fresh-install"], args.app, app_env, "Apply native plugin profile")
    # Keep APP_KEY and DB password, drop the bootstrap administrator secret.
    del values["INIT_ROOT_PASSWORD"]
    write_runtime(args.runtime, values, replace=True)
    print("Fresh V2 initialized; no public listener started", flush=True)

if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        sys.exit(str(error))
