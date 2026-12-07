"""CI-only repeated native collection modeling on the isolated lifecycle clone."""
import importlib.util
import os
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
UNIT = 'otkrytie-period-model-ci.service'
PORT = 13002


def load_module(name, filename):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def registry_names(model):
    names = tuple(entry[0] for entry in model.REGISTRIES)
    if (not names or len(set(names)) != len(names) or
            not all(isinstance(name, str) and re.fullmatch(r'school[A-Z][A-Za-z0-9]*', name) for name in names)):
        raise ValueError('Unexpected school registry inventory')
    return names


def snapshot(pg, names):
    # Only fixed, validated native collection identifiers from the source model.
    if not names or len(set(names)) != len(names) or not all(
            isinstance(name, str) and re.fullmatch(r'school[A-Z][A-Za-z0-9]*', name) for name in names):
        raise ValueError('Unexpected snapshot inventory')
    return {name: pg(f'''SELECT count(*),md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM public."{name}" t;''') for name in names}


def apply_collections(model, api):
    registry_names(model)
    for entry in model.REGISTRIES:
        definition = model.collection(*entry)
        model.verify_collection(definition, api.call('collections:apply', definition))


def verify_reapply(pg, apply, *, names, catalog_query, bad_update):
    before = snapshot(pg, names)
    catalog = pg(catalog_query)
    if not catalog:
        raise ValueError('Missing installed CHECK evidence')
    apply()
    if pg(catalog_query) != catalog or snapshot(pg, names) != before:
        raise ValueError('Native collection apply changed constraints or school records')
    pg(bad_update, expected=('23514', 'ck_school_period'))
    if pg(catalog_query) != catalog or snapshot(pg, names) != before:
        raise ValueError('Post-apply rejected mutation changed evidence')
    print('CORE/EDU/HR/SOC: repeated native collections:apply preserved CHECK and school records')


def check_profile(pg, profile):
    _, required, excluded = profile.load_profile()
    raw = pg('SELECT "packageName",enabled FROM public."applicationPlugins" ORDER BY "packageName";')
    inventory = {}
    for line in raw.decode('utf-8').splitlines():
        name, sep, enabled = line.partition('|')
        if not sep or not name or enabled not in ('t', 'f') or name in inventory:
            raise ValueError('Unexpected clone plugin inventory')
        inventory[name] = enabled == 't'
    missing, unexpected = profile.plan(inventory, required, excluded)
    if missing or unexpected:
        raise ValueError('Clone plugin profile mismatch before server startup')


def server_command(root):
    app = root / 'app'
    return ['sudo', 'systemd-run', '--quiet', '--collect', '--unit=' + UNIT,
            '--uid=' + str(os.getuid()), '--gid=' + str(os.getgid()),
            '--working-directory=' + str(app), '--property=IPAddressDeny=any',
            '--property=IPAddressAllow=localhost', '--property=NoNewPrivileges=yes',
            '--property=CapabilityBoundingSet=', '--property=PrivateTmp=yes',
            '--property=ProtectSystem=strict', '--property=ReadWritePaths=' + str(root),
            '--property=RuntimeMaxSec=300', '--property=UMask=0077',
            '--property=KillMode=control-group', '/usr/bin/env', '-i',
            'PATH=' + os.environ['PATH'], 'HOME=' + str(root / 'home'),
            'APP_ENV_PATH=' + str(root / 'runtime.env'), 'STORAGE_PATH=' + str(root / 'storage'),
            'APP_ENV=production', 'APP_HOST=127.0.0.1', 'APP_PORT=13002', 'CI=true',
            'node', str(app / 'node_modules/@nocobase/cli-v1/bin/index.js'), 'start', '--launch-mode', 'node']


def reapply_on_clone(root, native, pg, model):
    # Caller is the guarded lifecycle fixture; repeat the exact clone contract
    # before starting a listener. Never start the original app or another DB.
    if (os.environ.get('GITHUB_ACTIONS'), os.environ.get('RUNNER_ENVIRONMENT')) != ('true', 'github-hosted') or os.geteuid() == 0:
        raise ValueError('Disposable non-root GitHub runner only')
    root = Path(root).resolve(strict=True)
    if root.name != 'period-lifecycle' or root.parent.parent != Path('/opt') or not root.parent.name.startswith('otkrytie-v2-ci.'):
        raise ValueError('Unexpected lifecycle clone path')
    env = dict(line.split('=', 1) for line in (root / 'runtime.env').read_text().splitlines())
    expected = {'DB_DATABASE': 'otkrytie_v2_period_lifecycle', 'DB_USER': 'otkrytie_v2_ci',
                'DB_HOST': '127.0.0.1', 'DB_PORT': '5432', 'APP_HOST': '127.0.0.1', 'APP_PORT': '13002'}
    if any(env.get(key) != value for key, value in expected.items()):
        raise ValueError('Unexpected lifecycle clone runtime')
    for port in (13000, PORT):
        if native.run(['ss', '-H', '-ltn', f'sport = :{port}'], capture=True).strip():
            raise ValueError('Source or clone listener already running')
    check_profile(pg, load_module('period_plugin_profile', 'configure-plugins.py'))
    if native.run(['sudo', 'systemctl', 'is-active', '--quiet', UNIT], expected=None).returncode == 0:
        raise ValueError('Lifecycle clone service already active')
    try:
        native.run(server_command(root))
        native.run([sys.executable, str(HERE / 'api-readiness.py'), '--port', str(PORT), '--wait', '120'], timeout=150)
        native.run(['sudo', 'systemctl', 'is-active', '--quiet', UNIT])
        api = model.Api('127.0.0.1', PORT, None, None, synthetic=True)
        apply_collections(model, api)
    finally:
        native.run(['sudo', 'systemctl', 'stop', UNIT], expected=None)
        if (native.run(['sudo', 'systemctl', 'is-active', '--quiet', UNIT], expected=None).returncode == 0 or
                native.run(['ss', '-H', '-ltn', f'sport = :{PORT}'], capture=True).strip()):
            raise ValueError('Lifecycle clone service did not stop')
