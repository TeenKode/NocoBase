"""Independent physical witness for the private, read-only installed npm command."""
from collections import Counter, defaultdict
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from enum import Enum
import hashlib
import json
import os
from pathlib import Path
import re
import select
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
COMMAND = ROOT / 'scripts/installed_npm_inventory.py'
PREFIX = 'teenkode:nocobase:installed-npm:'
ROOT_APP = ('@nocobase/app', '2.2.53')
EXPECTED = (1086, 896, 190, 967)
PINS = {
    'package.json': '27d97a894ec5b80cd9377c962a7121bf0cfee88ca66d4279852476d630780757',
    'yarn.lock': 'b64b58f57a0cb841b7ed19bd33da73dc5b1f1c04a9c2646750a5f5bfe8f83c2a',
}
FIXED_ENV = {'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8'}


class Fault(Enum):
    HOSTED_CONTEXT = 'hosted-context'
    PRIVATE_WORKDIR = 'private-workdir'
    LISTENER_QUERY = 'listener-query'
    LISTENER_PRESENT = 'listener-present'
    ROOT_INPUT_SETUP = 'root-input-setup'
    FIXTURE_PATHS = 'fixture-paths'
    PHYSICAL_FIND = 'physical-find'
    PHYSICAL_LAYOUT = 'physical-layout'
    PHYSICAL_MANIFEST = 'physical-manifest'
    CENSUS_SLOT_COUNT = 'census-slot-count'
    CENSUS_ORDINARY_COUNT = 'census-ordinary-count'
    CENSUS_BUNDLED_COUNT = 'census-bundled-count'
    CENSUS_COMPONENT_COUNT = 'census-component-count'
    CENSUS_FIXED_CONTROLS = 'census-fixed-controls'
    ARTIFACT_PINS = 'artifact-pins'
    LOCK_ONLY_CONTROL = 'lock-only-control'
    PRIVATE_OUTPUT_LIFECYCLE = 'private-output-lifecycle'
    INVENTORY_EXECUTION = 'inventory-execution'
    INVENTORY_RESPONSE = 'inventory-response'
    CLI_LAYOUT_REFUSAL = 'cli-layout-refusal'
    CLI_MANIFEST_REFUSAL = 'cli-manifest-refusal'
    CLI_PIN_REFUSAL = 'cli-pin-refusal'
    CLI_IDENTITY_REFUSAL = 'cli-identity-refusal'
    CLI_BOUNDS_REFUSAL = 'cli-bounds-refusal'
    CLI_CHANGED_INPUT = 'cli-changed-input'
    CLI_PRIVATE_OUTPUT = 'cli-private-output'
    OUTPUT_FILE = 'output-file'
    OUTPUT_PROJECTION = 'output-projection'
    REPEATABILITY = 'repeatability'
    PATH_IDENTITY = 'path-identity'
    SOURCE_STABILITY = 'source-stability'
    INTERNAL = 'internal'


# Not a regex or format string fed with process output. Only exact fixed
# child errors defined by the pinned product map to predefined categories.
# Any extension or suffix remains indistinguishable from generic failure.
CHILD_FAULTS = {
    b'Installed npm inventory: ' + reason + b'\n': code
    for code, reasons in (
        (Fault.CLI_MANIFEST_REFUSAL, (
            b'missing_or_unsafe_package_manifest', b'duplicate_manifest_field', b'invalid_manifest_json',
            b'conflicting_installed_declaration')),
        (Fault.CLI_PIN_REFUSAL, (
            b'missing_or_unsafe_artifact_input', b'installed_artifact_pin_drift', b'invalid_reviewed_pin',
            b'invalid_reviewed_lock', b'wrong_platform_pin', b'installed_lock_identity_drift',
            b'direct_dependency_pin_drift', b'required_direct_package_missing')),
        (Fault.CLI_IDENTITY_REFUSAL, (
            b'installed_package_identity_drift', b'invalid_npm_package_slot', b'invalid_npm_scope',
            b'empty_npm_scope', b'native_app_component_missing')),
        (Fault.CLI_BOUNDS_REFUSAL, (
            b'directory_path_bound', b'installed_tree_entry_bound', b'installed_manifest_byte_bound',
            b'installed_nesting_bound', b'manifest_structure_bound', b'inventory_output_bound')),
        (Fault.CLI_CHANGED_INPUT, (
            b'input_changed_during_read', b'input_changed_during_scan', b'input_or_output_boundary_changed')),
        (Fault.CLI_PRIVATE_OUTPUT, (
            b'private_output_outside_app_required', b'output_exists', b'output_published_sync_uncertain',
            b'output_write_failed')),
    )
    for reason in reasons
}

# Closed product layout protocol. These are role/type buckets, not names of
# packages, actual file modes, credentials or paths. No prefix parsing of
# stderr, unexpected pairs, suffixes, or even additional lines are accepted.
CUSTODY = frozenset({'device', 'owner', 'writable'})
DIRECTORY = CUSTODY | {'alias', 'open', 'seen-symlink', 'seen-regular', 'seen-special'}
LAYOUT_PROTOCOL = {
    'source-ancestor': {'alias'},
    'pin-ancestor': {'alias'},
    'output-ancestor': {'alias'},
    'reviewed-pin': CUSTODY,
    'root-input': CUSTODY,
    'app-root': CUSTODY,
    'module-plane': DIRECTORY | {'absent'},
    'package-dir': DIRECTORY | {'absent'},
    'package-manifest': CUSTODY,
    'npm-scope': DIRECTORY | {'absent'},
    'dist-dir': DIRECTORY,
    'bin-scaffold': DIRECTORY | {'absent'},
    'pnpm-scaffold': DIRECTORY | {'absent'},
    'yarn-marker': CUSTODY | {'seen-symlink', 'seen-special'},
}
LAYOUT_DETAILS = frozenset(f'{role}:{problem}' for role, problems in LAYOUT_PROTOCOL.items() for problem in problems)
LAYOUT_RESPONSES = {f'Installed npm inventory: layout:{detail}\n'.encode('ascii'): detail for detail in LAYOUT_DETAILS}

EXPECTED_ERRORS = (OSError, ValueError, TypeError, LookupError, AttributeError, RuntimeError,
                   ImportError, SyntaxError, subprocess.SubprocessError)


class StageRefused(ValueError):
    def __init__(self, code: Fault, layout_detail=None):
        # Only a typed code plus an optional already fixed layout role/reason
        # can be published by the entry point.
        super().__init__(code.value)
        self.code = code
        self.layout_detail = layout_detail


class SetupPhase(Enum):
    INITIAL = 'initial'
    AFTER_APP_MODE = 'after-app-mode'
    AFTER_MODE = 'after-mode'
    FINAL = 'final'
    MARKER_INITIAL = 'marker-initial'
    MARKER_AFTER = 'marker-after'


class SetupReason(Enum):
    SCOPE = 'scope'
    STAGING_OPEN = 'staging-open'
    STAGING_OWNER = 'staging-owner'
    STAGING_MODE = 'staging-mode'
    APP_OPEN = 'app-open'
    APP_OWNER = 'app-owner'
    APP_DEVICE = 'app-device'
    APP_ALIAS = 'app-alias'
    APP_SPECIAL_BITS = 'app-special-bits'
    APP_CHMOD_DENIED = 'app-chmod-denied'
    APP_CHMOD_IO = 'app-chmod-io'
    APP_AFTER_IDENTITY = 'app-after-identity'
    APP_AFTER_MODE = 'app-after-mode'
    STAGING_BINDING = 'staging-binding'
    APP_BINDING = 'app-binding'
    INPUT_OPEN = 'input-open'
    INPUT_STAT = 'input-stat'
    INPUT_TYPE = 'input-type'
    INPUT_OWNER = 'input-owner'
    INPUT_DEVICE = 'input-device'
    INPUT_LINKS = 'input-links'
    INPUT_SIZE = 'input-size'
    INPUT_OWNER_READ = 'input-owner-read'
    INPUT_EXECUTE = 'input-execute'
    INPUT_SPECIAL_BITS = 'input-special-bits'
    INPUT_READ = 'input-read'
    INPUT_LENGTH = 'input-length'
    INPUT_DIGEST = 'input-digest'
    INPUT_DESCRIPTOR = 'input-descriptor'
    INPUT_BINDING = 'input-binding'
    BEFORE_PAIR_BINDING = 'before-pair-binding'
    BEFORE_CHMOD_BINDING = 'before-chmod-binding'
    CHMOD_DENIED = 'chmod-denied'
    CHMOD_IO = 'chmod-io'
    AFTER_IDENTITY = 'after-identity'
    AFTER_MODE = 'after-mode'
    AFTER_NOOP_CHANGED = 'after-noop-changed'
    FINAL_STAMP = 'final-stamp'
    MARKER_PLANE_OPEN = 'marker-plane-open'
    MARKER_PLANE_CUSTODY = 'marker-plane-custody'
    MARKER_PLANE_BINDING = 'marker-plane-binding'


class SetupRefused(StageRefused):
    def __init__(self, reason: SetupReason, phase: SetupPhase | None = None):
        super().__init__(Fault.ROOT_INPUT_SETUP)
        self.reason = reason
        self.phase = phase


@contextmanager
def setup_io(reason, phase=None):
    try:
        yield
    except StageRefused:
        raise
    except EXPECTED_ERRORS:
        raise SetupRefused(reason, phase) from None


def setup_check(value, reason, phase=None):
    if not value:
        raise SetupRefused(reason, phase)


@contextmanager
def stage(code):
    try:
        yield
    except StageRefused:
        raise
    except EXPECTED_ERRORS:
        raise StageRefused(code) from None


def child_response(result):
    if result.returncode == 0 and result.stderr == b'' and 0 < len(result.stdout) <= 512:
        return
    if result.returncode == 1 and result.stdout == b'':
        detail = LAYOUT_RESPONSES.get(result.stderr)
        if detail is not None:
            raise StageRefused(Fault.CLI_LAYOUT_REFUSAL, detail)
        raise StageRefused(CHILD_FAULTS.get(result.stderr, Fault.INVENTORY_RESPONSE))
    raise StageRefused(Fault.INVENTORY_RESPONSE)


def require(value, reason):
    if not value:
        raise ValueError('Installed npm witness: ' + reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def unique(data):
    def pairs(items):
        result = dict(items)
        require(len(items) == len(result), 'unexpected duplicate independent JSON key')
        return result
    return json.loads(data.decode('utf-8'), object_pairs_hook=pairs)


def read(root, cap):
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
    with os.fdopen(os.open(root, flags), 'rb') as f:
        info = os.fstat(f.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= cap,
                'not a bounded regular audited file')
        raw = f.read(cap + 1)
        require(len(raw) == info.st_size, 'independent read length differs')
    return raw


def bounded_find(directory):
    # An independently rooted physical traversal (GNU find -P/-xdev), not the
    # scanner's node_modules/dist recursion. Only paths in the local pipe;
    # they are never printed, returned as a public field, or uploaded.
    cap = 2 * 1024**2
    proc = subprocess.Popen(['/usr/bin/find', '-P', str(directory), '-xdev', '-type', 'f',
                             '-name', 'package.json', '-print0'],
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=FIXED_ENV)
    output = bytearray()
    try:
        until = time.monotonic() + 30
        fd = proc.stdout.fileno()
        while True:
            remaining = until - time.monotonic()
            require(remaining > 0 and bool(select.select([fd], [], [], remaining)[0]), 'independent traversal deadline')
            part = os.read(fd, min(64 * 1024, cap + 1 - len(output)))
            if not part:
                break
            output.extend(part)
            require(len(output) <= cap, 'independent path projection bound')
        require(proc.wait(timeout=3) == 0 and output.endswith(b'\0'), 'independent traversal refused')
    finally:
        proc.stdout.close()
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
    return [Path(os.fsdecode(p)) for p in bytes(output[:-1]).split(b'\0')]


def package_slot(parts):
    # Independent file-to-install-plane predicate. The broad traversal includes
    # private-package test paths and vendor files; only physical files of this
    # shape can be npm package-root manifests. Compare the complete path set.
    return len(parts) >= 3 and parts[-1] == 'package.json' and (
        parts[-3] == 'node_modules' or
        len(parts) >= 4 and parts[-4] == 'node_modules' and parts[-3].startswith('@'))


def location(parts):
    i = 0
    bundled = False
    while i < len(parts) and parts[i] == 'node_modules':
        i += 1
        if i < len(parts) and parts[i].startswith('@'):
            i += 1
        if i >= len(parts):
            break
        i += 1
        if i == len(parts) - 1 and parts[i] == 'package.json':
            return bundled
        if parts[i:i+2] == ('dist', 'node_modules'):
            bundled = True
            i += 1
    raise ValueError('Installed npm witness: eligible physical manifest outside reviewed install planes')


def independent(app):
    files, counts, declarations = {}, Counter(), defaultdict(set)
    with stage(Fault.PHYSICAL_FIND):
        discovered_files = bounded_find(app / 'node_modules')
    with stage(Fault.PHYSICAL_MANIFEST):
        for discovered in discovered_files:
            parts = discovered.relative_to(app).parts
            if not package_slot(parts):
                continue
            raw = read(discovered, 256 * 1024)
            metadata = unique(raw)
            identity = (metadata.get('name'), metadata.get('version'))
            require(all(type(e) is str for e in identity) and parts not in files, 'independent physical manifest differs')
            with stage(Fault.PHYSICAL_LAYOUT):
                kind = location(parts)
            files[parts] = identity, kind, sha(raw)
            counts[identity, kind] += 1
            declarations[identity].add(json.dumps({k: metadata[k] for k in ('license', 'licenses') if k in metadata},
                                                 sort_keys=True, ensure_ascii=True))
        require(all(len(items) == 1 for items in declarations.values()), 'independent declared-license conflict')
    return files, counts, declarations


def check_bom(raw, counts, declarations):
    doc = unique(raw)
    app_ref = 'pkg:npm/%40nocobase/app@2.2.53'
    require(type(doc) is dict and doc.keys() == {'bomFormat', 'specVersion', 'version', 'metadata', 'components', 'compositions'}
            and doc['bomFormat'] == 'CycloneDX' and doc['specVersion'] == '1.6'
            and type(doc['version']) is int and doc['version'] == 1
            and doc['compositions'] == [{'aggregate': 'incomplete', 'assemblies': [app_ref]}]
            and doc['metadata'] == {'properties': [
                {'name': PREFIX + 'app-manifest-sha256', 'value': PINS['package.json']},
                {'name': PREFIX + 'yarn-lock-sha256', 'value': PINS['yarn.lock']},
                {'name': PREFIX + 'opaque-bundled-pnpm-roots', 'value': '3'}]},
            'not the scoped incomplete 1.6 inventory')
    actual = {}
    review = 0
    require(type(doc['components']) is list, 'missing installed components')
    for row in doc['components']:
        require(type(row) is dict and row.keys() in ({'type', 'name', 'version', 'purl', 'bom-ref', 'properties'},
            {'type', 'name', 'version', 'purl', 'bom-ref', 'properties', 'licenses'}),
            'unexpected metadata outside allowed CycloneDX component projection')
        identity = row['name'], row['version']
        require(all(type(p) is str for p in identity) and identity in declarations and identity not in actual,
                'component absent physically or duplicated')
        # Independent canonical syntax: scope and version are escaped separately.
        ref = 'pkg:npm/' + '/'.join(quote(segment, safe='') for segment in identity[0].split('/'))
        ref += '@' + quote(identity[1], safe='')
        require(row['purl'] == row['bom-ref'] == ref
                and row['type'] == ('application' if identity == ROOT_APP else 'library'), 'wrong canonical PURL or type')
        slots = [{'name': PREFIX + 'ordinary-slots', 'value': str(counts[identity, False])},
                 {'name': PREFIX + 'bundled-dist-slots', 'value': str(counts[identity, True])}]
        declared = json.loads(next(iter(declarations[identity])))
        props = row['properties']
        if 'licenses' in row:
            value = declared.get('license')
            require(declared.keys() == {'license'} and type(value) is str and value not in ('', 'UNLICENSED')
                    and row['licenses'] == [{'license': {'id': value, 'acknowledgement': 'declared'}}]
                    and re.fullmatch(r'[A-Za-z0-9.-]+', value) and props == slots,
                    'license was inferred, changed or embellished from installed metadata')
        else:
            review += 1
            want = declared.get('license')
            reason = ('legacy_or_multiple' if 'licenses' in declared or
                      (want is not None and type(want) is not str) else
                      'no_declaration' if want is None or want == '' else
                      'explicit_unlicensed_declaration' if want == 'UNLICENSED' else 'unreviewed_declaration')
            require(props == [*slots, {'name': PREFIX + 'license-review', 'value': reason}],
                    'missing fixed license-review reason')
        actual[identity] = ref
    require(actual.keys() == declarations.keys() and list(actual) == sorted(actual)
            and len(set(actual.values())) == len(actual) and review == 25,
            'not exactly the realized installed identities or expected declared-review cases')
    return review


def exact_census(before, counts, declarations):
    actual = (len(before), sum(n for (_, dist), n in counts.items() if not dist),
              sum(n for (_, dist), n in counts.items() if dist), len(declarations))
    faults = (Fault.CENSUS_SLOT_COUNT, Fault.CENSUS_ORDINARY_COUNT,
              Fault.CENSUS_BUNDLED_COUNT, Fault.CENSUS_COMPONENT_COUNT)
    for observed, expected, code in zip(actual, EXPECTED, faults, strict=True):
        if observed != expected:
            raise StageRefused(code)
    with stage(Fault.CENSUS_FIXED_CONTROLS):
        require(counts[ROOT_APP, False] == 1 and counts[('exceljs', '4.4.0'), True] == 2
                and counts[('xlsx', '0.20.3'), False] == counts[('xlsx', '0.20.3'), True] == 1
                and {'7.6.0', '7.7.1', '7.8.6'} == {v for n, v in declarations if n == 'semver'}
                and sum(not counts[identity, False] for identity in declarations) == 97,
                'nested, repeated, vendor-only or actual stock app controls differ')


def verify(app, staging):
    with stage(Fault.FIXTURE_PATHS):
        require(app.is_absolute() and app.resolve(strict=True) == app and app.name == 'app'
                and staging.is_absolute() and staging.resolve(strict=True) == staging
                and not staging.is_relative_to(app), 'wrong approved local fixture boundary')
    before, counts, declarations = independent(app)
    exact_census(before, counts, declarations)
    with stage(Fault.ARTIFACT_PINS):
        for leaf, expected in PINS.items():
            require(sha(read(app / leaf, 4 * 1024**2)) == expected, 'independent installed artifact pin drift')
    with stage(Fault.LOCK_ONLY_CONTROL):
        lock = read(app / 'yarn.lock', 4 * 1024**2)
        require(b'fsevents@' in lock and not any(n == 'fsevents' for n, _ in declarations),
                'real lock-only Linux optional dependency witness missing')
    with stage(Fault.PRIVATE_OUTPUT_LIFECYCLE), tempfile.TemporaryDirectory(prefix='installed-npm-ci-', dir=staging) as dest:
        out = Path(dest)
        blobs, summaries = [], []
        for name in ('one-private.cdx.json', 'second-private.cdx.json'):
            target = out / name
            with stage(Fault.INVENTORY_EXECUTION):
                result = subprocess.run([sys.executable, '-I', '-B', str(COMMAND),
                                         '--app', str(app), '--output', str(target)],
                                        cwd=out, timeout=25, env=FIXED_ENV, capture_output=True, check=False)
            child_response(result)
            with stage(Fault.OUTPUT_FILE):
                metadata = target.lstat()
                require(metadata.st_uid == os.geteuid() and stat.S_IMODE(metadata.st_mode) == 0o600,
                        'private output ownership or mode differs')
                blob = read(target, 4 * 1024**2)
            with stage(Fault.OUTPUT_PROJECTION):
                review = check_bom(blob, counts, declarations)
                blobs.append(blob)
                summaries.append(unique(result.stdout))
        with stage(Fault.REPEATABILITY):
            require(blobs[0] == blobs[1]
                    and all(s == {'components': 967, 'installedCopies': 1086, 'bundledCopies': 190,
                                  'needsLicenseReview': review, 'bomSha256': sha(blobs[0])} for s in summaries),
                    'two independent CLI writes or their aggregate receipts differ')
        # Direct path identity comparison inside the private witness only, not an
        # output field. A count-balanced replacement or hidden omission is red.
        # This separate projection complements the file-based CLI comparison.
        with stage(Fault.PATH_IDENTITY):
            sys.path.insert(0, str(COMMAND.parent))
            import installed_npm_inventory as scanner
            with scanner.absolute_dir(app) as (fd, _):
                pins = scanner.load_pin(fd)
                located, opaque = scanner.Walk(fd, pins).scan()
            located = {path: ((record.name, record.version), record.bundled) for path, record in located.items()}
            require(opaque == 3 and located == {path: (identity, origin) for path, (identity, origin, _) in before.items()},
                    'scanner and independent physical path+identity inventories differ')
        with stage(Fault.SOURCE_STABILITY):
            after, _, _ = independent(app)
            require(before == after and all(sha(read(app / leaf, 4 * 1024**2)) == digest for leaf, digest in PINS.items()),
                    'private audit changed the frozen generated input')
        digest = sha(blobs[0])
    print(f'SEC-04: 1086 real slots / 967 components / 190 bundled / 25 declaration reviews; exact independent '
          f'locations, two identical private files and unchanged input; SHA256 {digest}', flush=True)


ROOT_SOURCE_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
ROOT_SOURCE_FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
ROOT_SOURCE_LIMIT = 4 * 1024**2


def entry_identity(info):
    # fchmod may change mode and ctime, but none of these fields.
    return (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_nlink, info.st_size, info.st_mtime_ns)


def entry_stamp(info):
    return entry_identity(info), info.st_mode, info.st_ctime_ns


def verified_input(app, name, descriptor, uid, device, digest, phase):
    with setup_io(SetupReason.INPUT_STAT, phase):
        info = os.fstat(descriptor)
        mode = stat.S_IMODE(info.st_mode)
    setup_check(stat.S_ISREG(info.st_mode), SetupReason.INPUT_TYPE, phase)
    setup_check(info.st_uid == uid, SetupReason.INPUT_OWNER, phase)
    setup_check(info.st_dev == device, SetupReason.INPUT_DEVICE, phase)
    setup_check(info.st_nlink == 1, SetupReason.INPUT_LINKS, phase)
    setup_check(0 < info.st_size <= ROOT_SOURCE_LIMIT, SetupReason.INPUT_SIZE, phase)
    setup_check(bool(mode & 0o400), SetupReason.INPUT_OWNER_READ, phase)
    setup_check(not mode & 0o111, SetupReason.INPUT_EXECUTE, phase)
    setup_check(not mode & 0o7000, SetupReason.INPUT_SPECIAL_BITS, phase)
    with setup_io(SetupReason.INPUT_READ, phase), os.fdopen(descriptor, 'rb', closefd=False) as file:
        file.seek(0)
        raw = file.read(ROOT_SOURCE_LIMIT + 1)
    stamp = entry_stamp(info)
    setup_check(len(raw) == info.st_size, SetupReason.INPUT_LENGTH, phase)
    setup_check(sha(raw) == digest, SetupReason.INPUT_DIGEST, phase)
    with setup_io(SetupReason.INPUT_DESCRIPTOR, phase):
        setup_check(entry_stamp(os.fstat(descriptor)) == stamp, SetupReason.INPUT_DESCRIPTOR, phase)
    with setup_io(SetupReason.INPUT_BINDING, phase):
        setup_check(entry_stamp(os.stat(name, dir_fd=app, follow_symlinks=False)) == stamp,
                    SetupReason.INPUT_BINDING, phase)
    return info


def tighten_mode(descriptor, target, failure, denied, phase=None):
    with setup_io(failure, phase):
        try:
            os.fchmod(descriptor, target)
        except PermissionError:
            raise SetupRefused(denied, phase) from None


@dataclass(frozen=True, repr=False)
class GeneratedBinding:
    work: tuple
    app: tuple
    pins: tuple


def prepare_generated_root_inputs(work):
    """CI setup only; called after the hosted, private-workdir and idle-listener gates."""
    with stage(Fault.ROOT_INPUT_SETUP), ExitStack() as descriptors:
        with setup_io(SetupReason.SCOPE):
            uid = os.geteuid()
            setup_check(uid != 0 and work.is_absolute() and work.resolve(strict=True) == work
                        and PINS.keys() == {'package.json', 'yarn.lock'}, SetupReason.SCOPE)
        with setup_io(SetupReason.STAGING_OPEN):
            outer = os.open(work, ROOT_SOURCE_DIR)
            descriptors.callback(os.close, outer)
            top = os.fstat(outer)
        setup_check(top.st_uid == uid, SetupReason.STAGING_OWNER)
        setup_check(stat.S_IMODE(top.st_mode) == 0o700, SetupReason.STAGING_MODE)
        with setup_io(SetupReason.APP_OPEN):
            app = os.open('app', ROOT_SOURCE_DIR, dir_fd=outer)
            descriptors.callback(os.close, app)
            root = os.fstat(app)
        setup_check(stat.S_ISDIR(root.st_mode), SetupReason.APP_OPEN)
        setup_check(root.st_uid == uid, SetupReason.APP_OWNER)
        setup_check(root.st_dev == top.st_dev, SetupReason.APP_DEVICE)
        setup_check(root.st_ino != top.st_ino, SetupReason.APP_ALIAS)
        app_mode = stat.S_IMODE(root.st_mode)
        app_target = app_mode & ~0o022
        # Do not ask the kernel to change an exceptional writable directory
        # mode; fchmod can otherwise drop unrelated special bits (e.g. SGID).
        setup_check(app_mode == app_target or not app_mode & 0o7000, SetupReason.APP_SPECIAL_BITS)

        def check_parents():
            with setup_io(SetupReason.STAGING_BINDING):
                setup_check(entry_stamp(os.fstat(outer)) == entry_stamp(os.stat(work, follow_symlinks=False))
                            == entry_stamp(top), SetupReason.STAGING_BINDING)
            with setup_io(SetupReason.APP_BINDING):
                setup_check(entry_stamp(os.fstat(app)) == entry_stamp(os.stat('app', dir_fd=outer, follow_symlinks=False))
                            == entry_stamp(root), SetupReason.APP_BINDING)

        def check_input_start(leaf, fd, initial, reason):
            with setup_io(reason):
                setup_check(entry_stamp(os.fstat(fd)) == entry_stamp(os.stat(leaf, dir_fd=app, follow_symlinks=False))
                            == entry_stamp(initial), reason)

        files = []
        for leaf, digest in PINS.items():
            with setup_io(SetupReason.INPUT_OPEN, SetupPhase.INITIAL):
                fd = os.open(leaf, ROOT_SOURCE_FILE, dir_fd=app)
                descriptors.callback(os.close, fd)
            initial = verified_input(app, leaf, fd, uid, root.st_dev, digest, SetupPhase.INITIAL)
            target = stat.S_IMODE(initial.st_mode) & ~0o022
            files.append((leaf, digest, fd, initial, target))

        # Both exact pins and descriptions are admitted before any chmod.
        # Never normalize arbitrary paths, follow a name at chmod, or add
        # permissions. Already acceptable mode bits are left alone.
        check_parents()
        for leaf, _, fd, initial, _ in files:
            check_input_start(leaf, fd, initial, SetupReason.BEFORE_PAIR_BINDING)
        if app_mode != app_target:
            # The stock generator may retain write bits on this exact app
            # directory. It is reachable here only through the private 0700
            # runner staging directory. Do not chmod a path or its contents.
            check_parents()
            tighten_mode(app, app_target, SetupReason.APP_CHMOD_IO, SetupReason.APP_CHMOD_DENIED)
            with setup_io(SetupReason.APP_AFTER_IDENTITY):
                tightened = os.fstat(app)
            setup_check(stat.S_ISDIR(tightened.st_mode) and entry_identity(tightened) == entry_identity(root),
                        SetupReason.APP_AFTER_IDENTITY)
            setup_check(stat.S_IMODE(tightened.st_mode) == app_target, SetupReason.APP_AFTER_MODE)
            root = tightened
            check_parents()
            # Revalidate both pinned files after the boundary change before
            # starting either file's own optional mode tightening.
            for leaf, digest, fd, initial, _ in files:
                observed = verified_input(app, leaf, fd, uid, root.st_dev, digest, SetupPhase.AFTER_APP_MODE)
                setup_check(entry_stamp(observed) == entry_stamp(initial),
                            SetupReason.BEFORE_CHMOD_BINDING, SetupPhase.AFTER_APP_MODE)
            check_parents()
        checked = []
        for leaf, digest, fd, initial, target in files:
            check_parents()
            check_input_start(leaf, fd, initial, SetupReason.BEFORE_CHMOD_BINDING)
            needs_change = stat.S_IMODE(initial.st_mode) != target
            if needs_change:
                tighten_mode(fd, target, SetupReason.CHMOD_IO, SetupReason.CHMOD_DENIED)
            after = verified_input(app, leaf, fd, uid, root.st_dev, digest, SetupPhase.AFTER_MODE)
            setup_check(entry_identity(after) == entry_identity(initial), SetupReason.AFTER_IDENTITY)
            setup_check(stat.S_IMODE(after.st_mode) == target, SetupReason.AFTER_MODE)
            setup_check(needs_change or entry_stamp(after) == entry_stamp(initial), SetupReason.AFTER_NOOP_CHANGED)
            checked.append((leaf, digest, fd, entry_stamp(after)))
        for leaf, digest, fd, expected in checked:
            final = verified_input(app, leaf, fd, uid, root.st_dev, digest, SetupPhase.FINAL)
            setup_check(entry_stamp(final) == expected, SetupReason.FINAL_STAMP)
        check_parents()
        return GeneratedBinding(entry_stamp(top), entry_stamp(root),
                                tuple((leaf, expected) for leaf, _, _, expected in checked))


YARN_MARKER = '.yarn-integrity'


@contextmanager
def reopen_generated_stage(work, binding, phase=None):
    # Re-open the exact already-validated fixture, not a supplied install
    # path under broad permissions. Keep the name+inode checks independent
    # of the descriptors used for any later mode operation.
    with ExitStack() as descriptors:
        with setup_io(SetupReason.STAGING_BINDING, phase):
            setup_check(type(binding) is GeneratedBinding and work.is_absolute()
                        and work.resolve(strict=True) == work and os.geteuid() != 0, SetupReason.SCOPE, phase)
            outer = os.open(work, ROOT_SOURCE_DIR)
            descriptors.callback(os.close, outer)
            top = os.fstat(outer)
            setup_check(top.st_uid == os.geteuid() and stat.S_IMODE(top.st_mode) == 0o700,
                        SetupReason.STAGING_BINDING, phase)
        with setup_io(SetupReason.APP_BINDING, phase):
            app = os.open('app', ROOT_SOURCE_DIR, dir_fd=outer)
            descriptors.callback(os.close, app)
            root = os.fstat(app)
            setup_check(root.st_uid == top.st_uid and root.st_dev == top.st_dev and root.st_ino != top.st_ino
                        and not stat.S_IMODE(root.st_mode) & 0o022, SetupReason.APP_BINDING, phase)

        def check():
            with setup_io(SetupReason.STAGING_BINDING, phase):
                setup_check(entry_stamp(os.fstat(outer)) == entry_stamp(os.stat(work, follow_symlinks=False))
                            == binding.work, SetupReason.STAGING_BINDING, phase)
            with setup_io(SetupReason.APP_BINDING, phase):
                setup_check(entry_stamp(os.fstat(app)) == entry_stamp(os.stat('app', dir_fd=outer, follow_symlinks=False))
                            == binding.app, SetupReason.APP_BINDING, phase)
            with setup_io(SetupReason.BEFORE_PAIR_BINDING, phase):
                expected = dict(binding.pins)
                setup_check(len(binding.pins) == len(expected) == 2 and expected.keys() == PINS.keys(),
                            SetupReason.BEFORE_PAIR_BINDING, phase)
                for leaf in PINS:
                    setup_check(entry_stamp(os.stat(leaf, dir_fd=app, follow_symlinks=False)) == expected[leaf],
                                SetupReason.BEFORE_PAIR_BINDING, phase)

        check()
        yield app, root, check
        check()


def verified_marker(plane, descriptor, uid, device, phase):
    # Yarn Classic writes this auxiliary cache marker. Its contents are
    # opaque to custody: we check the bounded bytes only for preservation,
    # never use its cached dependency/URL values as proof or print them.
    with setup_io(SetupReason.INPUT_STAT, phase):
        info = os.fstat(descriptor)
    setup_check(stat.S_ISREG(info.st_mode), SetupReason.INPUT_TYPE, phase)
    setup_check(info.st_uid == uid, SetupReason.INPUT_OWNER, phase)
    setup_check(info.st_dev == device, SetupReason.INPUT_DEVICE, phase)
    setup_check(info.st_nlink == 1, SetupReason.INPUT_LINKS, phase)
    setup_check(0 < info.st_size <= ROOT_SOURCE_LIMIT, SetupReason.INPUT_SIZE, phase)
    with setup_io(SetupReason.INPUT_READ, phase), os.fdopen(descriptor, 'rb', closefd=False) as file:
        file.seek(0)
        raw = file.read(ROOT_SOURCE_LIMIT + 1)
    setup_check(len(raw) == info.st_size, SetupReason.INPUT_LENGTH, phase)
    stamp = entry_stamp(info)
    with setup_io(SetupReason.INPUT_BINDING, phase):
        setup_check(entry_stamp(os.fstat(descriptor))
                    == entry_stamp(os.stat(YARN_MARKER, dir_fd=plane, follow_symlinks=False)) == stamp,
                    SetupReason.INPUT_BINDING, phase)
    return info, sha(raw)


def prepare_generated_yarn_marker(work, binding):
    initial_phase, final_phase = SetupPhase.MARKER_INITIAL, SetupPhase.MARKER_AFTER
    with (stage(Fault.ROOT_INPUT_SETUP), reopen_generated_stage(work, binding, initial_phase) as (app, root, check),
          ExitStack() as descriptors):
        with setup_io(SetupReason.MARKER_PLANE_OPEN, initial_phase):
            plane = os.open('node_modules', ROOT_SOURCE_DIR, dir_fd=app)
            descriptors.callback(os.close, plane)
            module = os.fstat(plane)
        setup_check(stat.S_ISDIR(module.st_mode) and module.st_uid == root.st_uid and module.st_dev == root.st_dev
                    and module.st_ino not in (root.st_ino, binding.work[0][1])
                    and not stat.S_IMODE(module.st_mode) & 0o022,
                    SetupReason.MARKER_PLANE_CUSTODY, initial_phase)

        def check_plane(phase):
            check()
            with setup_io(SetupReason.MARKER_PLANE_BINDING, phase):
                setup_check(entry_stamp(os.fstat(plane))
                            == entry_stamp(os.stat('node_modules', dir_fd=app, follow_symlinks=False))
                            == entry_stamp(module), SetupReason.MARKER_PLANE_BINDING, phase)

        check_plane(initial_phase)
        with setup_io(SetupReason.INPUT_OPEN, initial_phase):
            descriptor = os.open(YARN_MARKER, ROOT_SOURCE_FILE, dir_fd=plane)
            descriptors.callback(os.close, descriptor)
        initial, digest = verified_marker(plane, descriptor, root.st_uid, root.st_dev, initial_phase)
        mode = stat.S_IMODE(initial.st_mode)
        target = mode & ~0o022
        setup_check(mode == target or not mode & 0o7000, SetupReason.INPUT_SPECIAL_BITS, initial_phase)
        check_plane(initial_phase)
        with setup_io(SetupReason.BEFORE_CHMOD_BINDING, initial_phase):
            setup_check(entry_stamp(os.fstat(descriptor))
                        == entry_stamp(os.stat(YARN_MARKER, dir_fd=plane, follow_symlinks=False))
                        == entry_stamp(initial), SetupReason.BEFORE_CHMOD_BINDING, initial_phase)
        if mode != target:
            tighten_mode(descriptor, target, SetupReason.CHMOD_IO, SetupReason.CHMOD_DENIED, initial_phase)
        final, current_digest = verified_marker(plane, descriptor, root.st_uid, root.st_dev, final_phase)
        setup_check(current_digest == digest, SetupReason.INPUT_DIGEST, final_phase)
        setup_check(entry_identity(final) == entry_identity(initial), SetupReason.AFTER_IDENTITY, final_phase)
        setup_check(stat.S_IMODE(final.st_mode) == target, SetupReason.AFTER_MODE, final_phase)
        setup_check(mode != target or entry_stamp(final) == entry_stamp(initial), SetupReason.AFTER_NOOP_CHANGED, final_phase)
        check_plane(final_phase)


def pre_listener():
    with stage(Fault.LISTENER_QUERY):
        listener = subprocess.run(['/usr/bin/ss', '-H', '-ltn', 'sport = :13000'], env=FIXED_ENV,
                                  capture_output=True, timeout=5, check=False)
        # iproute2 may return zero despite a netlink error on stderr. Empty
        # stdout then isn't an observation of an idle dedicated listener.
        require(listener.returncode == 0 and listener.stderr == b'', 'listener inspection did not complete')
    if listener.stdout:
        raise StageRefused(Fault.LISTENER_PRESENT)


def report_refused_layout(work, binding):
    # Supplemental evidence only. In particular, neither an empty report
    # nor a partial walk can approve a layout the normal witness refused.
    try:
        from installed_npm_custody_survey_ci import describe
        with reopen_generated_stage(work, binding) as (app, _, check):
            summary = describe(app)
            check()
    except EXPECTED_ERRORS:
        summary = 'Installed npm witness: read-only custody observation [partial] fixture observation refused'
    print(summary, file=sys.stderr, flush=True)


def verify_generated_fixture(work):
    # The scanner creates and removes its private temporary output below
    # this sibling directory, not directly within the custody-bound work
    # directory. Its expected output activity is not app/outer name drift.
    with stage(Fault.PRIVATE_OUTPUT_LIFECYCLE), tempfile.TemporaryDirectory(prefix='installed-npm-review-', dir=work) as output:
        binding = prepare_generated_root_inputs(work)
        print('Installed npm witness: verified disposable generated root input custody; exact bytes unchanged', flush=True)
        prepare_generated_yarn_marker(work, binding)
        print('Installed npm witness: verified disposable Yarn marker custody; exact bytes unchanged', flush=True)
        try:
            verify(work / 'app', Path(output))
        except StageRefused as error:
            if error.code is Fault.CLI_LAYOUT_REFUSAL:
                report_refused_layout(work, binding)
            raise


def main():
    with stage(Fault.HOSTED_CONTEXT):
        require(len(sys.argv) == 2 and (os.environ.get('GITHUB_ACTIONS'), os.environ.get('RUNNER_ENVIRONMENT'))
                == ('true', 'github-hosted') and os.geteuid() != 0, 'dedicated hosted fixture only')
    with stage(Fault.PRIVATE_WORKDIR):
        work = Path(sys.argv[1]).resolve(strict=True)
        require(work.parent == Path('/opt') and re.fullmatch(r'otkrytie-v2-ci\.[A-Za-z0-9]{6}', work.name)
                and stat.S_IMODE(work.stat().st_mode) == 0o700 and work.stat().st_uid == os.geteuid()
                and Path.cwd() == work / 'app', 'wrong dedicated pre-listener work directory')
    pre_listener()
    verify_generated_fixture(work)


def exit_code():
    detail = None
    setup = None
    try:
        main()
    except StageRefused as error:
        code = error.code
        detail = error.layout_detail
        if isinstance(error, SetupRefused):
            setup = error
    except EXPECTED_ERRORS:
        code = Fault.INTERNAL
    else:
        return 0
    # Never interpolate child stderr, exception messages, counts, or paths.
    if not isinstance(code, Fault):
        code = Fault.INTERNAL
    label = code.value
    if code is Fault.CLI_LAYOUT_REFUSAL and type(detail) is str and detail in LAYOUT_DETAILS:
        label += ':' + detail
    if (code is Fault.ROOT_INPUT_SETUP and setup is not None and type(setup.reason) is SetupReason
            and (setup.phase is None or type(setup.phase) is SetupPhase)):
        if setup.phase is not None:
            label += ':' + setup.phase.value
        label += ':' + setup.reason.value
    print('Installed npm witness: scoped native pre-listener proof refused [' + label + ']', file=sys.stderr)
    return 1


if __name__ == '__main__':
    sys.exit(exit_code())
