"""Private, offline inventory of manifest-bearing components in NocoBase's pinned app."""
import argparse
from collections import Counter
from contextlib import contextmanager
import csv
from dataclasses import dataclass
from enum import Enum
import errno
import hashlib
import json
import math
import os
from pathlib import Path
import re
import runpy
import stat
import sys
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
PLATFORM = '2.2.53'
APP = ('@nocobase/app', PLATFORM)
CONTRACT_PIN = '4a23f5ab6bedabf6df82cedb445e8a6a2d9a2f1524c8e6c34f044a32007f9f0b'
DECLARED = frozenset({
    '0BSD', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', 'BlueOak-1.0.0',
    'CC-BY-3.0', 'CC-BY-4.0', 'CC0-1.0', 'EPL-1.0', 'EPL-2.0',
    'AGPL-3.0-only', 'AGPL-3.0-or-later', 'GPL-2.0-only', 'GPL-2.0-or-later',
    'GPL-3.0-only', 'GPL-3.0-or-later', 'ISC', 'LGPL-2.1-only', 'LGPL-2.1-or-later',
    'LGPL-3.0-only', 'LGPL-3.0-or-later', 'MIT', 'MIT-0', 'MPL-2.0', 'Unlicense', 'WTFPL', 'Zlib',
})
KNOWN_AS = 'teenkode:nocobase:installed-npm:'
SEGMENT = r'[a-z0-9][a-z0-9._-]{0,213}'
NAME = re.compile(rf'(?:@{SEGMENT}/)?{SEGMENT}', re.ASCII)
SCOPE = re.compile(rf'@{SEGMENT}', re.ASCII)
SEMVER = re.compile(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)'
                     r'(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?',
                     re.ASCII)
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
CONTRACT_LIMIT = 4 * 1024 * 1024
MANIFEST_LIMIT = 256 * 1024
MAX_BYTES = 64 * 1024 * 1024
MAX_PARTS = 24
MAX_ENTRIES = 4096
MAX_TOTAL_ENTRIES = 24000
MAX_OUTPUT = 4 * 1024 * 1024


class Refused(ValueError):
    """Errors carry only fixed report codes, never data from a manifest or path."""


class LayoutSite(Enum):
    SOURCE_ANCESTOR = 'source-ancestor'
    PIN_ANCESTOR = 'pin-ancestor'
    OUTPUT_ANCESTOR = 'output-ancestor'
    REVIEWED_PIN = 'reviewed-pin'
    ROOT_INPUT = 'root-input'
    APP_ROOT = 'app-root'
    MODULE_PLANE = 'module-plane'
    PACKAGE_DIR = 'package-dir'
    PACKAGE_MANIFEST = 'package-manifest'
    NPM_SCOPE = 'npm-scope'
    DIST_DIR = 'dist-dir'
    BIN_SCAFFOLD = 'bin-scaffold'
    PNPM_SCAFFOLD = 'pnpm-scaffold'
    YARN_MARKER = 'yarn-marker'


class LayoutProblem(Enum):
    DEVICE = 'device'
    OWNER = 'owner'
    WRITABLE = 'writable'
    ALIAS = 'alias'
    ABSENT = 'absent'
    OPEN = 'open'
    SEEN_SYMLINK = 'seen-symlink'
    SEEN_REGULAR = 'seen-regular'
    SEEN_SPECIAL = 'seen-special'


def layout_refusal(site, problem):
    # Never interpolate a filename, stat value, path, or OS exception.
    return Refused(f'layout:{site.value}:{problem.value}')


def require(ok, reason):
    if not ok:
        raise Refused(reason)


def name_ok(value):
    return type(value) is str and 0 < len(value) <= 214 and NAME.fullmatch(value) is not None


def version_ok(value):
    if type(value) is not str or not 0 < len(value) <= 96:
        return False
    match = SEMVER.fullmatch(value)
    if match is None:
        return False
    pre = match[4]
    return pre is None or not any(x.isascii() and x.isdigit() and len(x) > 1 and x.startswith('0')
                                  for x in pre.split('.'))


def purl(name, version):
    require(name_ok(name) and version_ok(version), 'invalid_npm_identity')
    return 'pkg:npm/' + quote(name, safe='/') + '@' + quote(version, safe='')


def fingerprint(info):
    return (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def inode(info):
    return info.st_dev, info.st_ino


def path_arg(value):
    require(type(value) is str and value.startswith('/') and value != '/' and '//' not in value
            and os.path.normpath(value) == value and 0 < len(os.fsencode(value)) <= 4096
            and all(ord(c) >= 32 and ord(c) != 127 for c in value), 'expected_canonical_absolute_path')
    return Path(value)


@contextmanager
def absolute_dir(path, site=LayoutSite.SOURCE_ANCESTOR):
    # Check every ancestor, not just the final name. Keep the authorization
    # anchored to the opened inode; never resolve an input symlink.
    parts = path.parts
    require(path.is_absolute() and len(parts) <= MAX_PARTS, 'directory_path_bound')
    fd = os.open('/', DIR)
    seen = set()
    try:
        seen.add(inode(os.fstat(fd)))
        for part in parts[1:]:
            nxt = os.open(part, DIR, dir_fd=fd)
            os.close(fd)
            fd = nxt
            key = inode(os.fstat(fd))
            if key in seen:
                raise layout_refusal(site, LayoutProblem.ALIAS)
            seen.add(key)
        yield fd, seen
    finally:
        os.close(fd)


def owned_input(info, device, site):
    # Exactly the previous admission requirements; only their failure labels
    # are distinguished. Device/owner/mode values themselves are never shown.
    if info.st_dev != device:
        raise layout_refusal(site, LayoutProblem.DEVICE)
    if info.st_uid not in (0, os.geteuid()):
        raise layout_refusal(site, LayoutProblem.OWNER)
    if stat.S_IMODE(info.st_mode) & 0o022:
        raise layout_refusal(site, LayoutProblem.WRITABLE)


def plain_bytes(directory, name, limit, device, reason, site):
    try:
        with os.fdopen(os.open(name, FILE, dir_fd=directory), 'rb') as stream:
            info = os.fstat(stream.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= limit, reason)
            owned_input(info, device, site)
            raw = stream.read(limit + 1)
            ident = fingerprint(info)
            require(len(raw) == info.st_size and fingerprint(os.fstat(stream.fileno())) == ident
                    and fingerprint(os.stat(name, dir_fd=directory, follow_symlinks=False)) == ident,
                    'input_changed_during_read')
            return raw
    except OSError:
        raise Refused(reason) from None


def document(raw):
    def keys(items):
        obj = dict(items)
        require(len(obj) == len(items), 'duplicate_manifest_field')
        return obj

    def invalid(_):
        raise Refused('invalid_manifest_json')

    try:
        value = json.loads(raw.decode('utf-8'), object_pairs_hook=keys, parse_constant=invalid)
    except (UnicodeError, json.JSONDecodeError, RecursionError, ValueError) as error:
        if isinstance(error, Refused):
            raise
        raise Refused('invalid_manifest_json') from None
    require(type(value) is dict, 'invalid_manifest_json')
    pending = [(value, 0)]
    fields = 0
    while pending:
        v, depth = pending.pop()
        fields += 1
        require(depth <= 32 and fields <= 32000, 'manifest_structure_bound')
        if type(v) is dict:
            pending.extend((item, depth + 1) for item in v.values())
        elif type(v) is list:
            pending.extend((item, depth + 1) for item in v)
        elif type(v) is float:
            require(math.isfinite(v), 'invalid_manifest_json')
    return value


@dataclass(frozen=True, repr=False)
class Pin:
    manifest: str
    lock: str
    allowed: frozenset
    direct: dict


def check_artifact_inputs(app_fd, known):
    device = os.fstat(app_fd).st_dev
    installed = {}
    for leaf, digest in known.items():
        raw = plain_bytes(app_fd, leaf, CONTRACT_LIMIT, device, 'missing_or_unsafe_artifact_input',
                          LayoutSite.ROOT_INPUT)
        require(hashlib.sha256(raw).hexdigest() == digest, 'installed_artifact_pin_drift')
        installed[leaf] = raw
    return installed


def load_pin(app_fd):
    # The trusted, source-reviewed repository provides the two exact input
    # digests and the fixed Yarn source parser. Nothing is loaded from Node.
    pin_dir = ROOT / 'v2' / 'dependencies'
    with absolute_dir(pin_dir, LayoutSite.PIN_ANCESTOR) as (fd, _):
        device = os.fstat(fd).st_dev
        sums = plain_bytes(fd, 'SHA256SUMS', 512, device, 'invalid_reviewed_pin', LayoutSite.REVIEWED_PIN)
        require(hashlib.sha256(sums).hexdigest() == CONTRACT_PIN, 'invalid_reviewed_pin')
    known = {}
    for row in sums.decode('ascii').splitlines():
        match = re.fullmatch(r'([a-f0-9]{64})  (package\.json|yarn\.lock)', row)
        require(match is not None and match[2] not in known, 'invalid_reviewed_pin')
        known[match[2]] = match[1]
    require(known.keys() == {'package.json', 'yarn.lock'}, 'invalid_reviewed_pin')
    platform = (ROOT / 'v2' / 'PLATFORM_VERSION').read_bytes()
    require(platform == (PLATFORM + '\n').encode('ascii'), 'wrong_platform_pin')
    installed = check_artifact_inputs(app_fd, known)

    # Parse descriptors only from the exact now-pinned Yarn lock. Its
    # allowlisted tarball names are read-only candidates, never output.
    helpers = runpy.run_path(str(ROOT / 'v2' / 'offline-mirror-inventory.py'))
    try:
        lock = installed['yarn.lock'].decode('utf-8')
        helpers['inventory'](lock)  # Reuse the existing closed source/integrity-format gate.
        entries = list(helpers['entries'](lock))
        headers = [line[:-1] for line in lock.splitlines()
                   if line and not line[0].isspace() and not line.startswith('#') and line.endswith(':')]
        require(len(entries) == len(headers) and 0 < len(entries) <= MAX_ENTRIES, 'invalid_reviewed_lock')
        allowed, descriptors = set(), {}
        for hdr, candidate in zip(headers, entries, strict=True):
            ver, url = candidate['version'], candidate['resolved']
            source = helpers['NPM'].fullmatch(url)
            npm_name = ('/'.join(part for part in source.groups()[:2] if part) if source else
                        'xlsx' if url == helpers['SHEETJS'] else None)
            require(name_ok(npm_name) and version_ok(ver), 'invalid_reviewed_lock')
            pair = npm_name, ver
            for selector in next(csv.reader([hdr], skipinitialspace=True, strict=True)):
                require(selector not in descriptors and selector.startswith(npm_name + '@'), 'invalid_reviewed_lock')
                descriptors[selector] = pair
            allowed.add(pair)
        dependencies = document(installed['package.json']).get('dependencies')
        require(type(dependencies) is dict and dependencies.get(APP[0]) == PLATFORM, 'wrong_platform_pin')
        direct = {package: descriptors[f'{package}@{selector}'][1] for package, selector in dependencies.items()
                  if name_ok(package) and type(selector) is str and len(selector) <= 128}
        require(direct.keys() == dependencies.keys() and direct.get(APP[0]) == PLATFORM, 'wrong_platform_pin')
    except (KeyError, UnicodeError, csv.Error, TypeError, ValueError) as error:
        if isinstance(error, Refused):
            raise
        raise Refused('invalid_reviewed_lock') from None
    return Pin(known['package.json'], known['yarn.lock'], frozenset(allowed), direct)


@dataclass(frozen=True, repr=False)
class Component:
    name: str
    version: str
    bundled: bool
    declaration: bytes
    license_id: str | None
    review: str | None


def package_record(doc, slot, bundled):
    observed, version = doc.get('name'), doc.get('version')
    require(name_ok(observed) and observed == slot and version_ok(version) and doc.get('private', False) is False,
            'installed_package_identity_drift')
    # Keep the exact typed declaration privately to detect disagreements
    # even if both versions would otherwise collapse to the same review flag.
    fields = {field: doc[field] for field in ('license', 'licenses') if field in doc}
    value = fields.get('license')
    signature = json.dumps(fields, ensure_ascii=True, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
    if 'licenses' in fields or (value is not None and type(value) is not str):
        ident, review = None, 'legacy_or_multiple'
    elif value is None or value == '':
        ident, review = None, 'no_declaration'
    elif value == 'UNLICENSED':
        ident, review = None, 'explicit_unlicensed_declaration'
    elif value in DECLARED:
        ident, review = value, None
    else:
        ident, review = None, 'unreviewed_declaration'
    return Component(observed, version, bundled, signature, ident, review)


def failed_directory_open(parent, part, error):
    # Called only after the exact safe open already refused. Observe the
    # immediate entry without following it to narrow the type failure;
    # missing/raced/ambiguous observations remain generic open failures.
    if error.errno in (errno.ENOTDIR, errno.ELOOP):
        try:
            mode = os.stat(part, dir_fd=parent, follow_symlinks=False).st_mode
        except OSError:
            pass
        else:
            if stat.S_ISLNK(mode):
                return LayoutProblem.SEEN_SYMLINK
            if stat.S_ISREG(mode):
                return LayoutProblem.SEEN_REGULAR
            if not stat.S_ISDIR(mode):
                return LayoutProblem.SEEN_SPECIAL
    return LayoutProblem.OPEN


class Walk:
    """Descriptor-backed roots of the named npm layouts only, not arbitrary package contents."""
    def __init__(self, app_fd, pin):
        self.app_fd = app_fd
        self.device = os.fstat(app_fd).st_dev
        self.pin = pin
        self.seen = {inode(os.fstat(app_fd))}
        self.paths = {}
        self.entries = 0
        self.manifest_bytes = 0
        self.reserved_pnpm = 0

    @contextmanager
    def child(self, parent, part, site, *, optional=False):
        try:
            fd = os.open(part, DIR, dir_fd=parent)
        except FileNotFoundError:
            if not optional:
                raise layout_refusal(site, LayoutProblem.ABSENT) from None
            yield None
            return
        except OSError as error:
            raise layout_refusal(site, failed_directory_open(parent, part, error)) from None
        try:
            info = os.fstat(fd)
            owned_input(info, self.device, site)
            key = inode(info)
            if key in self.seen:
                raise layout_refusal(site, LayoutProblem.ALIAS)
            self.seen.add(key)
            yield fd
            before = fingerprint(info)
            require(fingerprint(os.fstat(fd)) == before
                    and fingerprint(os.stat(part, dir_fd=parent, follow_symlinks=False)) == before,
                    'input_changed_during_scan')
        finally:
            os.close(fd)

    def listed(self, directory):
        names = []
        with os.scandir(directory) as entries:
            for entry in entries:
                self.entries += 1
                require(len(names) < MAX_ENTRIES and self.entries <= MAX_TOTAL_ENTRIES, 'installed_tree_entry_bound')
                names.append(entry.name)
        return sorted(names)

    def visit(self, plane, slot, scope, path, bundled, top):
        name = '/'.join((*scope, slot))
        require(name_ok(name) and len(path) <= MAX_PARTS and len(self.paths) < MAX_ENTRIES, 'invalid_npm_package_slot')
        with self.child(plane, slot, LayoutSite.PACKAGE_DIR) as fd:
            raw = plain_bytes(fd, 'package.json', MANIFEST_LIMIT, self.device, 'missing_or_unsafe_package_manifest',
                              LayoutSite.PACKAGE_MANIFEST)
            self.manifest_bytes += len(raw)
            require(self.manifest_bytes <= MAX_BYTES, 'installed_manifest_byte_bound')
            record = package_record(document(raw), name, bundled)
            if not bundled:
                require((record.name, record.version) in self.pin.allowed, 'installed_lock_identity_drift')
            if top and name in self.pin.direct:
                require(record.version == self.pin.direct[name], 'direct_dependency_pin_drift')
            self.paths[(*path, 'package.json')] = record
            self.plane(fd, 'node_modules', (*path, 'node_modules'), bundled)
            with self.child(fd, 'dist', LayoutSite.DIST_DIR, optional=True) as dist:
                if dist is not None:
                    self.plane(dist, 'node_modules', (*path, 'dist', 'node_modules'), True)

    def plane(self, parent, name, path, bundled, *, top=False):
        require(len(path) <= MAX_PARTS, 'installed_nesting_bound')
        with self.child(parent, name, LayoutSite.MODULE_PLANE, optional=not top) as fd:
            if fd is None:
                return
            top_names = set()
            for part in self.listed(fd):
                if part == '.bin' or (part == '.pnpm' and bundled):
                    site = LayoutSite.BIN_SCAFFOLD if part == '.bin' else LayoutSite.PNPM_SCAFFOLD
                    with self.child(fd, part, site):
                        if part == '.pnpm':
                            self.reserved_pnpm += 1
                    continue  # No launcher targets or non-layout vendor fragments.
                if top and part == '.yarn-integrity':
                    meta = os.stat(part, dir_fd=fd, follow_symlinks=False)
                    if not stat.S_ISREG(meta.st_mode):
                        problem = LayoutProblem.SEEN_SYMLINK if stat.S_ISLNK(meta.st_mode) else LayoutProblem.SEEN_SPECIAL
                        raise layout_refusal(LayoutSite.YARN_MARKER, problem)
                    owned_input(meta, self.device, LayoutSite.YARN_MARKER)
                    continue  # No Yarn cache/config/metadata contents.
                if part.startswith('@'):
                    require(SCOPE.fullmatch(part) is not None, 'invalid_npm_scope')
                    with self.child(fd, part, LayoutSite.NPM_SCOPE) as scope:
                        slots = self.listed(scope)
                        require(bool(slots), 'empty_npm_scope')
                        for slot in slots:
                            self.visit(scope, slot, (part,), (*path, part, slot), bundled, top)
                            top_names.add(part + '/' + slot)
                else:
                    self.visit(fd, part, (), (*path, part), bundled, top)
                    top_names.add(part)
            if top:
                require(self.pin.direct.keys() <= top_names, 'required_direct_package_missing')

    def scan(self):
        before = os.fstat(self.app_fd)
        owned_input(before, self.device, LayoutSite.APP_ROOT)
        self.plane(self.app_fd, 'node_modules', ('node_modules',), False, top=True)
        require(fingerprint(os.fstat(self.app_fd)) == fingerprint(before), 'input_changed_during_scan')
        return self.paths, self.reserved_pnpm


def render(paths, pins, opaque_pnpm):
    declarations, counts = {}, Counter()
    for record in paths.values():
        key = record.name, record.version
        if key not in declarations:
            declarations[key] = record
        require(record.declaration == declarations[key].declaration, 'conflicting_installed_declaration')
        counts[key, record.bundled] += 1
    require(APP in declarations, 'native_app_component_missing')
    components = []
    for key, record in sorted(declarations.items()):
        ordinary, bundled = counts[key, False], counts[key, True]
        ref = purl(*key)
        entry = {'type': 'application' if key == APP else 'library', 'bom-ref': ref,
                 'name': key[0], 'version': key[1], 'purl': ref,
                 'properties': [{'name': KNOWN_AS + 'ordinary-slots', 'value': str(ordinary)},
                                {'name': KNOWN_AS + 'bundled-dist-slots', 'value': str(bundled)}]}
        if record.license_id is not None:
            entry['licenses'] = [{'license': {'id': record.license_id, 'acknowledgement': 'declared'}}]
        else:
            entry['properties'].append({'name': KNOWN_AS + 'license-review', 'value': record.review})
        components.append(entry)
    doc = {'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'version': 1,
           'metadata': {'properties': [
               {'name': KNOWN_AS + 'app-manifest-sha256', 'value': pins.manifest},
               {'name': KNOWN_AS + 'yarn-lock-sha256', 'value': pins.lock},
               {'name': KNOWN_AS + 'opaque-bundled-pnpm-roots', 'value': str(opaque_pnpm)},
           ]},
           'components': components, 'compositions': [{'aggregate': 'incomplete', 'assemblies': [purl(*APP)]}]}
    blob = (json.dumps(doc, ensure_ascii=True, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()
    require(0 < len(blob) <= MAX_OUTPUT, 'inventory_output_bound')
    return blob, {'components': len(components), 'installedCopies': len(paths),
                  'bundledCopies': sum(r.bundled for r in paths.values()),
                  'needsLicenseReview': sum(x.review is not None for x in declarations.values()),
                  'bomSha256': hashlib.sha256(blob).hexdigest()}


def absent(directory, name):
    try:
        os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise Refused('output_exists')


class PrivateParser(argparse.ArgumentParser):
    def error(self, _):
        self.exit(2, 'Installed npm inventory: invalid_arguments\n')


def main(argv=None):
    parser = PrivateParser(prog='installed_npm_inventory.py', description=__doc__, allow_abbrev=False)
    parser.add_argument('--app', required=True)
    parser.add_argument('--output', required=True)
    args = parser.parse_args(argv)
    try:
        app, output = path_arg(args.app), path_arg(args.output)
        require(output.name.endswith('.json') and not output.is_relative_to(app), 'private_output_outside_app_required')
        with absolute_dir(app) as (source, _), \
                absolute_dir(output.parent, LayoutSite.OUTPUT_ANCESTOR) as (destination, parents):
            source_info = os.fstat(source)
            info = os.fstat(destination)
            require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700
                    and inode(source_info) not in parents, 'private_output_outside_app_required')
            absent(destination, output.name)
            pins = load_pin(source)
            survey = Walk(source, pins)
            paths, opaque = survey.scan()
            check_artifact_inputs(source, {'package.json': pins.manifest, 'yarn.lock': pins.lock})
            with absolute_dir(app) as (again, _), \
                    absolute_dir(output.parent, LayoutSite.OUTPUT_ANCESTOR) as (out_again, _):
                require(inode(info) not in survey.seen and fingerprint(os.fstat(source)) == fingerprint(source_info)
                        and fingerprint(os.fstat(again)) == fingerprint(source_info)
                        and fingerprint(os.fstat(out_again)) == fingerprint(info),
                        'input_or_output_boundary_changed')
            blob, summary = render(paths, pins, opaque)
            # Reuse the existing no-clobber same-directory publisher. No
            # XLSX, Node, network or other action in this command.
            output_helper = runpy.run_path(str(ROOT / 'scripts' / 'prepare_edu_form_kinds.py'))
            try:
                output_helper['publish'](destination, output.name, blob)
            except output_helper['Refused'] as error:
                raise Refused(str(error)) from None  # Existing helper uses fixed output error codes only.
        print(json.dumps(summary, sort_keys=True))
        return 0
    except Refused as error:
        print('Installed npm inventory: ' + str(error), file=sys.stderr)
    except (OSError, ValueError, RecursionError, OverflowError):
        print('Installed npm inventory: local_input_or_io_refused', file=sys.stderr)
    return 1


if __name__ == '__main__':
    sys.exit(main())
