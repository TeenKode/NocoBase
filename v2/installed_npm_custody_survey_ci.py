"""Bounded, metadata-only diagnostics after a refused native inventory.

The caller supplies the already verified private generated app descriptor.
This observes the fixed npm layout, never follows links, tests manifest
contents, enters an unsafe directory or changes file modes. It is not an
admission gate or a substitute for the public scanner.
"""
from contextlib import contextmanager
from enum import Enum
import os
import re
import stat
import time

DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
SEGMENT = re.compile(r'[a-z0-9][a-z0-9._-]{0,213}', re.ASCII)
MAX_DEPTH = 24
MAX_VISITS = 24000
MAX_DIRECTORY = 4096
MAX_LABELS = 24
SECONDS = 8


class Role(Enum):
    SURVEY = 'survey'
    MODULES = 'module-plane'
    SCOPE = 'npm-scope'
    PACKAGE = 'package-dir'
    MANIFEST = 'package-manifest'
    DIST = 'dist-dir'
    BIN = 'bin-scaffold'
    PNPM = 'pnpm-scaffold'
    YARN_MARKER = 'yarn-marker'


class Issue(Enum):
    ABSENT = 'absent'
    LINK = 'link'
    TYPE = 'type'
    DEVICE = 'device'
    OWNER = 'owner'
    WRITABLE = 'writable'
    ALIAS = 'alias'
    IO = 'io'
    CHANGED = 'changed'
    SHAPE = 'unclassified'
    LIMIT = 'limit'


class Limit(ValueError):
    pass


def identity(info):
    return info.st_dev, info.st_ino


def stamp(info):
    return (identity(info), info.st_uid, info.st_gid, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


class Observation:
    def __init__(self, root, clock=time.monotonic):
        info = os.fstat(root)
        self.uid = os.geteuid()
        self.device = info.st_dev
        self.seen = {identity(info)}
        self.visits = 0
        self.clock = clock
        self.until = clock() + SECONDS
        self.findings = set()
        self.partial = False

    def note(self, role, issue, *, partial=False):
        self.findings.add((role, issue))
        self.partial |= partial

    def charge(self, depth):
        self.visits += 1
        if self.visits > MAX_VISITS or depth > MAX_DEPTH or self.clock() >= self.until:
            raise Limit

    def entry(self, parent, name, role, depth, *, directory, required=True):
        self.charge(depth)
        try:
            info = os.stat(name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            if required:
                self.note(role, Issue.ABSENT, partial=directory)
            return None
        except OSError:
            self.note(role, Issue.IO, partial=True)
            return None
        if stat.S_ISLNK(info.st_mode):
            self.note(role, Issue.LINK, partial=directory)
            return None
        if not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)):
            self.note(role, Issue.TYPE, partial=directory)
            return None
        problems = []
        if info.st_dev != self.device:
            problems.append(Issue.DEVICE)
        if info.st_uid not in (0, self.uid):
            problems.append(Issue.OWNER)
        if stat.S_IMODE(info.st_mode) & 0o022:
            problems.append(Issue.WRITABLE)
        if not directory and info.st_nlink != 1:
            problems.append(Issue.LINK)
        for issue in problems:
            self.note(role, issue, partial=directory)
        return None if problems else info

    @contextmanager
    def directory(self, parent, name, role, depth, *, required=True):
        info = self.entry(parent, name, role, depth, directory=True, required=required)
        if info is None:
            yield None
            return
        try:
            fd = os.open(name, DIR_FLAGS, dir_fd=parent)
        except OSError:
            self.note(role, Issue.IO, partial=True)
            yield None
            return
        initial = stamp(info)
        try:
            if stamp(os.fstat(fd)) != initial:
                self.note(role, Issue.CHANGED, partial=True)
                yield None
                return
            if identity(info) in self.seen:
                self.note(role, Issue.ALIAS, partial=True)
                yield None
                return
            self.seen.add(identity(info))
            yield fd
            if stamp(os.fstat(fd)) != initial or stamp(os.stat(name, dir_fd=parent, follow_symlinks=False)) != initial:
                self.note(role, Issue.CHANGED, partial=True)
        finally:
            os.close(fd)

    def names(self, directory, depth):
        names = []
        with os.scandir(directory) as entries:
            for entry in entries:
                self.charge(depth)
                if len(names) >= MAX_DIRECTORY:
                    raise Limit
                names.append(entry.name)
        return sorted(names)

    def package(self, plane, name, depth, *, bundled):
        with self.directory(plane, name, Role.PACKAGE, depth) as package:
            if package is None:
                return
            self.entry(package, 'package.json', Role.MANIFEST, depth + 1, directory=False)
            self.plane(package, depth + 1, bundled=bundled)
            with self.directory(package, 'dist', Role.DIST, depth + 1, required=False) as dist:
                if dist is not None:
                    self.plane(dist, depth + 2, bundled=True)

    def plane(self, parent, depth, *, bundled=False, top=False):
        with self.directory(parent, 'node_modules', Role.MODULES, depth, required=top) as plane:
            if plane is None:
                return
            if top:
                self.entry(plane, '.yarn-integrity', Role.YARN_MARKER, depth + 1, directory=False)
            for name in self.names(plane, depth + 1):
                if name == '.bin' or (name == '.pnpm' and bundled):
                    # The internals of launcher and bundled scaffold entries
                    # are deliberately opaque, even when the directory is safe.
                    role = Role.BIN if name == '.bin' else Role.PNPM
                    self.entry(plane, name, role, depth + 1, directory=True)
                elif name == '.yarn-integrity' and top:
                    continue
                elif name.startswith('@') and SEGMENT.fullmatch(name[1:]):
                    with self.directory(plane, name, Role.SCOPE, depth + 1) as scope:
                        if scope is None:
                            continue
                        slots = self.names(scope, depth + 2)
                        if not slots:
                            self.note(Role.SCOPE, Issue.SHAPE, partial=True)
                        for slot in slots:
                            if len(name) + len(slot) + 1 <= 214 and SEGMENT.fullmatch(slot):
                                self.package(scope, slot, depth + 2, bundled=bundled)
                            else:
                                self.note(Role.SCOPE, Issue.SHAPE, partial=True)
                elif SEGMENT.fullmatch(name):
                    self.package(plane, name, depth + 1, bundled=bundled)
                else:
                    self.note(Role.MODULES, Issue.SHAPE, partial=True)

    def report(self):
        labels = sorted(role.value + ':' + cause.value for role, cause in self.findings)
        truncated = len(labels) > MAX_LABELS
        state = 'partial' if self.partial or truncated else 'complete traversal of supported metadata scope'
        return ('Installed npm witness: read-only custody observation [' + state + '] '
                + (', '.join(labels[:MAX_LABELS]) if labels else 'no observed categories')
                + ('; aggregate capped' if truncated else ''))


def describe(root):
    observed = Observation(root)
    try:
        observed.plane(root, 1, top=True)
    except Limit:
        observed.note(Role.SURVEY, Issue.LIMIT, partial=True)
    except OSError:
        observed.note(Role.SURVEY, Issue.IO, partial=True)
    return observed.report()
