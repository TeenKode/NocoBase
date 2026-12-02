"""Validate bundled Node/npm/Yarn layout without executing archive code."""
import argparse
import json
import os
from pathlib import Path
import re
import stat

def validate(root, version, *, root_owned=False):
    if root.is_symlink() or not root.is_dir():
        raise ValueError("Expected runtime directory")
    root = root.resolve(strict=True)
    if not re.fullmatch(r"24\.[0-9]+\.[0-9]+", version):
        raise ValueError("Expected pinned Node 24 version")
    for path in [root, *root.rglob("*")]:
        info = path.lstat()
        if root_owned and info.st_uid != 0:
            raise ValueError("Runtime must be root-owned")
        if stat.S_ISLNK(info.st_mode):
            target = os.readlink(path)
            if os.path.isabs(target) or not path.resolve(strict=True).is_relative_to(root):
                raise ValueError("Runtime link escapes bundle")
        elif not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)) or info.st_mode & 0o022:
            raise ValueError("Unsafe runtime entry")
    for name in ("bin/node", "bin/npm", "bin/npx", "bin/yarn", "bin/yarnpkg", "LICENSE"):
        path = root / name
        if not path.is_file():
            raise ValueError("Missing runtime entry: " + name)
    for name, target in {"npm": "lib/node_modules/npm/bin/npm-cli.js",
                         "npx": "lib/node_modules/npm/bin/npx-cli.js",
                         "yarn": "lib/node_modules/yarn/bin/yarn.js",
                         "yarnpkg": "lib/node_modules/yarn/bin/yarn.js"}.items():
        if (root / "bin" / name).resolve() != (root / target).resolve():
            raise ValueError("Unexpected runtime command: " + name)
    if (root / "bin/node").is_symlink() or not os.access(root / "bin/node", os.X_OK):
        raise ValueError("Expected regular Node binary")
    with (root / "lib/node_modules/yarn/package.json").open() as stream:
        yarn = json.load(stream)
    if yarn.get("name") != "yarn" or yarn.get("version") != "1.22.22":
        raise ValueError("Unexpected Yarn package")

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("runtime", type=Path)
    p.add_argument("--version", required=True)
    p.add_argument("--root-owned", action="store_true")
    a = p.parse_args()
    validate(a.runtime, a.version, root_owned=a.root_owned)
