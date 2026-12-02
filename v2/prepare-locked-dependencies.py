"""Verify reviewed dependency bytes before placing them in a generated V2 app."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import stat

HERE = Path(__file__).resolve().parent
NAMES = ("package.json", "yarn.lock")

def digest(path):
    if path.is_symlink() or not path.is_file() or not stat.S_ISREG(path.stat().st_mode):
        raise ValueError("Expected regular dependency metadata file: " + path.name)
    if path.stat().st_size > 4 * 1024 * 1024:
        raise ValueError("Dependency metadata too large")
    return hashlib.sha256(path.read_bytes()).hexdigest()

def verify(source, expected):
    for name in NAMES:
        if digest(source / name) != expected[name]:
            raise ValueError("Reviewed dependency digest mismatch: " + name)

def checksums(path):
    result = {}
    for line in path.read_text().splitlines():
        sha, name = line.split()
        if name not in NAMES or name in result or len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
            raise ValueError("Invalid reviewed checksum manifest")
        result[name] = sha
    if set(result) != set(NAMES):
        raise ValueError("Incomplete reviewed checksum manifest")
    return result

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--app", type=Path, required=True)
    args = parser.parse_args()
    expected = checksums(HERE / "dependencies" / "SHA256SUMS")
    verify(args.source, expected)
    # Refuse a changed generator output rather than silently replacing scripts
    # or other dependencies with an incompatible package manifest.
    if digest(args.app / "package.json") != expected["package.json"]:
        raise ValueError("Generator package.json differs from reviewed baseline")
    spec = importlib.util.spec_from_file_location("metadata", HERE / "check-dependency-metadata.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.validate((args.source / "package.json").read_text(), (args.source / "yarn.lock").read_text())
    manifest = json.loads((args.source / "package.json").read_text())
    if manifest["dependencies"]["@nocobase/app"] != (HERE / "PLATFORM_VERSION").read_text().strip():
        raise ValueError("Platform version mismatch")
    lock = args.app / "yarn.lock"
    if lock.is_symlink():
        raise ValueError("Unexpected lockfile symlink")
    shutil.copyfile(args.source / "yarn.lock", lock)
    verify(args.app, expected)
    print("Reviewed dependency lock installed")

if __name__ == "__main__":
    main()
