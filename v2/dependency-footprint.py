"""Measure installed dependency footprint without exporting paths or contents."""
import argparse
import json
import os
from pathlib import Path
import stat


def measure(root):
    root = Path(root)
    if root.is_symlink() or not root.is_dir():
        raise ValueError("Expected a real dependency directory")
    root = root.resolve(strict=True)
    result = dict(entries=0, directories=0, regular_files=0, regular_bytes=0,
                  symlinks=0, external_symlinks=0, unresolved_symlinks=0,
                  hardlinked_regular_entries=0, native_addons=0, special_entries=0)

    def fail(error):
        raise error

    for directory, dirs, files in os.walk(root, followlinks=False, onerror=fail):
        for name in dirs + files:
            path = Path(directory) / name
            info = path.lstat()
            result["entries"] += 1
            if stat.S_ISLNK(info.st_mode):
                result["symlinks"] += 1
                try:
                    if not path.resolve(strict=True).is_relative_to(root):
                        result["external_symlinks"] += 1
                except (OSError, RuntimeError):
                    result["unresolved_symlinks"] += 1
            elif stat.S_ISDIR(info.st_mode):
                result["directories"] += 1
            elif stat.S_ISREG(info.st_mode):
                result["regular_files"] += 1
                result["regular_bytes"] += info.st_size
                result["hardlinked_regular_entries"] += int(info.st_nlink > 1)
                result["native_addons"] += int(path.suffix == ".node")
            else:
                result["special_entries"] += 1
    # These are lower bounds for the whole bundle. Compression, extra members
    # and target OS/ABI compatibility must be assessed separately.
    result["v010_member_limit"] = 50000
    result["v010_unpacked_byte_limit"] = 4 * 1024**3
    result["exceeds_v010_member_limit"] = result["entries"] + 1 > result["v010_member_limit"]
    result["exceeds_v010_unpacked_limit"] = result["regular_bytes"] > result["v010_unpacked_byte_limit"]
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    print(json.dumps(measure(args.directory), sort_keys=True, indent=2))
