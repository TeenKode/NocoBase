"""Inventory the reviewed Yarn v1 lockfile; no network, extraction or publication.

Only the currently reviewed source URL shapes are supported. Unknown formats
require an explicit review, not a guessed Yarn mirror filename.
"""
import argparse
import base64
import binascii
import hashlib
import json
from pathlib import Path
import re

NPM = re.compile(
    r"https://registry\.npmjs\.org/(?:(@[a-z0-9._-]+)/)?"
    r"([a-z0-9._-]+)/-/([a-z0-9._-]+\.tgz)#([a-f0-9]{40})"
)
SHEETJS = "https://cdn.sheetjs.com/xlsx-0.20.3/xlsx-0.20.3.tgz#992725af0bb69fa9733590fcb8ab4a57e10b929b"
VERSION = re.compile(r"[0-9A-Za-z.+-]+")
MAX_LOCK_BYTES = 4 * 1024 * 1024


def entries(lock):
    if "# yarn lockfile v1" not in lock.splitlines():
        raise ValueError("Expected Yarn v1 lockfile")
    current = None
    for line in lock.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        if not line[0].isspace():
            if not line.endswith(":"):
                raise ValueError("Unexpected lock entry header")
            if current is not None:
                yield current
            current = {}
            continue
        if current is None:
            raise ValueError("Unexpected data before lock entry")
        # Only entry-level properties; nested dependency maps are not metadata.
        match = re.match(r"^  (version|resolved|integrity)(?:[ \t]+)(.+)$", line)
        if match:
            field, value = match.groups()
            if field in current:
                raise ValueError("Duplicate lock entry field")
            if field != "integrity":
                try:
                    value = json.loads(value)
                except json.JSONDecodeError:
                    raise ValueError("Expected quoted lock entry field") from None
            if not isinstance(value, str):
                raise ValueError("Expected string lock entry field")
            current[field] = value
    if current is not None:
        yield current


def inventory(lock):
    by_name = {}
    entry_count = 0
    for entry in entries(lock):
        entry_count += 1
        version, url = entry.get("version", ""), entry.get("resolved", "")
        if not VERSION.fullmatch(version):
            raise ValueError("Invalid or missing lock version")
        match = NPM.fullmatch(url)
        if match:
            scope, package, basename, sha1 = match.groups()
            if basename != f"{package}-{version}.tgz":
                raise ValueError("Tarball name does not match locked version")
            name = f"{scope}-{basename}" if scope else basename
            origin = "npm"
        elif url == SHEETJS and version == "0.20.3":
            name = "xlsx-0.20.3.tgz"
            sha1 = url.rsplit("#", 1)[1]
            origin = "sheetjs"
        else:
            raise ValueError("Unreviewed tarball source")
        integrity = entry.get("integrity")
        if integrity is None:
            if origin != "sheetjs":
                raise ValueError("Missing SHA-512 integrity")
        else:
            if not re.fullmatch(r"sha512-[A-Za-z0-9+/]{86}==", integrity):
                raise ValueError("Expected canonical SHA-512 SRI")
            try:
                raw = base64.b64decode(integrity[7:], validate=True)
            except binascii.Error:
                raise ValueError("Malformed SHA-512 SRI") from None
            if len(raw) != 64 or base64.b64encode(raw).decode() != integrity[7:]:
                raise ValueError("Noncanonical SHA-512 SRI")
        record = {"name": name, "url": url.rsplit("#", 1)[0],
                  "sha1": sha1, "integrity": integrity, "origin": origin}
        if name in by_name and by_name[name] != record:
            raise ValueError("Conflicting Yarn mirror filename")
        by_name[name] = record
    if not by_name:
        raise ValueError("Empty dependency inventory")
    records = sorted(by_name.values(), key=lambda item: item["name"])
    return {
        "schema": 1,
        "lock_entries": entry_count,
        "unique_tarballs": len(records),
        "sha512_present": sum(item["integrity"] is not None for item in records),
        "missing_sha512": sum(item["integrity"] is None for item in records),
        "npm_tarballs": sum(item["origin"] == "npm" for item in records),
        "sheetjs_tarballs": sum(item["origin"] == "sheetjs" for item in records),
        "tarballs": records,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lock", type=Path)
    parser.add_argument("--summary", action="store_true",
                        help="omit individual public tarball records")
    args = parser.parse_args()
    if args.lock.is_symlink() or not args.lock.is_file():
        raise ValueError("Expected regular lockfile")
    if args.lock.stat().st_size > MAX_LOCK_BYTES:
        raise ValueError("Lockfile too large")
    data = args.lock.read_bytes()
    result = inventory(data.decode("utf-8"))
    result["lock_sha256"] = hashlib.sha256(data).hexdigest()
    if args.summary:
        del result["tarballs"]
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError) as error:
        raise SystemExit(str(error)) from None
