"""Fail closed on unexpected dependency sources; never print raw URL paths."""
import hashlib
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

REGISTRIES = {"registry.npmjs.org", "registry.yarnpkg.com"}
# Exact upstream dependency in V2.2.53 import/export manifests.
SHEETJS = "https://cdn.sheetjs.com/xlsx-0.20.3/xlsx-0.20.3.tgz"

def approved_sheetjs(url):
    parsed = urlsplit(url)
    return (parsed._replace(fragment="").geturl() == SHEETJS
            and (not parsed.fragment or re.fullmatch(r"[a-fA-F0-9]{40}", parsed.fragment)))

def validate(manifest, lock):
    data = json.loads(manifest)
    if data.get("private") is not True or "# yarn lockfile v1" not in lock:
        raise ValueError("Unexpected generated dependency metadata format")
    if re.search(r"(?i)(_authToken|_auth\s*=|DB_PASSWORD|INIT_ROOT_PASSWORD|APP_KEY)", manifest + "\n" + lock):
        raise ValueError("Possible configuration secret in dependency metadata")
    # Inspect the actual resolved tarballs, not documentation links or lock
    # selectors. All URLs elsewhere must also be public registry references
    # or explicitly reviewed before export.
    for url in re.findall(r"https?://[^\s\"']+", manifest + "\n" + lock):
        parsed = urlsplit(url)
        if parsed.scheme != "https" or parsed.username or parsed.password or parsed.query:
            raise ValueError("Non-HTTPS or credential-bearing dependency URL")
        if parsed.hostname not in REGISTRIES and not approved_sheetjs(url):
            host = parsed.hostname or ""
            # This input is generated on a disposable public-dependency runner.
            # Report only a syntactically valid DNS host, never userinfo/path/query.
            label = host if re.fullmatch(r"[a-z0-9.-]{1,253}", host) else "unknown-host-sha256:" + hashlib.sha256(host.encode()).hexdigest()[:16]
            raise ValueError("Unreviewed dependency source: " + label)
    # Reject non-HTTPS resolved values as well, including local and git sources.
    for line in lock.splitlines():
        if re.match(r"^\s+resolved\s", line):
            value = line.strip().split(None, 1)[1].strip('"')
            if not value.startswith("https://"):
                raise ValueError("Non-registry resolution in lockfile")
    for section in ("dependencies", "devDependencies", "optionalDependencies", "resolutions"):
        for value in data.get(section, {}).values():
            if not isinstance(value, str) or (re.match(r"(?i)^(file:|link:|git|github:|https?:|ssh:)", value) and value != SHEETJS):
                raise ValueError("Unreviewed explicit manifest dependency source")

if __name__ == "__main__":
    try:
        validate(Path(sys.argv[1]).read_text(), Path(sys.argv[2]).read_text())
    except (ValueError, KeyError) as error:
        sys.exit(str(error))
    print("Dependency metadata contains approved registry references only")
