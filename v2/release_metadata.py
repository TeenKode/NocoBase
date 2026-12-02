"""Advisory preview release metadata. Never download or authorize installation."""
from datetime import datetime, timezone
import json
import re
import subprocess

from update_status import installed_version, version_key

API = "https://api.github.com/repos/TeenKode/NocoBase/releases"
DOWNLOAD = "https://github.com/TeenKode/NocoBase/releases/download"
MAX_PAGE_BYTES = 2 * 1024 * 1024
MAX_ARCHIVE = 1074790400
PAGE_SIZE = 100
MAX_PAGES = 3
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "HOME": "/nonexistent"}


def fetch_page(page):
    if not isinstance(page, int) or not 1 <= page <= MAX_PAGES:
        raise ValueError("Invalid page")
    # Fixed public URL, no credentials, no redirects, no ambient proxy/config.
    # curl bounds both transfer duration and bytes; never print remote errors.
    response = subprocess.run([
        "/usr/bin/curl", "-q", "--fail", "--silent", "--proto", "=https",
        "--noproxy", "*", "--connect-timeout", "3", "--max-time", "7",
        "--max-filesize", str(MAX_PAGE_BYTES), "--header", "Accept: application/vnd.github+json",
        "--header", "X-GitHub-Api-Version: 2022-11-28",
        f"{API}?per_page={PAGE_SIZE}&page={page}",
    ], capture_output=True, timeout=8, check=True, env=ENV)
    if len(response.stdout) > MAX_PAGE_BYTES:
        raise ValueError("Release response too large")
    items = json.loads(response.stdout)
    if not isinstance(items, list) or len(items) > PAGE_SIZE:
        raise ValueError("Invalid release inventory")
    return items


def inventory():
    items = []
    for page in range(1, MAX_PAGES + 1):
        rows = fetch_page(page)
        items.extend(rows)
        if len(rows) < PAGE_SIZE:
            return items
    raise ValueError("Release inventory exceeds supported page limit")


def select_preview(items, *, include_digest=False):
    """Highest published preview >= 0.1.0, never fall back on broken metadata."""
    candidates = {}
    for item in items:
        if (not isinstance(item, dict) or item.get("draft") is not False
                or item.get("prerelease") is not True):
            continue
        tag = item.get("tag_name")
        if not isinstance(tag, str) or not tag.startswith("v"):
            continue
        version = tag[1:]
        try:
            key = version_key(version)
        except ValueError:
            continue
        if key < (0, 1, 0):
            continue
        if key in candidates:
            raise ValueError("Duplicate preview version")
        candidates[key] = (version, item)
    if not candidates:
        return None
    version, item = candidates[max(candidates)]
    name = f"otkrytie-{version}-signed.zip"
    assets = item.get("assets")
    if not isinstance(assets, list):
        raise ValueError("Missing assets")
    matches = [asset for asset in assets if isinstance(asset, dict) and asset.get("name") == name]
    if len(matches) != 1:
        raise ValueError("Missing or duplicate archive")
    asset = matches[0]
    digest = asset.get("digest")
    size = asset.get("size")
    if (asset.get("state") != "uploaded"
            or asset.get("browser_download_url") != f"{DOWNLOAD}/v{version}/{name}"
            or not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest)
            or type(size) is not int or not 0 < size <= MAX_ARCHIVE):
        raise ValueError("Invalid archive metadata")
    notes = item.get("body")
    if not isinstance(notes, str):
        notes = ""
    # Plain text only. The UI must use textContent, not Markdown or HTML.
    notes = "".join(char for char in notes[:12000]
                    if char in "\n\t" or (char.isprintable() and char != "\x7f"))[:4000]
    result = {"version": version, "archive_bytes": size, "notes": notes,
              "signature_verified": False, "compatibility": "unknown"}
    if include_digest:
        result["archive_sha256"] = digest.removeprefix("sha256:")
    return result


def check_preview():
    checked = datetime.now(timezone.utc).isoformat()
    try:
        current = installed_version()
    except (OSError, ValueError):
        current = None
    result = {"schema": 1, "checked_at": checked, "installed_version": current,
              "state": "unavailable", "release": None, "apply_enabled": False}
    try:
        candidate = select_preview(inventory())
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        return result
    result["release"] = candidate
    if candidate is None:
        result["state"] = "no_preview"
    elif current is None:
        result["state"] = "installed_unknown"
    elif version_key(candidate["version"]) > version_key(current):
        result["state"] = "newer"
    else:
        result["state"] = "no_newer"
    return result
