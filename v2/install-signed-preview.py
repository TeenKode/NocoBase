"""Verify a separately trusted Ed25519 key and exact preview archive BEFORE execution.

This launcher must itself be obtained from a trusted source independently of
the archive. No network access, automatic key trust, or production install.
"""
import argparse
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import zipfile
import urllib.parse
import urllib.request
import time

MAX_ARCHIVE = 1024**3
MAX_UNPACKED = 4 * 1024**3
SAFE_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8", "HOME": "/root"}

RELEASE_HOSTS = {"github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"}

def release_url(version):
    if not re.fullmatch(r"0\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})", version):
        raise ValueError("Expected explicit preview version")
    return f"https://github.com/TeenKode/NocoBase/releases/download/v{version}/otkrytie-{version}-signed.zip"

def allowed_release_url(url):
    parsed = urllib.parse.urlsplit(url)
    return (parsed.scheme == "https" and parsed.hostname in RELEASE_HOSTS
            and parsed.port in (None, 443) and parsed.username is None
            and parsed.password is None and not parsed.fragment)

class ReleaseRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not allowed_release_url(newurl):
            raise ValueError("Release redirect outside approved HTTPS hosts")
        return super().redirect_request(req, fp, code, msg, headers, newurl)

def fetch_release(version, target):
    """Download an explicit version as inert data. Ed25519 is checked separately."""
    url = release_url(version)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), ReleaseRedirect())
    deadline = time.monotonic() + 600
    limit = MAX_ARCHIVE + 1024**2
    with opener.open(url, timeout=30) as response:
        if response.status != 200 or not allowed_release_url(response.geturl()):
            raise ValueError("Unexpected release response")
        length = response.headers.get("Content-Length")
        if length is not None and not 0 < int(length) <= limit:
            raise ValueError("Release download exceeds size limit")
        total = 0
        with target.open("xb") as out:
            for block in iter(lambda: response.read(1024 * 1024), b""):
                total += len(block)
                if total > limit or time.monotonic() > deadline:
                    raise ValueError("Release download exceeds limits")
                out.write(block)
        if not total or (length is not None and total != int(length)):
            raise ValueError("Incomplete release download")
    return target

def snapshot(source, target, limit):
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as inp:
        info = os.fstat(inp.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
            raise ValueError("Unexpected input file type or size")
        total = 0
        with target.open("xb") as out:
            for block in iter(lambda: inp.read(1024 * 1024), b""):
                total += len(block)
                if total > limit:
                    raise ValueError("Input grew during verification")
                out.write(block)
        if total != info.st_size:
            raise ValueError("Input size changed")

def snapshot_zip(source, stage, version):
    """Copy only the four expected regular members; never extract arbitrary ZIP paths."""
    name = f"otkrytie-{version}-preview.tar.gz"
    limits = {name: MAX_ARCHIVE, "release.pub": 4096,
              "SHA256SUMS": 4096, "SHA256SUMS.sig": 64}
    private_zip = stage / "source.zip"
    snapshot(source, private_zip, MAX_ARCHIVE + 1024**2)
    with zipfile.ZipFile(private_zip) as archive:
        infos = archive.infolist()
        if len(infos) != len(limits) or {i.filename for i in infos} != limits.keys():
            raise ValueError("Unexpected signed artifact ZIP inventory")
        for info in infos:
            limit = limits[info.filename]
            mode = info.external_attr >> 16
            if (info.is_dir() or stat.S_IFMT(mode) not in (0, stat.S_IFREG)
                    or info.flag_bits & 1 or not 0 < info.file_size <= limit):
                raise ValueError("Unsafe ZIP member")
            total = 0
            with archive.open(info) as inp, (stage / info.filename).open("xb") as out:
                for block in iter(lambda: inp.read(1024 * 1024), b""):
                    total += len(block)
                    if total > limit:
                        raise ValueError("ZIP member exceeds limit")
                    out.write(block)
            if total != info.file_size:
                raise ValueError("ZIP member size mismatch")
    private_zip.unlink()

def run(*args):
    return subprocess.run(args, env=SAFE_ENV, check=True, timeout=30,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout

def verify(stage, version, fingerprint):
    if not re.fullmatch(r"0\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})", version):
        raise ValueError("Expected explicit preview version")
    if not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
        raise ValueError("Expected independently trusted key SHA-256")
    key = stage / "release.pub"
    der = run("openssl", "pkey", "-pubin", "-in", str(key), "-outform", "DER")
    if len(der) != 44 or not der.startswith(bytes.fromhex("302a300506032b6570032100")):
        raise ValueError("Expected Ed25519 public key")
    if hashlib.sha256(der).hexdigest() != fingerprint:
        raise ValueError("Untrusted signing key")
    if (stage / "SHA256SUMS.sig").stat().st_size != 64:
        raise ValueError("Invalid Ed25519 signature length")
    run("openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(key),
        "-rawin", "-in", str(stage / "SHA256SUMS"), "-sigfile", str(stage / "SHA256SUMS.sig"))
    name = f"otkrytie-{version}-preview.tar.gz"
    raw = (stage / "SHA256SUMS").read_bytes()
    match = re.fullmatch(rb"([0-9a-f]{64})  " + re.escape(name.encode()) + rb"\n", raw)
    if not match:
        raise ValueError("Signed checksum must name exactly the requested version")
    archive = stage / name
    with archive.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if digest != match[1].decode():
        raise ValueError("Signed archive checksum mismatch")
    return archive

def unpack(archive, target, version):
    # Validate every member before extracting anything. No hard links, devices,
    # duplicate paths, or symlink ancestors; symlinks only within runtime.
    members = {}
    total = 0
    with tarfile.open(archive, "r:gz") as tar:
        for item in tar:
            path = PurePosixPath(item.name)
            if path.is_absolute() or ".." in path.parts or not path.parts:
                if item.name in (".", "./") and item.isdir():
                    continue
                raise ValueError("Unsafe archive path")
            if path in members or len(members) >= 50000:
                raise ValueError("Duplicate path or too many archive members")
            if not (item.isfile() or item.isdir() or item.issym()):
                raise ValueError("Unsupported archive member type")
            # POSIX symlinks normally have mode 0777; the kernel ignores it.
            # Check modes of regular files/directories and validate link targets separately.
            if not item.issym() and item.mode & 0o7022:
                raise ValueError("Unsafe archive member permissions")
            if item.issym():
                link = PurePosixPath(item.linkname)
                if path.parts[0] != "runtime" or link.is_absolute():
                    raise ValueError("Unsafe symlink")
                normalized = PurePosixPath(os.path.normpath(str(path.parent / link)))
                if not normalized.parts or normalized.parts[0] != "runtime":
                    raise ValueError("Symlink escapes runtime")
            total += item.size
            if total > MAX_UNPACKED:
                raise ValueError("Archive exceeds unpacked size limit")
            members[path] = item
        for path in members:
            for parent in path.parents:
                if parent in members and not members[parent].isdir():
                    raise ValueError("Archive member has non-directory ancestor")
        tar.extractall(target, members=members.values(), filter="data")
    # data_filter intentionally ignores directory modes. Restore traversability
    # for the isolated non-root runtime; the outer staging directory stays 0700.
    for path, item in members.items():
        if item.isdir():
            (target / path).chmod(0o755)
    if (target / "VERSION").read_text().strip() != version:
        raise ValueError("Extracted version mismatch")
    required = ["v2/install-native-preview.sh", "v2/validate-runtime.py", ".node-version", "SHA256SUMS"]
    for name in required:
        p = target / name
        if not p.is_file() or p.is_symlink():
            raise ValueError("Missing installer component")
    # Validate the complete internal checksums before executing any bundle code.
    expected = {}
    for line in (target / "SHA256SUMS").read_text().splitlines():
        m = re.fullmatch(r"([0-9a-f]{64})  \./([^\r\n\\]+)", line)
        if not m:
            raise ValueError("Invalid inner checksum entry")
        path = PurePosixPath(m[2])
        if path in expected or path.is_absolute() or ".." in path.parts or path == PurePosixPath("SHA256SUMS"):
            raise ValueError("Invalid inner checksum path")
        expected[path] = m[1]
    actual = {p for p, item in members.items() if item.isfile() and p != PurePosixPath("SHA256SUMS")}
    if actual != expected.keys():
        raise ValueError("Inner checksum inventory mismatch")
    for path, digest in expected.items():
        with (target / path).open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise ValueError("Inner checksum mismatch")
    # Runtime layout is checked by the existing installer before execution.

def main():
    p = argparse.ArgumentParser(description=__doc__)
    source = p.add_mutually_exclusive_group(required=True)
    source.add_argument("--directory", type=Path)
    source.add_argument("--artifact-zip", type=Path)
    source.add_argument("--release", action="store_true")
    p.add_argument("--public-key", type=Path)
    p.add_argument("--fingerprint", required=True)
    p.add_argument("--version", required=True)
    action = p.add_mutually_exclusive_group()
    action.add_argument("--install", action="store_true")
    action.add_argument("--update", action="store_true")
    p.add_argument("--backup-dir", type=Path)
    p.add_argument("--log-access", action="store_true", help="Request a read-only log key in the controlling terminal during update")
    a = p.parse_args()
    if not re.fullmatch(r"0\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})", a.version):
        p.error("Expected explicit preview version")
    if bool(a.directory) != bool(a.public_key):
        p.error("--directory requires --public-key; ZIP uses its included public key")
    if a.update and (a.directory or a.backup_dir is None):
        p.error("--update requires a signed ZIP or --release and --backup-dir")
    if (a.backup_dir or a.log_access) and not a.update:
        p.error("--backup-dir and --log-access require --update")
    if (a.install or a.update) and os.geteuid() != 0:
        p.error("Installation requires root")
    os.umask(0o077)
    # Root extraction must be below a protected ancestor, not /tmp.
    with tempfile.TemporaryDirectory(prefix=".otkrytie-verified-", dir="/root" if (a.install or a.update) else None) as tmp:
        stage = Path(tmp)
        name = f"otkrytie-{a.version}-preview.tar.gz"
        if a.release:
            downloaded = fetch_release(a.version, stage / "download.zip")
            snapshot_zip(downloaded, stage, a.version)
            if not a.update:
                downloaded.unlink()
        elif a.artifact_zip:
            downloaded = a.artifact_zip
            if a.update:
                downloaded = stage / "delivery.zip"
                snapshot(a.artifact_zip, downloaded, MAX_ARCHIVE + 1024**2)
            snapshot_zip(downloaded, stage, a.version)
        else:
            for source, filename, limit in ((a.public_key, "release.pub", 4096),
                (a.directory / "SHA256SUMS", "SHA256SUMS", 4096),
                (a.directory / "SHA256SUMS.sig", "SHA256SUMS.sig", 64),
                (a.directory / name, name, MAX_ARCHIVE)):
                snapshot(source, stage / filename, limit)
        archive = verify(stage, a.version, a.fingerprint)
        bundle = stage / "bundle"
        bundle.mkdir(mode=0o700)
        unpack(archive, bundle, a.version)
        print("Signed preview archive and extracted files verified", flush=True)
        if a.install:
            subprocess.run(["/bin/bash", str(bundle / "v2/install-native-preview.sh"), "--preview-local"],
                           env=SAFE_ENV, check=True)
            # Retain the independently trusted key for future V2 updates.
            with Path("/etc/otkrytie/release.pub").open("xb") as out:
                out.write((stage / "release.pub").read_bytes())
            Path("/etc/otkrytie/release.pub").chmod(0o644)
        if a.update:
            subprocess.run(["/usr/bin/python3", str(bundle / "v2/update-v2.py"), a.version,
                            "--bundle", str(downloaded), "--backup-dir", str(a.backup_dir)]
                           + (["--log-access"] if a.log_access else []),
                           env=SAFE_ENV, check=True)

if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, tarfile.TarError, zipfile.BadZipFile, subprocess.SubprocessError) as error:
        raise SystemExit("Signed preview refused or failed: " + str(error))
