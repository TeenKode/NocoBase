"""Verify a small synthetic derivative of the acceptance bundle; no install.

The real acceptance archive is read for two inert installer files. The version
and Node version are taken from the checkout. This
fixture creates its own inner manifest and signing key, and injects candidate
modules/units as inert data. It neither changes nor validates production
build/install lists, systemd activation, routing, or the real release signature.
"""
import argparse
import hashlib
import io
import importlib.util
import os
from pathlib import Path, PurePosixPath
import subprocess
import tarfile
import tempfile
import time
import zipfile

ROOT = Path(__file__).resolve().parent.parent
BASE = ("v2/install-native-preview.sh", "v2/validate-runtime.py")
CANDIDATE = ("v2/update_broker.py", "v2/update_verify_web.py",
             "deploy/otkrytie-update-broker.service", "deploy/otkrytie-update-broker.socket",
             "deploy/otkrytie-update-verify.service", "deploy/otkrytie-update-verify.socket")
MAX_ITEM = 1024 * 1024


def read_base(archive):
    found = {}
    with tarfile.open(archive, "r:gz") as tar:
        for item in tar:
            name = str(PurePosixPath(item.name))
            if name not in BASE:
                continue
            if name in found or not item.isfile() or item.size > MAX_ITEM:
                raise ValueError("Unsafe required acceptance file")
            stream = tar.extractfile(item)
            if stream is None:
                raise ValueError("Missing acceptance file")
            data = stream.read(MAX_ITEM + 1)
            if not data or len(data) != item.size:
                raise ValueError("Invalid acceptance file size")
            found[name] = data
            if len(found) == len(BASE):
                break  # The acceptance archive is separately checked by the build job.
    if set(found) != set(BASE):
        raise ValueError("Incomplete acceptance file selection")
    return found


def checksum(data):
    return hashlib.sha256(data).hexdigest()


def make_delivery(work, files, key, public_key, version, *, tamper=None):
    # Re-sign the outer archive in tampered cases: the verifier must catch the
    # stale inner checksum even when the Ed25519 signature itself is valid.
    manifest = "".join(f"{checksum(data)}  ./{name}\n" for name, data in sorted(files.items())).encode()
    payload = dict(files, SHA256SUMS=manifest)
    if tamper is not None:
        payload[tamper] = payload[tamper] + b"\n# modified fixture\n"
    name = f"otkrytie-{version}-preview.tar.gz"
    archive_path = work / name
    with tarfile.open(archive_path, "w:gz") as tar:
        for item, data in sorted(payload.items()):
            info = tarfile.TarInfo(item)
            info.size = len(data)
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(data))
    sums = work / "SHA256SUMS"
    sums.write_text(f"{checksum(archive_path.read_bytes())}  {name}\n", encoding="ascii")
    signature = work / "SHA256SUMS.sig"
    subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(key),
                    "-in", str(sums), "-out", str(signature)], check=True, capture_output=True)
    destination = work / "synthetic.zip"
    with zipfile.ZipFile(destination, "w") as package:
        for item in (archive_path, sums, signature, public_key):
            package.write(item, item.name)
    return destination


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("acceptance_archive", type=Path)
    args = parser.parse_args()
    if (os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"):
        raise SystemExit("Disposable GitHub hosted runner only")
    start = time.monotonic()
    files = read_base(args.acceptance_archive)
    for name in BASE:
        if files[name] != (ROOT / name).read_bytes():
            raise ValueError("Acceptance installer differs from checkout")
    for name in ("VERSION", ".node-version"):
        files[name] = (ROOT / name).read_bytes()
    version = files["VERSION"].decode("ascii").strip()
    for name in CANDIDATE:
        path = ROOT / name
        if not path.is_file() or path.is_symlink() or path.stat().st_size > MAX_ITEM:
            raise ValueError("Unsafe candidate fixture input")
        files[name] = path.read_bytes()
    with tempfile.TemporaryDirectory(prefix="inactive-bundle-ci-") as tmp:
        root = Path(tmp)
        key = root / "private.pem"
        public_key = root / "release.pub"
        subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", str(key)], check=True, capture_output=True)
        subprocess.run(["openssl", "pkey", "-in", str(key), "-pubout", "-out", str(public_key)], check=True, capture_output=True)
        der = subprocess.run(["openssl", "pkey", "-pubin", "-in", str(public_key), "-outform", "DER"],
                             check=True, capture_output=True).stdout
        for scenario in (None, "v2/update_broker.py", "deploy/otkrytie-update-verify.socket"):
            directory = root / ("clean" if scenario is None else Path(scenario).name)
            directory.mkdir()
            delivery = make_delivery(directory, files, key, public_key, version, tamper=scenario)
            command = ["python3", str(ROOT / "v2/install-signed-preview.py"), "--artifact-zip", str(delivery),
                       "--fingerprint", checksum(der), "--version", version]
            result = subprocess.run(command, capture_output=True, timeout=30)
            if (result.returncode == 0) != (scenario is None):
                raise AssertionError(f"Verifier returned unexpected status for {scenario or 'clean'}")
            if scenario is not None and b"Inner checksum mismatch" not in result.stderr:
                raise AssertionError("Tamper was not rejected by inner checksum verification")
            if scenario is None:
                spec = importlib.util.spec_from_file_location("signed_preview_fixture", ROOT / "v2/install-signed-preview.py")
                verifier = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(verifier)
                stage = directory / "verified"
                stage.mkdir(mode=0o700)
                verifier.snapshot_zip(delivery, stage, version)
                verified_archive = verifier.verify(stage, version, checksum(der))
                unpacked = directory / "unpacked"
                unpacked.mkdir(mode=0o700)
                verifier.unpack(verified_archive, unpacked, version)
                for name, expected in files.items():
                    path = unpacked / name
                    if path.is_symlink() or not path.is_file() or path.read_bytes() != expected:
                        raise AssertionError("Verified fixture file differs: " + name)
        print(f"Synthetic inactive fixture: {len(files)} files, {sum(map(len, files.values()))} payload bytes, {time.monotonic() - start:.2f}s; signed success and module/unit tamper refusal passed")


if __name__ == "__main__":
    main()
