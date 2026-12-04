"""Exercise broker dispatch with a real signed synthetic bundle, offline.

Only host-specific admission, native ACL and network fetch are replaced. The
production archive verification, extraction and compatibility code execute.
"""
from contextlib import ExitStack, nullcontext
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

import update_broker as broker

VERSION = "0.1.2"


def sign_fixture(root):
    key, pub = root / "private.pem", root / "release.pub"
    subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", str(key)], check=True, capture_output=True)
    subprocess.run(["openssl", "pkey", "-in", str(key), "-pubout", "-out", str(pub)], check=True, capture_output=True)
    files = {"VERSION": b"0.1.2\n", ".node-version": b"24.22.3\n",
             "v2/install-native-preview.sh": b"#!/bin/sh\n", "v2/validate-runtime.py": b"pass\n",
             "v2/PLATFORM_VERSION": b"2.2.53\n", "v2/plugin-profile.json": b"{}\n",
             "v2/dependencies/SHA256SUMS": b"fixture\n"}
    files["SHA256SUMS"] = b"".join(hashlib.sha256(data).hexdigest().encode() + b"  ./" + name.encode() + b"\n" for name, data in files.items())
    tarpath = root / f"otkrytie-{VERSION}-preview.tar.gz"
    with tarfile.open(tarpath, "w:gz") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(data))
    sums = root / "SHA256SUMS"
    sums.write_text(hashlib.sha256(tarpath.read_bytes()).hexdigest() + "  " + tarpath.name + "\n")
    sig = root / "SHA256SUMS.sig"
    subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(key), "-in", str(sums), "-out", str(sig)], check=True, capture_output=True)
    return files, tarpath, sums, sig, pub


def pack(path, tarpath, sums, sig, pub, invalid_signature=False):
    with zipfile.ZipFile(path, "w") as zip_file:
        for file in (tarpath, sums, sig, pub):
            data = file.read_bytes()
            if file == sig and invalid_signature:
                data = bytes([data[0] ^ 1]) + data[1:]
            zip_file.writestr(file.name, data)


class SignedBrokerFixture(unittest.TestCase):
    def test_signed_archive_identity_compatibility_and_revoked_acl(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            files, archive, sums, signature, public_key = sign_fixture(root)
            bootstrap, etc, stage, data_dir = (root / name for name in ("bootstrap", "etc", "stage", "data"))
            for path in (bootstrap / "dependencies", etc, stage, data_dir):
                path.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(public_key, etc / "release.pub")
            for name in ("PLATFORM_VERSION", "plugin-profile.json", "dependencies/SHA256SUMS"):
                (bootstrap / name).write_bytes(files["v2/" + name])
            updater = broker.load_updater()
            verifier = updater.load_local("install-signed-preview")
            raw = json.dumps({"action": "verify", "version": VERSION, "session": "synthetic.token"}).encode() + b"\n"
            for scenario in ("success", "signature", "digest", "metadata", "incompatible", "revoked"):
                with self.subTest(scenario=scenario):
                    (bootstrap / "PLATFORM_VERSION").write_bytes(b"incompatible\n" if scenario == "incompatible" else files["v2/PLATFORM_VERSION"])
                    candidate = root / "candidate.zip"
                    pack(candidate, archive, sums, signature, public_key, scenario == "signature")
                    content = candidate.read_bytes()
                    selected = {"version": VERSION, "archive_bytes": len(content), "archive_sha256": hashlib.sha256(content).hexdigest()}
                    if scenario == "digest": selected["archive_sha256"] = "0" * 64
                    latest = dict(selected)
                    if scenario == "metadata": latest["archive_sha256"] = "1" * 64
                    def fetch(version, target):
                        self.assertEqual(version, VERSION)
                        shutil.copyfile(candidate, target)
                        target.chmod(0o600)
                        return target
                    acl = [None, None, ValueError("revoked")] if scenario == "revoked" else [None, None, None]
                    with ExitStack() as stack:
                        for obj, attr, kwargs in (
                            (broker, "load_updater", {"return_value": updater}),
                            (broker, "STAGING", {"new": stage}),
                            (broker, "OWNER", {"new": os.getuid()}),
                            (broker, "inventory", {"return_value": []}),
                            (broker, "select_preview", {"side_effect": [selected, latest]}),
                            (broker, "require_root", {"side_effect": acl}),
                            (broker.os, "statvfs", {"return_value": SimpleNamespace(f_bavail=broker.STAGING_MIN_BYTES, f_frsize=1)}),
                            (updater, "ETC", {"new": etc}),
                            (updater, "DATA", {"new": data_dir}),
                            (updater, "protected", {"side_effect": lambda path: path}),
                            (updater, "preflight_target", {"return_value": ("0.1.0", None, None, bootstrap, None)}),
                            (updater, "install_lock", {"side_effect": nullcontext}),
                            (updater, "gateway_lock", {"side_effect": nullcontext}),
                            (updater, "load_local", {"return_value": verifier}),
                            (updater, "run", {"return_value": SimpleNamespace(stdout="v24.22.3\n")}),
                            (verifier, "fetch_release", {"side_effect": fetch}),
                        ):
                            stack.enter_context(patch.object(obj, attr, **kwargs))
                        result = broker.dispatch(raw, 0)
                    self.assertEqual(result["state"], "verified_compatible" if scenario == "success" else "verification_refused")
                    self.assertFalse(result["apply_enabled"])
                    self.assertEqual(list(stage.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
