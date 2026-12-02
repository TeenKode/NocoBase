import hashlib
import importlib.util
import io
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
import zipfile

spec = importlib.util.spec_from_file_location("signed", Path(__file__).with_name("install-signed-preview.py"))
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

class SignedTests(unittest.TestCase):
    def test_signature_and_tamper(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", str(d / "key")], check=True)
            subprocess.run(["openssl", "pkey", "-in", str(d / "key"), "-pubout", "-out", str(d / "release.pub")], check=True)
            der = mod.run("openssl", "pkey", "-pubin", "-in", str(d / "release.pub"), "-outform", "DER")
            fp = hashlib.sha256(der).hexdigest()
            archive = d / "otkrytie-0.0.3-preview.tar.gz"
            archive.write_bytes(b"test archive")
            (d / "SHA256SUMS").write_text(hashlib.sha256(archive.read_bytes()).hexdigest() + "  " + archive.name + "\n")
            mod.run("openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(d / "key"), "-in", str(d / "SHA256SUMS"), "-out", str(d / "SHA256SUMS.sig"))
            self.assertEqual(mod.verify(d, "0.0.3", fp), archive)
            with self.assertRaises(ValueError):
                mod.verify(d, "0.0.3", "0"*64)
            with self.assertRaises(ValueError):
                mod.verify(d, "0.0.2", fp)
            archive.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                mod.verify(d, "0.0.3", fp)
            (d / "SHA256SUMS").write_text("tampered")
            with self.assertRaises(subprocess.CalledProcessError):
                mod.verify(d, "0.0.3", fp)

    def test_unsafe_members(self):
        for name, kind, link in [("../escape", tarfile.REGTYPE, ""),
                                 ("/escape", tarfile.REGTYPE, ""),
                                 ("v2/link", tarfile.SYMTYPE, "../VERSION"),
                                 ("runtime/link", tarfile.SYMTYPE, "../../escape"),
                                 ("runtime/link", tarfile.LNKTYPE, "VERSION")]:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                with tarfile.open(root / "bad.tar.gz", "w:gz") as tar:
                    item = tarfile.TarInfo(name)
                    item.type = kind
                    item.linkname = link
                    tar.addfile(item, io.BytesIO(b"") if kind == tarfile.REGTYPE else None)
                out = root / "out"
                out.mkdir()
                with self.assertRaises(ValueError):
                    mod.unpack(root / "bad.tar.gz", out, "0.0.3")
                self.assertFalse(list(out.iterdir()))

    def test_extracted_runtime_directories(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            files = {"VERSION": b"0.0.3\n", ".node-version": b"24.22.3\n",
                     "v2/install-native-preview.sh": b"test\n", "v2/validate-runtime.py": b"test\n",
                     "runtime/bin/node": b"test executable\n"}
            sums = "".join(hashlib.sha256(data).hexdigest() + "  ./" + name + "\n"
                           for name, data in files.items())
            files["SHA256SUMS"] = sums.encode()
            archive = root / "test.tar.gz"
            with tarfile.open(archive, "w:gz") as tar:
                for directory in ("v2", "runtime", "runtime/bin"):
                    item = tarfile.TarInfo(directory)
                    item.type = tarfile.DIRTYPE
                    item.mode = 0o755
                    tar.addfile(item)
                link = tarfile.TarInfo("runtime/bin/npm")
                link.type = tarfile.SYMTYPE
                link.mode = 0o777
                link.linkname = "node"
                tar.addfile(link)
                for name, data in files.items():
                    item = tarfile.TarInfo(name)
                    item.mode = 0o755 if name == "runtime/bin/node" else 0o644
                    item.size = len(data)
                    tar.addfile(item, io.BytesIO(data))
            out = root / "out"
            out.mkdir(mode=0o700)
            mod.unpack(archive, out, "0.0.3")
            self.assertEqual((out / "runtime/bin").stat().st_mode & 0o777, 0o755)
            self.assertEqual(out.stat().st_mode & 0o777, 0o700)
            self.assertEqual((out / "runtime/bin/npm").resolve(), out / "runtime/bin/node")

    def test_zip_exact_inventory(self):
        files = {"otkrytie-0.0.5-preview.tar.gz": b"test archive",
                 "release.pub": b"test key", "SHA256SUMS": b"test digest",
                 "SHA256SUMS.sig": b"a"*64}
        for extra in (None, "../escape", "release.pub"):
            with self.subTest(extra=extra), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                path = root / "artifact.zip"
                with zipfile.ZipFile(path, "w") as archive:
                    for name, data in files.items():
                        archive.writestr(name, data)
                    if extra:
                        archive.writestr(extra, b"unexpected")
                stage = root / "stage"
                stage.mkdir()
                if extra:
                    with self.assertRaises(ValueError):
                        mod.snapshot_zip(path, stage, "0.0.5")
                else:
                    mod.snapshot_zip(path, stage, "0.0.5")
                    self.assertEqual({p.name: p.read_bytes() for p in stage.iterdir()}, files)

    def test_release_source(self):
        self.assertEqual(mod.release_url("0.0.6"),
                         "https://github.com/TeenKode/NocoBase/releases/download/v0.0.6/otkrytie-0.0.6-signed.zip")
        for version in ("latest", "../0.0.6", "0.00.6", "0.0.6?x"):
            with self.assertRaises(ValueError):
                mod.release_url(version)
        for url in ("http://github.com/file", "https://github.com.evil.test/file",
                    "https://user@github.com/file", "https://github.com:8443/file",
                    "https://example.test/file"):
            self.assertFalse(mod.allowed_release_url(url))
        self.assertTrue(mod.allowed_release_url("https://release-assets.githubusercontent.com/file?token=example"))
        with self.assertRaises(ValueError):
            mod.ReleaseRedirect().redirect_request(None, None, 302, "", {}, "https://example.test/file")

    def test_snapshot_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "real").write_text("data")
            (root / "link").symlink_to(root / "real")
            with self.assertRaises(OSError):
                mod.snapshot(root / "link", root / "copy", 100)

if __name__ == "__main__":
    unittest.main()
