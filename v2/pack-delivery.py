"""Prepare exact versioned delivery assets from an already signed build.

No signing key and no publication. The launcher is trusted independently;
the checksum list is transport metadata, not a substitute for signature verification.
"""
import argparse
import hashlib
from pathlib import Path
import re
import shutil
import zipfile

def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()

def pack(source, launcher, output, version):
    if not re.fullmatch(r"0\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})", version):
        raise ValueError("Expected explicit preview version")
    if not output.is_dir() or output.is_symlink() or any(output.iterdir()):
        raise ValueError("Output must be a new empty directory")
    names = [f"otkrytie-{version}-preview.tar.gz", "release.pub", "SHA256SUMS", "SHA256SUMS.sig"]
    if {p.name for p in source.iterdir()} != set(names):
        raise ValueError("Unexpected signed input inventory")
    for path in [launcher, *(source / n for n in names)]:
        if not path.is_file() or path.is_symlink():
            raise ValueError("Expected regular delivery files")
    if (source / "SHA256SUMS.sig").stat().st_size != 64:
        raise ValueError("Invalid signature size")
    expected = digest(source / names[0]) + "  " + names[0] + "\n"
    if (source / "SHA256SUMS").read_text() != expected:
        raise ValueError("Source checksum mismatch")
    artifact = output / f"otkrytie-{version}-signed.zip"
    with zipfile.ZipFile(artifact, "x", compression=zipfile.ZIP_STORED) as archive:
        for name in names:
            archive.write(source / name, name)
    entry = output / f"otkrytie-{version}-install.sh"
    shutil.copyfile(launcher, entry)
    with (output / "DELIVERY.SHA256SUMS").open("x") as sums:
        for path in (entry, artifact):
            sums.write(f"{digest(path)}  {path.name}\n")
    print(f"Prepared versioned delivery candidate {version}")

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--signed", type=Path, required=True)
    p.add_argument("--launcher", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--version", required=True)
    a = p.parse_args()
    pack(a.signed, a.launcher, a.output, a.version)
