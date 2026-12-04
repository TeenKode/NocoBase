"""Check inert broker/verify files in an acceptance archive, without extraction."""
import hashlib
from pathlib import Path, PurePosixPath
import re
import tarfile

ROOT = Path(__file__).resolve().parent.parent
FILES = (
    "v2/update_broker.py", "v2/update_verify_web.py",
    "deploy/otkrytie-update-broker.service", "deploy/otkrytie-update-broker.socket",
    "deploy/otkrytie-update-verify.service", "deploy/otkrytie-update-verify.socket",
)
MAX_BYTES = 1024 * 1024


def inspect(archive, source=ROOT):
    expected = set(FILES)
    observed = {}
    manifest = None
    with tarfile.open(archive, "r|gz") as tar:
        for item in tar:
            name = str(PurePosixPath(item.name))
            relevant = name in expected or name == "SHA256SUMS"
            if (name.startswith("deploy/otkrytie-update-broker.") or
                    name.startswith("deploy/otkrytie-update-verify.")) and name not in expected:
                raise ValueError("Unexpected inactive unit: " + name)
            if not relevant:
                continue
            if not item.isfile() or item.size <= 0 or item.size > MAX_BYTES:
                raise ValueError("Invalid inventory file: " + name)
            stream = tar.extractfile(item)
            data = stream.read(MAX_BYTES + 1) if stream else b""
            if len(data) != item.size:
                raise ValueError("Incomplete inventory file: " + name)
            if name == "SHA256SUMS":
                if manifest is not None:
                    raise ValueError("Duplicate checksum inventory")
                manifest = data
            else:
                if name in observed:
                    raise ValueError("Duplicate inactive file: " + name)
                observed[name] = data
    if set(observed) != expected or manifest is None:
        raise ValueError("Missing inactive file or checksum inventory")
    hashes = {}
    for line in manifest.decode("ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  \./([^\r\n\\]+)", line)
        if not match:
            raise ValueError("Invalid checksum inventory")
        name = match[2]
        if name in expected:
            if name in hashes:
                raise ValueError("Duplicate inactive checksum")
            hashes[name] = match[1]
    if set(hashes) != expected:
        raise ValueError("Missing inactive checksum")
    for name in FILES:
        expected_data = (source / name).read_bytes()
        if observed[name] != expected_data or hashes[name] != hashlib.sha256(observed[name]).hexdigest():
            raise ValueError("Inactive file or checksum mismatch: " + name)
    return len(observed), sum(len(data) for data in observed.values())


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    count, size = inspect(args.archive)
    print(f"Inactive acceptance inventory: {count} exact files, {size} bytes; no installation or activation")
