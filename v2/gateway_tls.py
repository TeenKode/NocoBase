"""Replace the dedicated Nginx gateway's certificate as a local administrator."""
import argparse
import fcntl
import http.client
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time

from gateway import authority, config

ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "HOME": "/root"}
DIRECTORY = Path("/etc/otkrytie")
SERVICE = "otkrytie-gateway.service"
PEM_CERTIFICATE = rb"-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----"


def command(*args, data=None):
    try:
        return subprocess.run(args, input=data if data is not None else b"",
                              env=ENV, check=True, capture_output=True, timeout=15).stdout
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        raise ValueError(f"{args[0]} {args[1]} failed") from exc


def read_input(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
            raise ValueError("Expected a regular file within the size limit")
        data = stream.read(limit + 1)
        if len(data) != info.st_size:
            raise ValueError("Input size changed while reading")
        return data


def read_gateway(directory, *, rendered=None):
    if rendered is None:
        rendered = read_input(directory / "gateway.conf", 16384).decode("ascii")
    if not isinstance(rendered, str) or len(rendered) > 16384:
        raise ValueError("Unsupported gateway configuration size")
    try:
        bind, port, host = re.search(
            r"^        listen (\S+):(\d+) ssl;\n        server_name (\S+);$", rendered, re.M
        ).groups()
        run, = re.search(r"^pid (\S+)/nginx\.pid;$", rendered, re.M).groups()
        upstream, = re.search(r"^            proxy_pass http://127\.0\.0\.1:(\d+);$", rendered, re.M).groups()
        cert_dir, = re.search(r"^        ssl_certificate (\S+)/tls\.crt;$", rendered, re.M).groups()
    except AttributeError as exc:
        raise ValueError("Unsupported gateway configuration") from exc
    cert_dir = Path(cert_dir)
    if cert_dir != directory and (
        cert_dir.parent != directory or not re.fullmatch(r"tls-[a-z0-9_]+", cert_dir.name)
    ):
        raise ValueError("Unsupported gateway certificate path")
    if stat.S_IMODE(cert_dir.lstat().st_mode) & 0o022 or not stat.S_ISDIR(cert_dir.lstat().st_mode):
        raise ValueError("Unprotected gateway certificate directory")
    tls_web = "        location = /_otkrytie/tls {" in rendered
    updates_web = "        location = /_otkrytie/updates {" in rendered
    settings = int(port), int(upstream), directory, Path(run), bind, tls_web, updates_web
    log_web = "        location = /_otkrytie/updates/log {" in rendered
    verify_web = "        location = /_otkrytie/updates/verify {" in rendered
    if verify_web:
        settings += (log_web, True)
    elif log_web:
        settings += (True,)
    if config(host, *settings, certificate_directory=cert_dir) != rendered:
        raise ValueError("Gateway configuration was manually modified")
    return rendered, host, settings, cert_dir / "tls.crt"


def leaf_der(pem):
    return command("openssl", "x509", "-outform", "DER", data=pem)


def stage_certificate(stage, certificate, private_key, ca, host, port):
    certificate_pem = read_input(certificate, 256 * 1024).strip()
    chain = re.findall(PEM_CERTIFICATE, certificate_pem)
    if not chain or re.sub(PEM_CERTIFICATE, b"", certificate_pem).strip():
        raise ValueError("Expected a PEM certificate followed by its intermediates")
    leaf = stage / "leaf.pem"
    leaf.write_bytes(chain[0] + b"\n")
    _, san = authority(host, port)
    kind = "IP Address:" if san.startswith("IP:") else "DNS:"
    if kind.encode() not in command("openssl", "x509", "-in", str(leaf), "-noout", "-ext", "subjectAltName"):
        raise ValueError("Certificate is missing the required subject alternative name")

    public_key = command("openssl", "x509", "-in", str(leaf), "-pubkey", "-noout")
    try:
        key_pem = command("openssl", "pkey", "-passin", "pass:",
                          data=read_input(private_key, 64 * 1024))
        key_public = command("openssl", "pkey", "-pubout", data=key_pem)
    except ValueError as exc:
        raise ValueError("Expected an unencrypted PEM private key") from exc
    if public_key != key_public:
        raise ValueError("Private key does not match the certificate")
    (stage / "tls.key").write_bytes(key_pem)
    (stage / "tls.crt").write_bytes(b"\n".join(chain) + b"\n")

    verify = ["openssl", "verify", "-purpose", "sslserver"]
    verify += ["-verify_ip" if san.startswith("IP:") else "-verify_hostname", host]
    temporary = [leaf]
    trust = None
    if ca is not None:
        trust = stage / "ca.pem"
        trust.write_bytes(read_input(ca, 256 * 1024))
        temporary.append(trust)
        verify += ["-CAfile", str(trust), "-no-CApath", "-no-CAstore"]
    if len(chain) > 1:
        intermediates = stage / "intermediates.pem"
        intermediates.write_bytes(b"\n".join(chain[1:]) + b"\n")
        temporary.append(intermediates)
        verify += ["-untrusted", str(intermediates)]
    try:
        command(*verify, str(leaf))
    except ValueError as exc:
        raise ValueError("Certificate name, validity period or trust chain failed validation") from exc
    context = ssl.create_default_context(cafile=str(trust) if trust else None)
    context.hostname_checks_common_name = False
    for path in temporary:
        path.unlink()
    return leaf_der(chain[0]), context


def wait_for_gateway(host, port, certificate, context, timeout=15, *, path="/", header=None, expected_status=200):
    if context is None:
        # The previous certificate may have expired. Pin its exact bytes for rollback.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    name, _ = authority(host, port)
    query = f"GET {path} HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode("ascii")
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=2) as peer:
                with context.wrap_socket(peer, server_hostname=host) as tls:
                    if tls.getpeercert(binary_form=True) == certificate:
                        tls.sendall(query)
                        response = http.client.HTTPResponse(tls)
                        with response:
                            response.begin()
                            if response.status == expected_status and (header is None or response.getheader(header[0]) == header[1]):
                                return
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(0.2)
    raise ValueError(f"Gateway did not serve the expected certificate and HTTP {expected_status} over HTTPS")


def replace_tls(directory, certificate, key, ca, host, reload_gateway):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise ValueError("Protected gateway configuration directory required")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # Do not rotate the certificate while an update (including a
        # committed but not released operation) awaits explicit recovery.
        marker = directory / "update-operation.json"
        if marker.exists() or marker.is_symlink():
            raise ValueError("Unfinished update operation; certificate replacement refused")
        old_config, old_host, settings, old_certificate = read_gateway(directory)
        port = settings[0]
        host = host.lower() if host else old_host
        rendered_host, _ = authority(host, port)
        previous = leaf_der(read_input(old_certificate, 256 * 1024))
        active_config = directory / "gateway.conf"
        stage = Path(tempfile.mkdtemp(prefix="tls-", dir=directory))
        try:
            new_cert, context = stage_certificate(stage, certificate, key, ca, host, port)
            (stage / "tls.key").chmod(0o600)
            (stage / "tls.crt").chmod(0o644)
            candidate = stage / "candidate.conf"
            candidate.write_text(config(host, *settings, certificate_directory=stage), encoding="ascii")
            candidate.chmod(0o600)
            backup = stage / "previous.conf"
            backup.write_text(old_config, encoding="ascii")
            backup.chmod(0o600)
            command("nginx", "-t", "-e", "stderr", "-c", str(candidate))
            wait_for_gateway(old_host, port, previous, None)
            os.replace(candidate, active_config)
            try:
                reload_gateway()
                wait_for_gateway(host, port, new_cert, context)
            except BaseException:
                os.replace(backup, active_config)
                try:
                    reload_gateway()
                    wait_for_gateway(old_host, port, previous, None)
                except (ValueError, OSError) as exc:
                    raise ValueError("Previous configuration restored on disk, but gateway recovery failed") from exc
                raise
            backup.unlink()
        finally:
            # Both a failed preflight and a successful rollback leave the prior pair active.
            if candidate_is_inactive(active_config, stage):
                shutil.rmtree(stage)
        return rendered_host
    finally:
        os.close(fd)


def candidate_is_inactive(active_config, stage):
    try:
        return f"{stage}/tls.crt;" not in active_config.read_text(encoding="ascii")
    except (OSError, UnicodeError):
        return False


def reload_service(service):
    command("systemctl", "kill", "--kill-whom=main", "--signal=HUP", service)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--certificate", type=Path, required=True)
    parser.add_argument("--key", type=Path, required=True)
    parser.add_argument("--ca", type=Path, help="PEM trust anchor for the verification probe")
    parser.add_argument("--host", help="New DNS name or IPv4 address if the gateway address changes")
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.exit(2, "TLS replacement requires root\n")
    os.umask(0o077)
    try:
        address = replace_tls(DIRECTORY, args.certificate, args.key, args.ca, args.host,
                              lambda: reload_service(SERVICE))
    except BlockingIOError:
        parser.exit(1, "Another gateway TLS replacement is running\n")
    except (ValueError, OSError, KeyboardInterrupt) as exc:
        parser.exit(1, f"TLS replacement failed: {exc}\n")
    print(f"Gateway certificate verified at https://{address}/")


if __name__ == "__main__":
    main()
