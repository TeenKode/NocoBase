"""Initial local HTTPS configuration for V2, no automatic certificate replacement."""
import argparse
import ipaddress
import os
from pathlib import Path
import re
import subprocess

def authority(host, port):
    try:
        ipaddress.IPv4Address(host)
        san = "IP:" + host
    except ValueError:
        if len(host) > 253 or not all(re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
                                     for label in host.split(".")):
            raise ValueError("Invalid IPv4 address or DNS hostname")
        san = "DNS:" + host
    if not 1 <= port <= 65535 or port in (5432, 13000, 13001, 13002):
        raise ValueError("Invalid HTTPS port")
    return host if port == 443 else f"{host}:{port}", san

def nginx_path(path):
    if not path.is_absolute() or not re.fullmatch(r"/[A-Za-z0-9_./-]+", str(path)):
        raise ValueError("Unsafe nginx path")
    return str(path)

def config(host, port, upstream, directory, run, bind, tls_web=False, updates_web=False, log_web=False, verify_web=False, *, certificate_directory=None):
    name, _ = authority(host, port)
    if upstream not in (13000, 13002) or bind not in ("0.0.0.0", "127.0.0.1"):
        raise ValueError("Unsupported gateway endpoint")
    certificates = nginx_path(certificate_directory or directory)
    run = nginx_path(run)
    tls_location = ""
    if tls_web:
        tls_location = f"""        location = /_otkrytie/tls {{
            client_max_body_size 720k;
            proxy_set_header X-Otkrytie-Origin https://{name};
            proxy_pass http://unix:/run/otkrytie-tls.sock:;
        }}
        location = /_otkrytie/tls/client.js {{
            proxy_pass http://unix:/run/otkrytie-tls.sock:;
        }}
"""
    updates_location = ""
    if updates_web:
        for path in ("/_otkrytie/updates", "/_otkrytie/updates/client.js",
                     "/_otkrytie/updates/style.css", "/_otkrytie/updates/status",
                     "/_otkrytie/updates/releases"):
            updates_location += f"""        location = {path} {{
            client_max_body_size 1k;
            proxy_set_header X-Otkrytie-Origin https://{name};
            proxy_connect_timeout 3s;
            proxy_read_timeout 40s;
            proxy_pass http://unix:/run/otkrytie-update-status.sock:;
        }}
"""
    log_location = ""
    if log_web:
        if not updates_web:
            raise ValueError("Log route requires update diagnostics")
        log_location = f"""        location = /_otkrytie/updates/log {{
            client_max_body_size 1k;
            proxy_set_header X-Otkrytie-Origin https://{name};
            proxy_connect_timeout 3s;
            proxy_read_timeout 10s;
            proxy_pass http://unix:/run/otkrytie-update-log.sock:;
        }}
"""
    verify_location = ""
    if verify_web:
        if not updates_web:
            raise ValueError("Verification route requires update diagnostics")
        verify_location = f"""        location = /_otkrytie/updates/verify {{
            client_max_body_size 1k;
            proxy_set_header X-Otkrytie-Origin https://{name};
            proxy_connect_timeout 3s;
            proxy_read_timeout 770s;
            proxy_pass http://unix:/run/otkrytie-update-verify.sock:;
        }}
"""
    return f"""user www-data;
worker_processes 1;
pid {run}/nginx.pid;
error_log stderr crit;
events {{ worker_connections 512; }}
http {{
    access_log off;
    client_body_temp_path {run}/body;
    proxy_temp_path {run}/proxy;
    fastcgi_temp_path {run}/fastcgi;
    uwsgi_temp_path {run}/uwsgi;
    scgi_temp_path {run}/scgi;
    map $http_upgrade $connection_upgrade {{ default upgrade; '' close; }}
    server {{
        listen {bind}:{port} ssl;
        server_name {host};
        ssl_certificate {certificates}/tls.crt;
        ssl_certificate_key {certificates}/tls.key;
        ssl_protocols TLSv1.2 TLSv1.3;
        ssl_session_tickets off;
        if ($host != {host}) {{ return 421; }}
        client_max_body_size 32m;
{tls_location}{updates_location}{log_location}{verify_location}        location / {{
            proxy_pass http://127.0.0.1:{upstream};
            proxy_http_version 1.1;
            proxy_set_header Host {name};
            proxy_set_header X-Forwarded-Host {name};
            proxy_set_header X-Forwarded-Proto https;
            proxy_set_header X-Forwarded-Port {port};
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header Forwarded "";
            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection $connection_upgrade;
            proxy_read_timeout 3600s;
            proxy_buffering off;
        }}
    }}
}}
"""

def render_maintenance(host, settings, certificate_directory, normal):
    """Keep the immutable legacy start-guard module compatible.

    The verification route is explicitly blocked during maintenance; it
    must not reach the broker or fall through to the application.
    """
    from maintenance_gateway import render
    if len(settings) in (7, 8):
        return render(host, settings, certificate_directory, normal)
    if len(settings) != 9 or settings[-1] is not True:
        raise ValueError("Unexpected gateway settings")
    if config(host, *settings, certificate_directory=certificate_directory) != normal:
        raise ValueError("Unsupported normal gateway configuration")
    base = config(host, *settings[:-1], certificate_directory=certificate_directory)
    blocked = render(host, settings[:-1], certificate_directory, base)
    anchor = "        location / {"
    if blocked.count(anchor) != 1:
        raise ValueError("Ambiguous maintenance route")
    return blocked.replace(anchor, """        location = /_otkrytie/updates/verify {
            add_header Retry-After 60 always;
            add_header Cache-Control "no-store" always;
            return 503;
        }
""" + anchor, 1)


def create(host, port, upstream, directory, run, bind, tls_web=False, updates_web=False, log_web=False, verify_web=False):
    _, san = authority(host, port)
    rendered = config(host, port, upstream, directory, run, bind, tls_web, updates_web, log_web, verify_web)
    if not directory.is_dir() or directory.is_symlink() or directory.stat().st_uid != 0 or directory.stat().st_mode & 0o022:
        raise ValueError("Root-owned protected configuration directory required")
    if any((directory / name).exists() or (directory / name).is_symlink()
           for name in ("tls.key", "tls.crt", "gateway.conf")):
        raise ValueError("Existing gateway configuration; never overwrite")
    os.umask(0o077)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-days", "365",
                    "-subj", "/CN=" + host, "-addext", "subjectAltName=" + san,
                    "-addext", "extendedKeyUsage=serverAuth",
                    "-keyout", str(directory / "tls.key"), "-out", str(directory / "tls.crt")],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
    (directory / "tls.key").chmod(0o600)
    (directory / "tls.crt").chmod(0o644)
    with (directory / "gateway.conf").open("x") as stream:
        stream.write(rendered)
    print("Initial HTTPS configuration generated; trust the certificate before signing in")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--upstream", type=int, default=13000)
    parser.add_argument("--directory", type=Path, default=Path("/etc/otkrytie"))
    parser.add_argument("--run", type=Path, default=Path("/run/otkrytie-gateway"))
    parser.add_argument("--bind", default="0.0.0.0")
    parser.add_argument("--tls-web", action="store_true")
    parser.add_argument("--updates-web", action="store_true")
    parser.add_argument("--log-web", action="store_true")
    parser.add_argument("--verify-web", action="store_true")
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("Gateway configuration requires root")
    create(args.host, args.port, args.upstream, args.directory, args.run, args.bind,
           args.tls_web, args.updates_web, args.log_web, args.verify_web)

if __name__ == "__main__":
    main()
