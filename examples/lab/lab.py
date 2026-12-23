"""A local lab of three client websites to try ronda without touching anyone's real site.

    python examples/lab/lab.py serve --week 1    # start the sites, Ctrl-C to stop
    python examples/lab/lab.py demo              # two weekly rounds end to end

The sites run on 127.0.0.1 with certificates from a throwaway CA written to
examples/lab/certs/. DNS answers come from dns.json, so nothing leaves your machine.

Week 1 -> week 2:
  * Panaderia Lucia (nginx): someone uploads a .env file, a session cookie
    loses HttpOnly and the certificate gets close to expiring.
  * Clinica Sonrisa (Netlify): the insecure cookie is fixed.
  * Estudio Norte (Vercel): stays clean.
"""

from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import os
import shutil
import ssl
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

HERE = Path(__file__).resolve().parent
HTML = [("Content-Type", "text/html; charset=utf-8")]
GOOD_HEADERS = [
    ("Strict-Transport-Security", "max-age=63072000; includeSubDomains"),
    ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
]
SECURITY_TXT = (200, [("Content-Type", "text/plain")], b"Contact: mailto:security@estudio-norte.example\n")


def page(title: str) -> bytes:
    return f"<!doctype html><title>{title}</title><h1>{title}</h1>".encode()


def sites(week: int) -> list[dict]:
    """Routes and certificate lifetime of each lab site for the given week."""
    bakery_cookie = "session=abc123; Path=/; Secure" + ("" if week >= 2 else "; HttpOnly; SameSite=Lax")
    bakery = {
        "/": (
            200,
            HTML
            + [
                ("Server", "nginx/1.18.0"),
                ("X-Powered-By", "PHP/7.4.3"),
                ("X-Frame-Options", "SAMEORIGIN"),
                ("Strict-Transport-Security", "max-age=86400"),
                ("Set-Cookie", bakery_cookie),
            ],
            page("Panaderia Lucia"),
        )
    }
    if week >= 2:
        bakery["/.env"] = (
            200,
            [("Content-Type", "text/plain")],
            b"APP_ENV=production\nDB_HOST=127.0.0.1\nDB_PASSWORD=lab-only-not-real\nSTRIPE_KEY=sk_lab_x\n",
        )

    clinic_cookie = "sessionid=xyz; Path=/; HttpOnly; SameSite=Lax" + ("; Secure" if week >= 2 else "")
    clinic = {
        "/": (
            200,
            HTML
            + [
                ("Server", "Netlify"),
                ("X-Nf-Request-Id", "01LAB"),
                ("Strict-Transport-Security", "max-age=31536000"),
                ("X-Content-Type-Options", "nosniff"),
                ("Set-Cookie", clinic_cookie),
            ],
            page("Clinica Dental Sonrisa"),
        )
    }

    studio = {
        "/": (
            200,
            HTML + [("Server", "Vercel"), ("X-Vercel-Id", "lab::1")] + GOOD_HEADERS,
            page("Estudio Norte"),
        ),
        "/.well-known/security.txt": SECURITY_TXT,
    }
    return [
        {
            "key": "bakery",
            "port": 8441,
            "http": 8081,
            "days": 30 if week < 2 else 9,
            "routes": bakery,
            "redirect": False,
        },
        {
            "key": "clinic",
            "port": 8442,
            "http": 8082,
            "days": 75 - 7 * (week - 1),
            "routes": clinic,
            "redirect": True,
        },
        {
            "key": "studio",
            "port": 8443,
            "http": 8083,
            "days": 85 - 7 * (week - 1),
            "routes": studio,
            "redirect": True,
        },
    ]


# --- certificates ---------------------------------------------------------------------------


def _write_key(key, path: Path) -> None:
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )


def ensure_ca(folder: Path):
    folder.mkdir(parents=True, exist_ok=True)
    cert_path, key_path = folder / "ca.pem", folder / "ca.key"
    if cert_path.exists() and key_path.exists():
        key = serialization.load_pem_private_key(key_path.read_bytes(), None)
        return key, x509.load_pem_x509_certificate(cert_path.read_bytes())
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ronda lab CA (local only)")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(True, False, False, False, False, True, True, False, False), critical=True
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    _write_key(key, key_path)
    return key, cert


def leaf(folder: Path, name: str, days: int) -> tuple[str, str]:
    ca_key, ca_cert = ensure_ca(folder)
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=days, hours=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )
    cert_path, key_path = folder / f"{name}.pem", folder / f"{name}.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    _write_key(key, key_path)
    return str(cert_path), str(key_path)


# --- servers --------------------------------------------------------------------------------


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address) -> None:
        pass


def _handler(routes: dict, redirect_to: str | None):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if redirect_to:
                status, headers, body = 301, [("Location", redirect_to + self.path)], b""
            else:
                status, headers, body = routes.get(self.path, (404, HTML, page("Not found")))
            self.send_response(status)
            for key, value in headers:
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: object) -> None:
            pass

        def version_string(self) -> str:
            return ""

        def send_header(self, keyword: str, value: str) -> None:
            if keyword.lower() in ("server", "date") and not value:
                return
            super().send_header(keyword, value)

    return Handler


def start(week: int, certs: Path = HERE / "certs") -> list[_Server]:
    servers = []
    for spec in sites(week):
        cert = leaf(certs, spec["key"], spec["days"])
        https = _Server(("127.0.0.1", spec["port"]), _handler(spec["routes"], None))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(*cert)
        https.socket = ctx.wrap_socket(https.socket, server_side=True)
        target = f"https://localhost:{spec['port']}" if spec["redirect"] else None
        plain = _Server(("127.0.0.1", spec["http"]), _handler(spec["routes"], target))
        for server in (https, plain):
            threading.Thread(target=server.serve_forever, daemon=True).start()
            servers.append(server)
    return servers


def stop(servers: list[_Server]) -> None:
    for server in servers:
        server.shutdown()
        server.server_close()


# --- commands -------------------------------------------------------------------------------


def cmd_serve(args) -> int:
    servers = start(args.week)
    print(f"Lab week {args.week} is up: https://localhost:8441 8442 8443 (Ctrl-C to stop)")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        stop(servers)
    return 0


def cmd_demo(args) -> int:
    """Run two weekly rounds against the lab in a scratch copy, the way the GitHub Action would."""
    from ronda.cli import main

    # Absolute path: the demo changes into this folder, so a relative --dir would nest itself.
    work = (Path(args.dir) if args.dir else Path(tempfile.mkdtemp(prefix="ronda-lab-"))).resolve()
    work.mkdir(parents=True, exist_ok=True)
    for name in ("ronda.toml", "dns.json"):
        shutil.copy(HERE / name, work / name)
    certs = work / "certs"
    os.chdir(work)
    code = 0
    for week in (1, 2):
        servers = start(week, certs)
        try:
            print(f"\n=== week {week} ===", flush=True)
            argv = ["run", "--dns-file", "dns.json", "--explain", "--issue", "issue.md"]
            code = main(argv)
        finally:
            stop(servers)
    issue = work / "issue.md"
    print(f"\nIssue body for the new problems: {issue if issue.exists() else 'none'}")
    print(f"Everything is in {work}")
    return 0 if issue.exists() and code in (0, 1) else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("serve", help="start the lab sites")
    p.add_argument("--week", type=int, choices=[1, 2], default=1)
    p.set_defaults(func=cmd_serve)
    p = sub.add_parser("demo", help="two weekly rounds end to end in a scratch folder")
    p.add_argument("--dir", help="folder to work in (default: a new temporary folder)")
    p.set_defaults(func=cmd_demo)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
