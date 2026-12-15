"""HTTPS reachability, redirect from plain HTTP, and the TLS certificate."""

from __future__ import annotations

import datetime as dt
import socket
import ssl

from ronda.checks import Context
from ronda.http import tls_context
from ronda.models import Finding, Severity

OLD_PROTOCOLS = {"TLSv1", "TLSv1.1", "SSLv3"}


def check_https(ctx: Context) -> list[Finding]:
    probe = ctx.probe
    findings: list[Finding] = []
    page = probe.page()
    if page is None:
        reason = probe.errors[-1].split(": ", 1)[-1] if probe.errors else "no answer"
        findings.append(
            Finding(
                id="https.unreachable",
                category="https",
                severity=Severity.HIGH,
                title="The site does not answer over HTTPS",
                evidence=f"A request to {probe.target.https_url}/ failed: {reason}.",
                fix="Serve the site over HTTPS with a free certificate (Let's Encrypt, or your host's "
                "automatic HTTPS), then check again.",
                details={"reason": reason},
            )
        )
        return findings
    ctx.facts["status"] = page.status

    plain = probe.plain()
    if plain is not None:
        location = plain.header("location") or ""
        redirects = plain.status in (301, 302, 303, 307, 308) and location.startswith("https://")
        if not redirects:
            seen = f"answered {plain.status}" + (f" with a redirect to {location}" if location else "")
            findings.append(
                Finding(
                    id="https.no_redirect",
                    category="https",
                    severity=Severity.MEDIUM,
                    title="Plain HTTP does not send visitors to HTTPS",
                    evidence=f"{probe.target.plain_url}/ {seen}.",
                    fix="Redirect every plain-HTTP request to HTTPS with a permanent (301) redirect.",
                    details={"status": plain.status},
                )
            )
    return findings


def check_tls(ctx: Context) -> list[Finding]:
    target = ctx.probe.target
    if not target.url.startswith("https://") and ctx.probe.page() is None:
        return []
    try:
        cert, version = _handshake(target.host, target.port, target.ca_file, ctx.probe.timeout)
    except ssl.SSLCertVerificationError as exc:
        return [_untrusted(target.host, exc.verify_message or str(exc))]
    except (OSError, ssl.SSLError):
        return []

    findings: list[Finding] = []
    expires = dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), dt.timezone.utc)
    days_left = int((expires - ctx.now).total_seconds() // 86400)
    issuer = _name(cert.get("issuer", ()))
    ctx.facts.update(
        tls_expires=expires.date().isoformat(),
        tls_days_left=days_left,
        tls_version=version,
        tls_issuer=issuer,
    )
    if days_left <= 21:
        severity = Severity.HIGH if days_left <= 7 else Severity.MEDIUM
        findings.append(
            Finding(
                id="tls.expiring",
                category="tls",
                severity=severity,
                title=f"The certificate expires in {days_left} days",
                evidence=f"The certificate for {target.host} is valid until {expires.date().isoformat()} "
                f"({days_left} days left), issued by {issuer}.",
                fix="Renew the certificate now, and check that automatic renewal works "
                "(for Let's Encrypt: `certbot renew --dry-run`).",
                details={"days_left": days_left, "expires": expires.date().isoformat()},
            )
        )
    if version in OLD_PROTOCOLS:
        findings.append(
            Finding(
                id="tls.old_protocol",
                category="tls",
                severity=Severity.HIGH,
                title=f"The server still negotiates {version}",
                evidence=f"A modern client was offered {version} by {target.host}.",
                fix="Turn off TLS 1.0 and 1.1 and allow only TLS 1.2 and 1.3.",
                details={"version": version},
            )
        )
    return findings


def _handshake(host: str, port: int, ca_file: str | None, timeout: float) -> tuple[dict, str]:
    context = tls_context(ca_file)
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with context.wrap_socket(raw, server_hostname=host) as tls:
            return tls.getpeercert() or {}, tls.version() or ""


def _untrusted(host: str, reason: str) -> Finding:
    expired = "expired" in reason.lower()
    return Finding(
        id="tls.expired" if expired else "tls.untrusted",
        category="tls",
        severity=Severity.CRITICAL,
        title="The certificate has expired" if expired else "Browsers do not trust the certificate",
        evidence=f"Certificate check for {host} failed: {reason}.",
        fix="Install a valid certificate for this exact host name, with its full chain "
        "(Let's Encrypt or your host's automatic HTTPS).",
        details={"reason": reason},
    )


def _name(rdns) -> str:
    values = {key: value for rdn in rdns for key, value in rdn}
    return values.get("organizationName") or values.get("commonName") or "an unknown issuer"
