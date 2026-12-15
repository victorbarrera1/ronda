"""Security headers on the home page, version leaks, and cookie flags."""

from __future__ import annotations

import re

from ronda.checks import Context
from ronda.models import Finding, Severity

HALF_YEAR = 15_552_000
VERSION = re.compile(r"\d+\.\d+")
SESSION_HINTS = ("sess", "sid", "token", "auth", "login", "jwt", "remember")

RECOMMENDED = {
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "content-security-policy": "frame-ancestors 'self'; object-src 'none'; base-uri 'self'",
    "x-content-type-options": "nosniff",
    "x-frame-options": "SAMEORIGIN",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=(), microphone=(), geolocation=()",
}


def _missing(header: str, severity: Severity, title: str, why: str) -> Finding:
    name = header.title() if header != "x-content-type-options" else "X-Content-Type-Options"
    return Finding(
        id=f"headers.missing.{header}",
        category="headers",
        severity=severity,
        title=title,
        evidence=f"The home page response has no {name} header.",
        fix=f"{why} Send `{name}: {RECOMMENDED[header]}`.",
        details={"header": header, "recommended": RECOMMENDED[header]},
    )


def check_headers(ctx: Context) -> list[Finding]:
    page = ctx.probe.page()
    if page is None:
        return []
    findings: list[Finding] = []
    h = {name: page.header(name) for name in RECOMMENDED}
    csp = h["content-security-policy"] or ""

    hsts = h["strict-transport-security"]
    if hsts is None:
        findings.append(
            _missing(
                "strict-transport-security",
                Severity.MEDIUM,
                "Browsers are not told to always use HTTPS",
                "Without HSTS, a visitor on public Wi-Fi can be pushed to a fake plain-HTTP copy.",
            )
        )
    else:
        match = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.I)
        max_age = int(match.group(1)) if match else 0
        if max_age < HALF_YEAR:
            findings.append(
                Finding(
                    id="headers.hsts.short",
                    category="headers",
                    severity=Severity.LOW,
                    title="HSTS is set for less than six months",
                    evidence=f"Strict-Transport-Security is `{hsts}` (max-age {max_age} seconds).",
                    fix="Raise max-age to at least 31536000 (one year) once HTTPS works everywhere.",
                    details={"max_age": max_age},
                )
            )

    if not csp:
        findings.append(
            _missing(
                "content-security-policy",
                Severity.MEDIUM,
                "No Content Security Policy",
                "A CSP limits the damage of injected scripts. Start with this safe base, then tighten it "
                "with Content-Security-Policy-Report-Only.",
            )
        )
    elif "'unsafe-inline'" in _directive(csp, "script-src") and "'nonce-" not in csp:
        findings.append(
            Finding(
                id="headers.csp.unsafe_inline",
                category="headers",
                severity=Severity.LOW,
                title="The CSP allows inline scripts",
                evidence="script-src contains 'unsafe-inline', so injected inline scripts still run.",
                fix="Move inline scripts to files, or use nonces or hashes instead of 'unsafe-inline'.",
            )
        )

    if h["x-frame-options"] is None and "frame-ancestors" not in csp:
        findings.append(
            _missing(
                "x-frame-options",
                Severity.MEDIUM,
                "Other sites can embed this site in a frame",
                "Framing lets an attacker trick visitors into clicking buttons (clickjacking).",
            )
        )
    if (h["x-content-type-options"] or "").lower() != "nosniff":
        findings.append(
            _missing(
                "x-content-type-options",
                Severity.LOW,
                "Browsers may guess file types",
                "MIME sniffing can turn an uploaded file into a script.",
            )
        )
    if h["referrer-policy"] is None:
        findings.append(
            _missing(
                "referrer-policy",
                Severity.LOW,
                "Full page addresses leak to other sites",
                "Without a referrer policy, browsers may send full URLs (with any tokens in them) to "
                "third parties.",
            )
        )
    if h["permissions-policy"] is None:
        findings.append(
            _missing(
                "permissions-policy",
                Severity.INFO,
                "No Permissions-Policy",
                "It switches off browser features the site doesn't use.",
            )
        )

    for name in ("server", "x-powered-by", "x-aspnet-version"):
        value = page.header(name)
        if value and VERSION.search(value):
            findings.append(
                Finding(
                    id=f"headers.version_leak.{name}",
                    category="headers",
                    severity=Severity.LOW,
                    title="The server announces its software version",
                    evidence=f"The response includes `{name.title()}: {value}`.",
                    fix="Hide version numbers (nginx: `server_tokens off;`, Apache: `ServerTokens Prod`, "
                    "PHP: `expose_php = Off`). It makes known-bug scans less precise.",
                    details={"header": name, "value": value},
                )
            )
    return findings


def check_cookies(ctx: Context) -> list[Finding]:
    page = ctx.probe.page()
    if page is None:
        return []
    findings: list[Finding] = []
    for raw in page.header_all("set-cookie"):
        name, _, rest = raw.partition("=")
        name = name.strip()
        attrs = {part.strip().split("=", 1)[0].lower() for part in rest.split(";")[1:]}
        if "secure" not in attrs:
            findings.append(_cookie(name, "secure", Severity.MEDIUM, "can be sent over plain HTTP", "Secure"))
        if "httponly" not in attrs and any(hint in name.lower() for hint in SESSION_HINTS):
            findings.append(
                _cookie(name, "httponly", Severity.MEDIUM, "can be read by scripts on the page", "HttpOnly")
            )
        if "samesite" not in attrs:
            findings.append(
                _cookie(
                    name, "samesite", Severity.LOW, "is sent with requests from other sites", "SameSite=Lax"
                )
            )
    return findings


def _cookie(name: str, flag: str, severity: Severity, problem: str, add: str) -> Finding:
    return Finding(
        id=f"cookies.{flag}.{name}",
        category="cookies",
        severity=severity,
        title=f"Cookie {name} {problem}",
        evidence=f"The home page sets cookie `{name}` without the {add.split('=')[0]} flag.",
        fix=f"Add `{add}` to the cookie in your framework's session or cookie settings.",
        details={"cookie": name, "flag": flag},
    )


def _directive(csp: str, name: str) -> str:
    for part in csp.split(";"):
        part = part.strip()
        if part.lower().startswith(name + " "):
            return part
    if name == "script-src":
        return _directive(csp, "default-src") if "default-src" in csp else ""
    return ""
