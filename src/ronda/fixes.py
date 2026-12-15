"""Ready-to-paste header config for the platform a site runs on.

The platform is guessed from response headers only. When the guess is wrong or
unknown, the generic block still lists every header and value.
"""

from __future__ import annotations

import json

from ronda.http import Response
from ronda.models import Finding

PLATFORMS = {
    "nginx": "nginx",
    "apache": "Apache (.htaccess or vhost)",
    "netlify": "Netlify (_headers file)",
    "vercel": "Vercel (vercel.json)",
    "cloudflare": "Cloudflare",
    "generic": "any server",
}


def detect_platform(resp: Response | None) -> str | None:
    if resp is None:
        return None
    server = (resp.header("server") or "").lower()
    if resp.header("x-vercel-id") or server == "vercel":
        return "vercel"
    if resp.header("x-nf-request-id") or "netlify" in server:
        return "netlify"
    if resp.header("cf-ray") or server == "cloudflare":
        return "cloudflare"
    if server.startswith("nginx") or server.startswith("openresty"):
        return "nginx"
    if server.startswith("apache") or server.startswith("litespeed"):
        return "apache"
    return None


def header_fixes(findings: list[Finding]) -> list[tuple[str, str]]:
    """(Header-Name, value) pairs that would close the header findings."""
    pairs: list[tuple[str, str]] = []
    for f in findings:
        if f.id.startswith("headers.missing."):
            name = f.details["header"]
            pretty = "X-Content-Type-Options" if name == "x-content-type-options" else name.title()
            pairs.append((pretty, f.details["recommended"]))
        elif f.id == "headers.hsts.short":
            pairs.append(("Strict-Transport-Security", "max-age=31536000; includeSubDomains"))
    order = {
        "Strict-Transport-Security": 0,
        "Content-Security-Policy": 1,
        "X-Frame-Options": 2,
        "X-Content-Type-Options": 3,
        "Referrer-Policy": 4,
        "Permissions-Policy": 5,
    }
    return sorted(dict(pairs).items(), key=lambda p: order.get(p[0], 9))


def snippet(platform: str | None, findings: list[Finding]) -> str | None:
    """A config block for ``platform`` that adds the missing headers, or None if none are missing."""
    pairs = header_fixes(findings)
    if not pairs:
        return None
    platform = platform if platform in PLATFORMS else "generic"
    if platform == "nginx":
        lines = ["# inside the server { } block that serves HTTPS"]
        lines += [f'add_header {k} "{v}" always;' for k, v in pairs]
        return "\n".join(lines)
    if platform == "apache":
        lines = ["# .htaccess or the <VirtualHost *:443> block (needs mod_headers)"]
        lines += [f'Header always set {k} "{v}"' for k, v in pairs]
        return "\n".join(lines)
    if platform in ("netlify", "cloudflare"):
        intro = (
            "# Cloudflare Pages: a _headers file in the output folder.\n"
            "# Proxied sites: Rules > Transform Rules > Response Header Modification, same values.\n"
            if platform == "cloudflare"
            else "# _headers file in the publish folder\n"
        )
        return intro + "/*\n" + "\n".join(f"  {k}: {v}" for k, v in pairs)
    if platform == "vercel":
        body = {
            "headers": [
                {"source": "/(.*)", "headers": [{"key": k, "value": v} for k, v in pairs]},
            ]
        }
        return "// vercel.json (merge with your existing settings)\n" + json.dumps(body, indent=2)
    return "\n".join(f"{k}: {v}" for k, v in pairs)
