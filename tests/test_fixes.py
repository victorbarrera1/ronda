import json

from ronda.fixes import detect_platform, header_fixes, snippet
from ronda.http import Response
from ronda.models import Finding, Severity


def resp(*headers):
    return Response(url="https://x", status=200, headers=[(k.lower(), v) for k, v in headers])


def missing(header, value):
    return Finding(
        id=f"headers.missing.{header}",
        category="headers",
        severity=Severity.MEDIUM,
        title="t",
        evidence="e",
        fix="f",
        details={"header": header, "recommended": value},
    )


FINDINGS = [
    missing("x-content-type-options", "nosniff"),
    missing("strict-transport-security", "max-age=31536000; includeSubDomains"),
    Finding("tls.expiring", "tls", Severity.HIGH, "t", "e", "f"),
]


def test_detect_platform():
    assert detect_platform(resp(("Server", "nginx/1.18.0"))) == "nginx"
    assert detect_platform(resp(("Server", "Apache/2.4"))) == "apache"
    assert detect_platform(resp(("Server", "Vercel"), ("X-Vercel-Id", "x"))) == "vercel"
    assert detect_platform(resp(("Server", "Netlify"))) == "netlify"
    assert detect_platform(resp(("Server", "cloudflare"), ("CF-Ray", "1"))) == "cloudflare"
    assert detect_platform(resp(("Server", "gunicorn"))) is None
    assert detect_platform(None) is None


def test_header_fixes_are_ordered_and_only_for_headers():
    assert header_fixes(FINDINGS) == [
        ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
        ("X-Content-Type-Options", "nosniff"),
    ]


def test_snippets_per_platform():
    assert 'add_header X-Content-Type-Options "nosniff" always;' in snippet("nginx", FINDINGS)
    assert 'Header always set X-Content-Type-Options "nosniff"' in snippet("apache", FINDINGS)
    assert "/*\n  Strict-Transport-Security: max-age" in snippet("netlify", FINDINGS)
    assert "Transform Rules" in snippet("cloudflare", FINDINGS)
    vercel = snippet("vercel", FINDINGS)
    data = json.loads(vercel.split("\n", 1)[1])
    assert data["headers"][0]["headers"][1] == {"key": "X-Content-Type-Options", "value": "nosniff"}
    assert snippet(None, FINDINGS).startswith("Strict-Transport-Security: ")
    assert snippet("nginx", FINDINGS[2:]) is None
