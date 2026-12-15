from ronda.checks import Context
from ronda.checks.headers import check_cookies, check_headers
from ronda.http import Probe, Target
from ronda.models import Severity

GOOD = [
    ("Content-Type", "text/html"),
    ("Strict-Transport-Security", "max-age=63072000; includeSubDomains"),
    ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "camera=()"),
]


def run(serve, ca, headers, check=check_headers):
    site = serve({"/": (200, headers, b"<h1>hi</h1>")})
    t = Target(name="t", url=f"https://localhost:{site.port}", ca_file=ca.ca_file)
    return {f.id: f for f in check(Context(probe=Probe(t)))}


def test_good_headers_have_no_findings(serve, ca):
    assert run(serve, ca, GOOD) == {}


def test_missing_headers(serve, ca):
    found = run(serve, ca, [("Content-Type", "text/html")])
    assert set(found) == {
        "headers.missing.strict-transport-security",
        "headers.missing.content-security-policy",
        "headers.missing.x-frame-options",
        "headers.missing.x-content-type-options",
        "headers.missing.referrer-policy",
        "headers.missing.permissions-policy",
    }
    hsts = found["headers.missing.strict-transport-security"]
    assert hsts.severity is Severity.MEDIUM
    assert hsts.details["recommended"].startswith("max-age=")


def test_frame_ancestors_counts_as_framing_protection(serve, ca):
    headers = [h for h in GOOD if h[0] != "Content-Security-Policy"]
    headers.append(("Content-Security-Policy", "frame-ancestors 'self'"))
    assert "headers.missing.x-frame-options" not in run(serve, ca, headers)


def test_weak_values(serve, ca):
    headers = [h for h in GOOD if h[0] not in ("Strict-Transport-Security", "Content-Security-Policy")]
    headers += [
        ("Strict-Transport-Security", "max-age=3600"),
        ("Content-Security-Policy", "script-src 'self' 'unsafe-inline'; frame-ancestors 'self'"),
        ("Server", "nginx/1.18.0 (Ubuntu)"),
        ("X-Powered-By", "PHP/7.4.3"),
        ("X-Powered-By-Plain", "Next.js"),
    ]
    found = run(serve, ca, headers)
    assert found["headers.hsts.short"].details["max_age"] == 3600
    assert "headers.csp.unsafe_inline" in found
    assert found["headers.version_leak.server"].details["value"] == "nginx/1.18.0 (Ubuntu)"
    assert "headers.version_leak.x-powered-by" in found


def test_cookie_flags(serve, ca):
    headers = GOOD + [
        ("Set-Cookie", "PHPSESSID=abc; path=/"),
        ("Set-Cookie", "theme=dark; Secure; SameSite=Lax"),
        ("Set-Cookie", "csrftoken=x; Secure; HttpOnly; SameSite=Strict"),
    ]
    found = run(serve, ca, headers, check_cookies)
    assert set(found) == {
        "cookies.secure.PHPSESSID",
        "cookies.httponly.PHPSESSID",
        "cookies.samesite.PHPSESSID",
    }
    assert found["cookies.httponly.PHPSESSID"].severity is Severity.MEDIUM
