from ronda.checks import Context
from ronda.checks.exposure import check_exposure
from ronda.http import Probe, Target
from ronda.models import Severity

HTML = [("Content-Type", "text/html")]
TEXT = [("Content-Type", "text/plain")]
SECURITY_TXT = (200, TEXT, b"Contact: mailto:security@example.com\nExpires: 2027-12-31T00:00:00Z\n")


def run(serve, ca, routes, default=None):
    routes = {"/": (200, HTML, b"<h1>home</h1>"), **routes}
    site = serve(routes, default=default)
    t = Target(name="t", url=f"https://localhost:{site.port}", ca_file=ca.ca_file)
    return {f.id: f for f in check_exposure(Context(probe=Probe(t)))}, site


def test_clean_site(serve, ca):
    found, site = run(serve, ca, {"/.well-known/security.txt": SECURITY_TXT})
    assert found == {}
    assert len(site.hits) == 9  # home page + 7 files + security.txt, one request each


def test_real_exposures_are_found_without_keeping_content(serve, ca):
    secret = b"DB_HOST=localhost\nDB_PASSWORD=hunter2\nSTRIPE_KEY=sk_live_123\n"
    found, _ = run(
        serve,
        ca,
        {
            "/.git/HEAD": (200, TEXT, b"ref: refs/heads/main\n"),
            "/.env": (200, TEXT, secret),
            "/.DS_Store": (200, [("Content-Type", "application/octet-stream")], b"\x00\x00\x00\x01Bud1rest"),
            "/wp-config.php.bak": (200, TEXT, b"<?php\ndefine( 'DB_PASSWORD', 'x' );\n"),
            "/phpinfo.php": (200, HTML, b"<html><title>PHP 8.1 - phpinfo()</title>"),
        },
    )
    assert found["exposure.git"].severity is Severity.CRITICAL
    assert found["exposure.env"].severity is Severity.CRITICAL
    assert found["exposure.wp-config-backup"].severity is Severity.CRITICAL
    assert found["exposure.ds-store"].severity is Severity.LOW
    assert found["exposure.phpinfo"].severity is Severity.MEDIUM
    assert "exposure.no_security_txt" in found
    for f in found.values():
        assert "hunter2" not in f.evidence + f.title + f.fix + str(f.details)


def test_soft_404_pages_are_not_findings(serve, ca):
    page = (200, HTML, b"<html><body>Page not found. DB_NAME=x\nAPI=1</body></html>")
    found, _ = run(serve, ca, {}, default=page)
    assert set(found) == {"exposure.no_security_txt"}
