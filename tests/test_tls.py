from ronda.checks import Context
from ronda.checks.tls import check_https, check_tls
from ronda.http import Probe, Target
from ronda.models import Severity

HTML = [("Content-Type", "text/html")]


def ctx_for(site, ca, plain=None, **kw) -> Context:
    t = Target(
        name="t",
        url=f"https://localhost:{site.port}",
        http_url=f"http://localhost:{plain.port}" if plain else "http://localhost:1",
        ca_file=ca.ca_file if ca else None,
        **kw,
    )
    return Context(probe=Probe(t, timeout=3))


def ids(findings):
    return {f.id: f for f in findings}


def test_healthy_certificate_records_facts(serve, ca):
    site = serve({"/": (200, HTML, b"ok")}, days=200)
    ctx = ctx_for(site, ca)
    assert check_tls(ctx) == []
    assert 199 <= ctx.facts["tls_days_left"] <= 200
    assert ctx.facts["tls_version"].startswith("TLSv1.")
    assert ctx.facts["tls_issuer"] == "ronda test CA"


def test_expiring_certificate_gets_worse_closer_to_the_date(serve, ca):
    soon = check_tls(ctx_for(serve({"/": (200, HTML, b"")}, days=5), ca))
    later = check_tls(ctx_for(serve({"/": (200, HTML, b"")}, days=15), ca))
    assert ids(soon)["tls.expiring"].severity is Severity.HIGH
    assert ids(later)["tls.expiring"].severity is Severity.MEDIUM
    assert ids(soon)["tls.expiring"].details["days_left"] == 5


def test_expired_and_untrusted_certificates_are_critical(serve, ca):
    expired = check_tls(ctx_for(serve({"/": (200, HTML, b"")}, days=-3), ca))
    assert ids(expired)["tls.expired"].severity is Severity.CRITICAL
    untrusted = check_tls(ctx_for(serve({"/": (200, HTML, b"")}), None))
    assert ids(untrusted)["tls.untrusted"].severity is Severity.CRITICAL


def test_https_redirect_from_plain_http(serve, ca):
    site = serve({"/": (200, HTML, b"ok")})
    good = serve({"/": (301, [("Location", "https://localhost/")], b"")}, tls=False)
    bad = serve({"/": (200, HTML, b"ok")}, tls=False)
    assert check_https(ctx_for(site, ca, good)) == []
    finding = ids(check_https(ctx_for(site, ca, bad)))["https.no_redirect"]
    assert finding.severity is Severity.MEDIUM and "answered 200" in finding.evidence


def test_site_without_https(serve, ca):
    site = serve()
    port = site.port
    site.stop()
    t = Target(name="t", url=f"https://localhost:{port}", http_url="http://localhost:1")
    ctx = Context(probe=Probe(t, timeout=2))
    found = ids(check_https(ctx))
    assert found["https.unreachable"].severity is Severity.HIGH
    assert check_tls(ctx) == []
