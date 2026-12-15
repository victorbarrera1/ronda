from ronda.http import FetchError, Probe, Target, fetch

HTML = [("Content-Type", "text/html")]


def target(site, ca, **kw) -> Target:
    return Target(name="t", url=f"https://localhost:{site.port}", ca_file=ca.ca_file, **kw)


def test_fetch_reads_a_bounded_body(serve, ca):
    site = serve({"/big": (200, HTML, b"x" * 10_000)})
    resp = fetch(f"https://localhost:{site.port}/big", ca_file=ca.ca_file, max_bytes=100)
    assert resp.status == 200 and len(resp.body) == 100
    assert resp.header("CONTENT-TYPE") == "text/html"


def test_fetch_errors_are_fetch_errors():
    try:
        fetch("ftp://example.com")
    except FetchError as exc:
        assert "not an http" in str(exc)
    else:
        raise AssertionError("expected FetchError")


def test_probe_caches_and_follows_same_host_redirects(serve, ca):
    site = serve(
        {
            "/": (301, [("Location", "/home")], b""),
            "/home": (302, [("Location", "/es/?a=1")], b""),
            "/es/?a=1": (200, HTML, b"<h1>hola</h1>"),
        }
    )
    probe = Probe(target(site, ca))
    page = probe.page()
    assert page.status == 200 and b"hola" in page.body
    assert not probe.insecure
    probe.page()
    assert site.hits == ["/", "/home", "/es/?a=1"]


def test_probe_stops_at_redirects_to_other_hosts(serve, ca):
    site = serve({"/": (302, [("Location", "https://elsewhere.example/")], b"")})
    page = Probe(target(site, ca)).page()
    assert page.status == 302


def test_untrusted_certificate_is_recorded_and_checks_go_on(serve):
    site = serve({"/": (200, HTML, b"ok")})
    probe = Probe(Target(name="t", url=f"https://localhost:{site.port}"))
    page = probe.get("/")
    assert page.status == 200
    assert probe.insecure and probe.cert_error


def test_unreachable_site_returns_none(serve, ca):
    site = serve()
    port = site.port
    site.stop()
    probe = Probe(Target(name="t", url=f"https://localhost:{port}"), timeout=2)
    assert probe.get("/") is None
    assert probe.errors


def test_plain_http(serve, ca):
    plain = serve({"/": (301, [("Location", "https://localhost/")], b"")}, tls=False)
    t = Target(name="t", url="https://localhost:1", http_url=f"http://localhost:{plain.port}")
    resp = Probe(t).plain()
    assert resp.status == 301


def test_target_defaults():
    t = Target(name="t", url="https://www.shop.example/store")
    assert t.host == "www.shop.example" and t.port == 443
    assert t.https_url == "https://www.shop.example"
    assert t.plain_url == "http://www.shop.example"
    assert t.mail_domain == "shop.example"
    assert Target(name="t", url="http://a.example:8080", domain="b.example").mail_domain == "b.example"
    assert Target(name="t", url="http://a.example").https_url == "https://a.example"
