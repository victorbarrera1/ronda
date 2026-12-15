import pytest

from ronda.config import ConfigError, load
from ronda.dns import FileResolver
from ronda.grade import grade
from ronda.http import Target
from ronda.scan import scan_all, scan_site

HTML = [("Content-Type", "text/html")]
GOOD = HTML + [
    ("Server", "nginx"),
    ("Strict-Transport-Security", "max-age=63072000"),
    ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "camera=()"),
]
DNS = FileResolver(
    {
        "good.example": {"TXT": ["v=spf1 -all"], "CAA": ['0 issue "x"']},
        "_dmarc.good.example": {"TXT": ["v=DMARC1; p=reject"]},
    }
)


def test_scan_a_clean_and_a_broken_site(serve, ca):
    good = serve(
        {
            "/": (200, GOOD, b"ok"),
            "/.well-known/security.txt": (200, HTML, b"Contact: mailto:s@good.example"),
        },
        days=120,
    )
    bad = serve({"/": (200, HTML, b"ok"), "/.env": (200, HTML, b"DB_HOST=x\nDB_USER=y\n")}, days=6)
    targets = [
        Target("Good", f"https://localhost:{good.port}", "http://localhost:1", "good.example", ca.ca_file),
        Target("Bad", f"https://localhost:{bad.port}", "http://localhost:1", "bad.example", ca.ca_file),
    ]
    snap = scan_all(targets, resolver=DNS, timeout=3)
    good_r, bad_r = snap.sites
    assert good_r.findings == [] and grade(good_r.findings) == "A"
    assert good_r.platform == "nginx" and good_r.facts["tls_days_left"] >= 119
    ids = {f.id for f in bad_r.findings}
    assert {"exposure.env", "tls.expiring", "email.dmarc.missing"} <= ids
    assert grade(bad_r.findings) == "F"
    assert snap.taken_at.endswith("Z") and good_r.scanned_at == snap.taken_at


def test_selected_checks_only_and_broken_checks(serve, ca, monkeypatch):
    site = serve({"/": (200, HTML, b"ok")})
    t = Target("S", f"https://localhost:{site.port}", ca_file=ca.ca_file, checks=("headers", "tls"))
    from ronda import scan

    def boom(ctx):
        raise RuntimeError("kaput")

    monkeypatch.setitem(scan.CHECKS, "tls", boom)
    result = scan_site(t)
    assert {f.category for f in result.findings} == {"headers", "ronda"}
    assert any("kaput" in f.evidence for f in result.findings)


def test_unreachable_site_is_marked(serve):
    site = serve()
    port = site.port
    site.stop()
    result = scan_site(Target("Down", f"https://localhost:{port}", "http://localhost:1"), timeout=2)
    assert result.error == "unreachable over HTTPS"
    assert result.facts["checked"] == ["https"]  # no resolver, so no email check either
    assert [f.id for f in result.findings] == ["https.unreachable"]


def test_load_config(tmp_path):
    (tmp_path / "ronda.toml").write_text(
        """
[settings]
timeout = 5
lang = "es"
output = "public"

[llm]
base_url = "http://localhost:11434/v1"
model = "llama3.1:8b"

[[site]]
name = "Farmacia Centro"
url = "farmacia.example/"
client = "Ana"
ca_file = "certs/ca.pem"

[[site]]
url = "https://shop.example"
checks = ["tls", "email"]
""",
        encoding="utf-8",
    )
    cfg = load(tmp_path / "ronda.toml")
    a, b = cfg.sites
    assert a.url == "https://farmacia.example" and a.client == "Ana"
    assert a.ca_file == str(tmp_path / "certs" / "ca.pem")
    assert b.name == "shop.example" and b.checks == ("tls", "email")
    assert cfg.timeout == 5 and cfg.lang == "es" and cfg.output == tmp_path / "public"
    assert cfg.llm.enabled and cfg.llm.api_key_env == "OPENAI_API_KEY"
    assert cfg.site("farmacia-centro") is a


@pytest.mark.parametrize(
    "body, message",
    [
        ("", "lists no"),
        ("[[site]]\nname='x'", "has no url"),
        ("[[site]]\nurl='a.example'\nchecks=['ports']", "unknown checks"),
        ("[[site]]\nurl='a.example'\n[[site]]\nurl='a.example'", "unique"),
        ("[[site", "ronda.toml"),
    ],
)
def test_config_errors(tmp_path, body, message):
    (tmp_path / "ronda.toml").write_text(body, encoding="utf-8")
    with pytest.raises(ConfigError, match=message):
        load(tmp_path / "ronda.toml")
    with pytest.raises(ConfigError, match="ronda init"):
        load(tmp_path / "missing.toml")
