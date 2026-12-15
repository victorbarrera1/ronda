import pytest

from ronda.checks import Context
from ronda.checks.email import check_email
from ronda.dns import DnsError, FileResolver
from ronda.http import Probe, Target
from ronda.models import Severity


def run(records, url="https://www.shop.example"):
    ctx = Context(probe=Probe(Target(name="t", url=url)), resolver=FileResolver(records))
    return {f.id: f for f in check_email(ctx)}, ctx


def test_well_configured_domain():
    found, ctx = run(
        {
            "shop.example": {
                "MX": ["mx.mail.example"],
                "TXT": ["google-site-verification=x", "v=spf1 include:_spf.mail.example -all"],
                "CAA": ['0 issue "letsencrypt.org"'],
            },
            "_dmarc.shop.example": {"TXT": ["v=DMARC1; p=reject; rua=mailto:d@shop.example"]},
        }
    )
    assert found == {}
    assert ctx.facts["dmarc_policy"] == "reject" and ctx.facts["mail_domain"] == "shop.example"


def test_domain_with_nothing():
    found, _ = run({})
    assert set(found) == {"email.spf.missing", "email.dmarc.missing", "email.caa.missing"}
    assert "never sends" in found["email.spf.missing"].fix
    assert "p=reject" in found["email.dmarc.missing"].fix


def test_weak_records():
    found, _ = run(
        {
            "shop.example": {"MX": ["mx.example"], "TXT": ["v=spf1 a mx +all"]},
            "_dmarc.shop.example": {"TXT": ["v=DMARC1; p=none"]},
        }
    )
    assert found["email.spf.allow_all"].severity is Severity.HIGH
    assert found["email.dmarc.monitor_only"].severity is Severity.LOW


def test_neutral_and_duplicate_spf():
    found, _ = run({"shop.example": {"TXT": ["v=spf1 mx ?all"]}})
    assert "email.spf.neutral" in found
    found, _ = run({"shop.example": {"TXT": ["v=spf1 mx -all", "v=spf1 include:x -all"]}})
    assert found["email.spf.multiple"].details["count"] == 2


def test_dns_failure_is_reported_not_raised():
    class Broken:
        def lookup(self, name, rtype):
            raise DnsError("MX lookup for shop.example failed: Timeout")

    ctx = Context(probe=Probe(Target(name="t", url="https://shop.example")), resolver=Broken())
    (finding,) = check_email(ctx)
    assert finding.id == "email.dns_error" and finding.severity is Severity.INFO


def test_no_resolver_skips_the_check():
    assert check_email(Context(probe=Probe(Target(name="t", url="https://a.example")))) == []


def test_file_resolver_ignores_case_and_trailing_dot(tmp_path):
    path = tmp_path / "dns.json"
    path.write_text('{"A.Example.": {"TXT": ["v=spf1 -all"]}}', encoding="utf-8")
    resolver = FileResolver.from_file(path)
    assert resolver.lookup("a.example", "txt") == ["v=spf1 -all"]
    assert resolver.lookup("b.example", "TXT") == []


@pytest.mark.parametrize("rtype", ["TXT", "MX"])
def test_system_resolver_handles_missing_names(rtype):
    from ronda.dns import SystemResolver

    resolver = SystemResolver(timeout=3)
    try:
        assert resolver.lookup("does-not-exist.invalid", rtype) == []
    except DnsError:
        pytest.skip("no DNS in this environment")
