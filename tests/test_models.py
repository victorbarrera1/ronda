import pytest

from ronda.grade import grade, score
from ronda.models import Finding, Severity, SiteResult, Snapshot, slugify


def finding(sev: Severity, fid: str = "x.y") -> Finding:
    return Finding(id=fid, category="x", severity=sev, title="t", evidence="e", fix="f")


def test_severity_parse_and_label():
    assert Severity.parse("High") is Severity.HIGH
    assert Severity.CRITICAL.label == "critical"
    with pytest.raises(ValueError, match="unknown severity"):
        Severity.parse("urgent")


def test_snapshot_round_trip():
    site = SiteResult(
        name="Bakery Shop",
        url="https://bakery.example",
        scanned_at="2026-12-15T10:00:00Z",
        findings=[finding(Severity.LOW, "b"), Finding("a", "tls", Severity.HIGH, "t", "e", "f", {"days": 5})],
        facts={"tls_days_left": 5},
        platform="nginx",
        client="Ana",
    )
    snap = Snapshot(taken_at="2026-12-15T10:00:00Z", sites=[site], version="0.1.0")
    again = Snapshot.from_dict(snap.to_dict())
    assert again.to_dict() == snap.to_dict()
    assert again.site("bakery-shop").findings[0].id == "a"  # sorted, worst first
    assert again.site("Bakery Shop").client == "Ana"
    assert again.site("nope") is None


def test_slugify():
    assert slugify("Farmacia Ñuñoa #2") == "farmacia-u-oa-2"
    assert slugify("!!!") == "site"


def test_score_and_grade():
    assert score([]) == 100 and grade([]) == "A"
    assert grade([finding(Severity.LOW)] * 3) == "A"
    assert grade([finding(Severity.MEDIUM)] * 2) == "B"
    assert grade([finding(Severity.HIGH)]) == "C"
    assert grade([finding(Severity.MEDIUM)] * 5) == "D"
    assert grade([finding(Severity.MEDIUM)] * 6) == "F"
    assert grade([finding(Severity.CRITICAL)]) == "F"
    assert score([finding(Severity.CRITICAL)] * 3) == 0
