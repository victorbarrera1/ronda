import json

import pytest

from ronda.dashboard import markdown, render, sparkline, write
from ronda.models import Finding, Severity, SiteResult, Snapshot


def f(fid, sev=Severity.MEDIUM, category="headers"):
    details = {}
    if fid.startswith("headers.missing."):
        details = {"header": "Content-Security-Policy", "recommended": "default-src 'self'"}
    return Finding(fid, category, sev, f"title {fid}", f"evidence `{fid}`", f"fix {fid}", details)


def site(name, findings, **facts):
    return SiteResult(
        name=name, url=f"https://{name}.example", scanned_at="t", findings=findings, facts=facts
    )


def history():
    week1 = Snapshot(
        "2026-12-07T09:00:00Z",
        [
            site("Bakery", [f("headers.missing.content-security-policy")], tls_days_left=16),
            site("Agency", []),
        ],
    )
    week2 = Snapshot(
        "2026-12-14T09:00:00Z",
        [
            site(
                "Bakery",
                [
                    f("exposure.env", Severity.CRITICAL, "exposure"),
                    f("headers.missing.content-security-policy"),
                ],
                tls_days_left=9,
            ),
            site("Agency", [], tls_days_left=80),
        ],
    )
    week2.sites[0].platform = "nginx"
    week2.sites[0].client = "Panadería Lucía"
    return [week1, week2]


def test_render_summary_table_and_details():
    page = render(history(), {"bakery": "# Security check: Bakery\n\n- **Urgent:** rotate the keys"})
    assert page.startswith("<!doctype html>") and "<script" not in page
    # Worst site first, with grade, trend and change since last round.
    assert page.index('href="#bakery"') < page.index('href="#agency"')
    assert "+1 new" in page and "first round" not in page
    assert "9 d" in page and "Panadería Lucía" in page
    assert "<polyline" in page
    # Findings, the nginx snippet and the client report.
    assert "title exposure.env" in page and '<span class="new">new</span>' in page
    assert "add_header Content-Security-Policy" in page
    assert "<b>Urgent:</b> rotate the keys" in page and 'href="reports/bakery.md"' in page
    assert "Every check passed." in page


def test_render_escapes_everything_from_sites():
    evil = site(
        "<script>alert(1)</script>", [Finding("x", "headers", Severity.LOW, "<img src=x>", "<b>", "fix")]
    )
    page = render([Snapshot("2026-12-14T09:00:00Z", [evil])], {evil.slug: "<iframe src=x>"})
    assert "<script>alert" not in page and "<img src=x>" not in page and "<iframe" not in page
    assert "&lt;script&gt;" in page


def test_first_round_and_no_history():
    page = render(history()[:1])
    assert "first round" in page
    with pytest.raises(ValueError):
        render([])


def test_sparkline_and_markdown():
    assert "-" in sparkline([90])
    up = sparkline([60, 80, 100])
    assert "var(--ok)" in up and "60, 80, 100" in up
    assert "var(--crit)" in sparkline([100, 52])
    html = markdown("# Title\n\nSome `code` here\nand more.\n\n- one\n- **two**\n\n---\n_footer_")
    assert "<h2>Title</h2>" in html and "<p>Some <code>code</code> here and more.</p>" in html
    assert "<li><b>two</b></li>" in html and "<hr>" in html and "<i>footer</i>" in html


def test_write_files(tmp_path):
    index = write(tmp_path / "site", history(), {"bakery": "# report"}, title="Client sites")
    assert "<title>Client sites</title>" in index.read_text(encoding="utf-8")
    latest = json.loads((tmp_path / "site" / "latest.json").read_text(encoding="utf-8"))
    assert latest["taken_at"] == "2026-12-14T09:00:00Z"
    assert (tmp_path / "site" / "reports" / "bakery.md").read_text(encoding="utf-8") == "# report"
