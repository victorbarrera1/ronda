from ronda.history import diff, issue_markdown, load_all, save
from ronda.models import Finding, Severity, SiteResult, Snapshot


def f(fid, sev=Severity.MEDIUM):
    return Finding(fid, "x", sev, f"title {fid}", f"evidence {fid}", f"fix {fid}")


def snap(taken, **sites):
    return Snapshot(
        taken_at=taken,
        sites=[
            SiteResult(name=n, url=f"https://{n}.example", scanned_at=taken, findings=fs)
            for n, fs in sites.items()
        ],
    )


def test_save_and_load_in_order(tmp_path):
    save(snap("2026-12-14T10:00:00Z", a=[]), tmp_path)
    save(snap("2026-12-01T10:00:00Z", a=[f("x")]), tmp_path)
    again = save(snap("2026-12-14T10:00:00Z", a=[]), tmp_path)
    assert again.name == "20261214T100000Z-2.json"
    assert [s.taken_at for s in load_all(tmp_path)] == [
        "2026-12-01T10:00:00Z",
        "2026-12-14T10:00:00Z",
        "2026-12-14T10:00:00Z",
    ]
    assert load_all(tmp_path / "nothing") == []


def test_runs_in_the_same_second_keep_their_order(tmp_path):
    for n in range(12):
        save(snap("2026-12-14T10:00:00Z", a=[f(f"run{n}")]), tmp_path)
    assert [s.sites[0].findings[0].id for s in load_all(tmp_path)] == [f"run{n}" for n in range(12)]


def test_diff_new_resolved_and_worse():
    old = snap("1", shop=[f("a"), f("b"), f("c", Severity.LOW)], blog=[])
    new = snap("2", shop=[f("b"), f("c", Severity.HIGH), f("d", Severity.CRITICAL)], blog=[], fresh=[f("z")])
    shop, blog, fresh = diff(old, new)
    assert [x.id for x in shop.new] == ["d"]
    assert [x.id for x in shop.resolved] == ["a"]
    assert [(a.severity, b.severity) for a, b in shop.worse] == [(Severity.LOW, Severity.HIGH)]
    assert (shop.grade_before, shop.grade_after) == ("B", "F")
    assert not blog.changed and fresh.first_run and fresh.new == []
    assert [x.id for x in shop.alerts(Severity.HIGH)] == ["d", "c"]


def test_issue_markdown():
    old = snap("1", shop=[f("a")])
    new = snap("2", shop=[f("a"), f("env", Severity.CRITICAL)])
    text = issue_markdown(diff(old, new), Severity.HIGH, "https://me.github.io/rounds/")
    assert "### shop (A -> F)" in text and "**critical**: title env" in text
    assert "https://me.github.io/rounds/" in text
    assert issue_markdown(diff(old, old), Severity.LOW) == ""
    assert issue_markdown(diff(None, new), Severity.LOW) == ""
