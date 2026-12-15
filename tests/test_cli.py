import json
from pathlib import Path

import pytest

from ronda.cli import main

HTML = [("Content-Type", "text/html")]
DNS = {
    "shop.example": {"TXT": ["v=spf1 -all"], "CAA": ['0 issue "x"']},
    "_dmarc.shop.example": {"TXT": ["v=DMARC1; p=reject"]},
}


@pytest.fixture
def project(tmp_path, serve, ca):
    site = serve({"/": (200, HTML + [("Server", "nginx/1.18.0")], b"<h1>shop</h1>")}, days=60)
    (tmp_path / "dns.json").write_text(json.dumps(DNS))
    (tmp_path / "ronda.toml").write_text(
        f"""
[settings]
title = "Agency sites"
lang = "es"

[[site]]
name = "Shop"
url = "https://localhost:{site.port}"
http_url = "http://localhost:1"
domain = "shop.example"
ca_file = "{Path(ca.ca_file).as_posix()}"
client = "Shop Ltd"
""",
        encoding="utf-8",
    )
    return tmp_path, site


def run(capsys, *argv):
    code = main(list(argv))
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_init_writes_config_and_workflow(tmp_path, capsys):
    code, out, _ = run(capsys, "init", "--dir", str(tmp_path))
    assert code == 0
    assert "[[site]]" in (tmp_path / "ronda.toml").read_text(encoding="utf-8")
    workflow = (tmp_path / ".github" / "workflows" / "ronda.yml").read_text(encoding="utf-8")
    assert "ronda run --explain --issue issue.md" in workflow and "PRIVATE" in workflow
    code, out, _ = run(capsys, "init", "--dir", str(tmp_path))
    assert code == 1 and "--force" in out


def test_scan_one_url(serve, ca, tmp_path, capsys):
    site = serve({"/": (200, HTML, b"ok"), "/.git/HEAD": (200, [], b"ref: refs/heads/main\n")})
    url = f"https://localhost:{site.port}"
    code, out, _ = run(
        capsys,
        "scan",
        url,
        "--ca-file",
        str(ca.ca_file),
        "--http-url",
        "http://localhost:1",
        "--skip",
        "email",
        "--fail-on",
        "high",
    )
    assert code == 1
    assert "CRITICAL" in out and "Grade F" in out and "fix:" in out
    code, out, _ = run(capsys, "scan", url, "--ca-file", str(ca.ca_file), "--skip", "email", "--json")
    data = json.loads(out)
    assert code == 0 and "exposure.git" in {f["id"] for f in data["sites"][0]["findings"]}


def test_two_rounds_history_issue_dashboard_and_reports(project, capsys, monkeypatch):
    folder, site = project
    monkeypatch.chdir(folder)
    summary = folder / "summary.md"
    code, out, _ = run(
        capsys, "run", "--dns-file", "dns.json", "--explain", "--issue", "issue.md", "--summary", str(summary)
    )
    assert code == 0 and "first round" in out and "Shop" in out
    assert not (folder / "issue.md").exists()
    report = (folder / ".ronda" / "reports" / "shop.md").read_text(encoding="utf-8")
    assert report.startswith("# Revisión de seguridad: Shop")

    # A week later someone leaves a .env file on the server.
    site.routes["/.env"] = (200, [], b"DB_HOST=db\nDB_PASSWORD=hunter2zz\n")
    code, out, _ = run(
        capsys,
        "run",
        "--dns-file",
        "dns.json",
        "--issue",
        "issue.md",
        "--summary",
        str(summary),
        "--fail-on",
        "critical",
    )
    assert code == 1 and "+1 new" in out
    issue = (folder / "issue.md").read_text(encoding="utf-8")
    assert "### Shop" in issue and "critical" in issue and "hunter2zz" not in issue
    assert summary.read_text(encoding="utf-8").count("## ronda: round of") == 2
    assert len(list((folder / ".ronda" / "history").glob("*.json"))) == 2

    page = (folder / "site" / "index.html").read_text(encoding="utf-8")
    assert "<title>Agency sites</title>" in page and "Shop Ltd" in page and "reports/shop.md" in page

    code, out, _ = run(capsys, "diff")
    assert code == 0 and "+ critical" in out
    code, out, _ = run(capsys, "diff", "--format", "issue", "--alert", "critical")
    assert "### Shop" in out
    code, out, _ = run(capsys, "fix", "shop")
    assert "add_header" in out and "nginx" in out
    code, out, _ = run(capsys, "fix", "Shop", "--platform", "netlify")
    assert "/*" in out.splitlines() and "_headers" in out
    code, out, _ = run(capsys, "explain", "Shop", "--lang", "en")
    assert out.startswith("# Security check: Shop") and "passwords and keys is public" in out
    code, out, _ = run(capsys, "dashboard")
    assert code == 0 and "index.html" in out


def test_errors_exit_2(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    code, _, err = run(capsys, "run")
    assert code == 2 and "ronda init" in err
    (tmp_path / "ronda.toml").write_text('[[site]]\nname = "A"\nurl = "https://a.example"\n')
    code, _, err = run(capsys, "explain", "A")
    assert code == 2 and "ronda run" in err
    code, _, err = run(capsys, "fix", "nope")
    assert code == 2
