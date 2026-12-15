"""Files that should never be public: repositories, secrets, backups, debug pages.

Each path is requested once, at most 4 KB are read, and a file only counts as
exposed when its content looks like the real thing (so a "200 OK" error page is
not a finding). ronda never stores or prints what it read.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from ronda.checks import Context
from ronda.http import Response
from ronda.models import Finding, Severity

ENV_LINE = re.compile(r"^\s*(export\s+)?[A-Z][A-Z0-9_]{1,63}\s*=", re.M)


def _git_head(r: Response) -> bool:
    text = r.text.strip()
    return text.startswith("ref: refs/") or bool(re.fullmatch(r"[0-9a-f]{40}", text))


def _dotenv(r: Response) -> bool:
    return "<html" not in r.text.lower() and len(ENV_LINE.findall(r.text)) >= 2


def _wp_config(r: Response) -> bool:
    text = r.text
    return "<html" not in text.lower() and "define(" in text and ("DB_PASSWORD" in text or "DB_NAME" in text)


def _ds_store(r: Response) -> bool:
    return r.body[:8] == b"\x00\x00\x00\x01Bud1"


def _phpinfo(r: Response) -> bool:
    return "<title>PHP " in r.text and "phpinfo()" in r.text


def _server_status(r: Response) -> bool:
    return "Apache Server Status" in r.text


def _sql_dump(r: Response) -> bool:
    head = r.text[:2048]
    return "<html" not in head.lower() and ("CREATE TABLE" in head or "INSERT INTO" in head)


@dataclass(frozen=True)
class Exposure:
    path: str
    looks_real: Callable[[Response], bool]
    key: str
    severity: Severity
    what: str
    fix: str


EXPOSURES = [
    Exposure(
        "/.git/HEAD",
        _git_head,
        "git",
        Severity.CRITICAL,
        "The Git repository is downloadable, including source code and its full history",
        "Block every path that starts with `/.git` in the web server, and deploy without the .git folder. "
        "Then rotate any secret that was ever committed.",
    ),
    Exposure(
        "/.env",
        _dotenv,
        "env",
        Severity.CRITICAL,
        "The .env file with the site's settings and secrets is downloadable",
        "Move .env out of the public folder (or deny `/.env` in the server), then rotate every key, "
        "password and token it contains: assume they were copied.",
    ),
    Exposure(
        "/wp-config.php.bak",
        _wp_config,
        "wp-config-backup",
        Severity.CRITICAL,
        "A backup of wp-config.php, with the database password, is downloadable",
        "Delete the backup file from the server and change the database password.",
    ),
    Exposure(
        "/backup.sql",
        _sql_dump,
        "sql-dump",
        Severity.CRITICAL,
        "A database dump is downloadable",
        "Delete the dump from the public folder, keep backups outside the web root, and treat the data "
        "as leaked (customers' personal data may need to be reported).",
    ),
    Exposure(
        "/phpinfo.php",
        _phpinfo,
        "phpinfo",
        Severity.MEDIUM,
        "A phpinfo() page shows the server's full configuration",
        "Delete phpinfo.php from the server.",
    ),
    Exposure(
        "/server-status",
        _server_status,
        "server-status",
        Severity.MEDIUM,
        "Apache's status page shows live visitor requests",
        "Restrict `/server-status` to localhost (`Require local`) or disable mod_status.",
    ),
    Exposure(
        "/.DS_Store",
        _ds_store,
        "ds-store",
        Severity.LOW,
        "A macOS .DS_Store file lists the names of files in the folder",
        "Delete .DS_Store files from the server and add them to your deploy ignore list.",
    ),
]


def check_exposure(ctx: Context) -> list[Finding]:
    if ctx.probe.page() is None:
        return []
    findings: list[Finding] = []
    for exp in EXPOSURES:
        resp = ctx.probe.get(exp.path)
        if resp is None or resp.status != 200 or not exp.looks_real(resp):
            continue
        findings.append(
            Finding(
                id=f"exposure.{exp.key}",
                category="exposure",
                severity=exp.severity,
                title=exp.what,
                evidence=f"GET {exp.path} answered 200 and the content matches a real {exp.key} file. "
                "ronda did not keep or print the content.",
                fix=exp.fix,
                details={"path": exp.path},
            )
        )

    sec = ctx.probe.get("/.well-known/security.txt")
    if sec is None or sec.status != 200 or "contact:" not in sec.text.lower():
        findings.append(
            Finding(
                id="exposure.no_security_txt",
                category="exposure",
                severity=Severity.INFO,
                title="No security.txt",
                evidence="/.well-known/security.txt is missing or has no Contact line.",
                fix="Publish /.well-known/security.txt with a Contact line and an Expires date (RFC 9116), "
                "so people who find a problem know whom to tell.",
            )
        )
    return findings
