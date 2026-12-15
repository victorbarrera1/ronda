"""Run every check on every site."""

from __future__ import annotations

import datetime as dt
from concurrent.futures import ThreadPoolExecutor

from ronda import __version__
from ronda.checks import Check, Context
from ronda.checks.email import check_email
from ronda.checks.exposure import check_exposure
from ronda.checks.headers import check_cookies, check_headers
from ronda.checks.tls import check_https, check_tls
from ronda.fixes import detect_platform
from ronda.http import Probe, Target
from ronda.models import Finding, Severity, SiteResult, Snapshot

CHECKS: dict[str, Check] = {
    "https": check_https,
    "tls": check_tls,
    "headers": check_headers,
    "cookies": check_cookies,
    "exposure": check_exposure,
    "email": check_email,
}


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def iso(moment: dt.datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def scan_site(
    target: Target, *, resolver=None, timeout: float = 10.0, now: dt.datetime | None = None
) -> SiteResult:
    now = now or utc_now()
    ctx = Context(probe=Probe(target, timeout=timeout), resolver=resolver, now=now)
    findings: list[Finding] = []
    checked: list[str] = []
    for name in target.checks:
        if name == "email" and resolver is None:
            continue
        checked.append(name)
        try:
            findings.extend(CHECKS[name](ctx))
        except Exception as exc:  # a broken check must not hide the others
            findings.append(
                Finding(
                    id=f"ronda.check_failed.{name}",
                    category="ronda",
                    severity=Severity.INFO,
                    title=f"The {name} check could not finish",
                    evidence=f"{exc.__class__.__name__}: {exc}",
                    fix="Run ronda again; if it repeats, please open an issue with this message.",
                )
            )
    page = ctx.probe.page() if ctx.probe._cache else None  # no extra request for DNS-only scans
    error = None
    if any(f.id == "https.unreachable" for f in findings):
        error = "unreachable over HTTPS"
        checked = [c for c in checked if c in ("https", "email")]
    ctx.facts["checked"] = checked
    return SiteResult(
        name=target.name,
        url=target.url,
        client=target.client,
        scanned_at=iso(now),
        findings=findings,
        facts=ctx.facts,
        platform=detect_platform(page),
        error=error,
    )


def scan_all(targets: list[Target], *, resolver=None, timeout: float = 10.0, workers: int = 4) -> Snapshot:
    now = utc_now()
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        results = list(pool.map(lambda t: scan_site(t, resolver=resolver, timeout=timeout, now=now), targets))
    return Snapshot(taken_at=iso(now), sites=results, version=__version__)
