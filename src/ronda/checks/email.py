"""Can someone send email pretending to be this domain? SPF, DMARC and CAA."""

from __future__ import annotations

from ronda.checks import Context
from ronda.dns import DnsError
from ronda.models import Finding, Severity


def check_email(ctx: Context) -> list[Finding]:
    if ctx.resolver is None:
        return []
    domain = ctx.probe.target.mail_domain
    try:
        mx = ctx.resolver.lookup(domain, "MX")
        txt = ctx.resolver.lookup(domain, "TXT")
        dmarc_txt = ctx.resolver.lookup(f"_dmarc.{domain}", "TXT")
        caa = ctx.resolver.lookup(domain, "CAA")
    except DnsError as exc:
        return [
            Finding(
                id="email.dns_error",
                category="email",
                severity=Severity.INFO,
                title="DNS could not be checked",
                evidence=str(exc) + ".",
                fix="Run ronda again; if it keeps failing, check that the domain's name servers answer.",
            )
        ]
    sends_mail = bool(mx)
    ctx.facts["mail_domain"] = domain
    ctx.facts["mx"] = len(mx)
    findings: list[Finding] = []

    spf = [r for r in txt if r.lower().startswith("v=spf1")]
    if not spf:
        fix = (
            "Publish an SPF record listing the services that send your mail, ending in `-all` or `~all`."
            if sends_mail
            else "This domain receives no mail, so publish `v=spf1 -all` to say it never sends any."
        )
        findings.append(
            Finding(
                id="email.spf.missing",
                category="email",
                severity=Severity.MEDIUM,
                title="No SPF record",
                evidence=f"{domain} has no TXT record starting with v=spf1.",
                fix=fix,
                details={"domain": domain, "has_mx": sends_mail},
            )
        )
    elif len(spf) > 1:
        findings.append(
            Finding(
                id="email.spf.multiple",
                category="email",
                severity=Severity.MEDIUM,
                title="Two or more SPF records",
                evidence=f"{domain} has {len(spf)} SPF records; receivers treat that as an error "
                "and ignore them all.",
                fix="Merge them into a single v=spf1 record.",
                details={"count": len(spf)},
            )
        )
    else:
        record = spf[0]
        last = record.split()[-1].lower()
        if last in ("+all", "all"):
            findings.append(
                Finding(
                    id="email.spf.allow_all",
                    category="email",
                    severity=Severity.HIGH,
                    title="SPF allows anyone to send as this domain",
                    evidence=f"The SPF record ends in `{record.split()[-1]}`: `{record}`.",
                    fix="End the record in `-all` (or `~all` while you test).",
                    details={"record": record},
                )
            )
        elif last in ("?all",) or not last.endswith("all") and "redirect=" not in record:
            findings.append(
                Finding(
                    id="email.spf.neutral",
                    category="email",
                    severity=Severity.LOW,
                    title="SPF does not reject other senders",
                    evidence=f"The SPF record is `{record}`.",
                    fix="End the record in `-all` or `~all`.",
                    details={"record": record},
                )
            )

    dmarc = [r for r in dmarc_txt if r.lower().replace(" ", "").startswith("v=dmarc1")]
    if not dmarc:
        findings.append(
            Finding(
                id="email.dmarc.missing",
                category="email",
                severity=Severity.MEDIUM,
                title="No DMARC policy: anyone can send email as this domain",
                evidence=f"_dmarc.{domain} has no v=DMARC1 record.",
                fix=(
                    f"Start with `v=DMARC1; p=none; rua=mailto:dmarc@{domain}` at _dmarc.{domain}, read the "
                    "reports for two weeks, then move to p=quarantine."
                    if sends_mail
                    else f"Publish `v=DMARC1; p=reject;` at _dmarc.{domain}: the domain sends no mail."
                ),
                details={"domain": domain, "has_mx": sends_mail},
            )
        )
    else:
        tags = _tags(dmarc[0])
        policy = tags.get("p", "none").lower()
        ctx.facts["dmarc_policy"] = policy
        if policy == "none":
            findings.append(
                Finding(
                    id="email.dmarc.monitor_only",
                    category="email",
                    severity=Severity.LOW,
                    title="DMARC only watches; fake emails still get delivered",
                    evidence=f"The DMARC policy for {domain} is p=none.",
                    fix="Once the reports show your real senders pass, change it to p=quarantine, "
                    "then p=reject.",
                    details={"policy": policy},
                )
            )

    if not caa:
        findings.append(
            Finding(
                id="email.caa.missing",
                category="email",
                severity=Severity.INFO,
                title="Any certificate authority may issue certificates for this domain",
                evidence=f"{domain} has no CAA record.",
                fix="Add a CAA record naming your certificate authority, e.g. "
                f'`{domain}. CAA 0 issue "letsencrypt.org"`.',
                details={"domain": domain},
            )
        )
    return findings


def _tags(record: str) -> dict[str, str]:
    out = {}
    for part in record.split(";"):
        key, _, value = part.strip().partition("=")
        if key:
            out[key.strip().lower()] = value.strip()
    return out
