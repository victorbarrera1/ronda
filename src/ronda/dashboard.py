"""Render the static dashboard: one HTML file with no scripts, fit for GitHub Pages."""

from __future__ import annotations

import html
import json
import re
from pathlib import Path

from ronda import __version__
from ronda.fixes import PLATFORMS, snippet
from ronda.grade import grade, score
from ronda.history import diff
from ronda.models import Severity, SiteResult, Snapshot

CSS = """
:root{--bg:#f6f7f9;--card:#fff;--text:#1d2330;--muted:#667085;--line:#e4e7ec;
--crit:#b42318;--high:#d9480f;--med:#b54708;--low:#475467;--info:#98a2b3;--ok:#067647;
--A:#067647;--B:#3b7d23;--C:#b54708;--D:#d9480f;--F:#b42318}
@media (prefers-color-scheme:dark){:root{--bg:#0f1218;--card:#171b23;--text:#e6e8ee;--muted:#98a2b3;
--line:#283040;--low:#98a2b3}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);
font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:1100px;margin:0 auto;padding:28px 20px 60px}
h1{font-size:26px;margin:0}h2{font-size:19px;margin:34px 0 12px}h3{font-size:16px;margin:18px 0 6px}
.sub{color:var(--muted);margin:4px 0 22px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px}
.kpi{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
.kpi b{display:block;font-size:28px;line-height:1.2}.kpi span{color:var(--muted);font-size:13px}
.kpi.bad b{color:var(--crit)}.kpi.warn b{color:var(--med)}.kpi.good b{color:var(--ok)}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);
border-radius:12px;overflow:hidden}
th,td{text-align:left;padding:10px 12px;border-bottom:1px solid var(--line);vertical-align:middle}
th{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}
tr:last-child td{border-bottom:0}td a{color:inherit;font-weight:600}
.grade{display:inline-grid;place-items:center;width:34px;height:34px;border-radius:9px;color:#fff;
font-weight:700;font-size:17px}
.n{font-variant-numeric:tabular-nums}.muted{color:var(--muted)}
.chip{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;font-weight:600;color:#fff}
.critical{background:var(--crit)}.high{background:var(--high)}.medium{background:var(--med)}
.low{background:var(--low)}.info{background:var(--info)}
.new{color:var(--crit);font-weight:600}.fixed{color:var(--ok);font-weight:600}
details.site{background:var(--card);border:1px solid var(--line);border-radius:12px;margin:12px 0;
padding:4px 18px}
details.site>summary{cursor:pointer;padding:12px 0;font-weight:600;display:flex;gap:12px;align-items:center}
.finding{border-top:1px solid var(--line);padding:12px 0}.finding p{margin:4px 0}
.finding .ev{color:var(--muted)}
pre{background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:12px;overflow:auto;
font-size:13px}code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px}
.report{border-top:1px solid var(--line);margin-top:8px;padding-top:4px}
.tag{font-size:12px;color:var(--muted);font-weight:400}
footer{color:var(--muted);font-size:13px;margin-top:40px}
svg.spark{vertical-align:middle}
"""


def esc(text: object) -> str:
    return html.escape(str(text), quote=True)


def inline(text: str) -> str:
    """Escape, then turn `code` and **bold** into HTML."""
    out = esc(text)
    out = re.sub(r"`([^`]+)`", r"<code>\1</code>", out)
    return re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", out)


def markdown(md: str) -> str:
    """The small Markdown subset ronda's reports use: headings, lists, paragraphs, rules, italics."""
    out, para, items = [], [], []

    def flush() -> None:
        if para:
            out.append("<p>" + inline(" ".join(para)) + "</p>")
            para.clear()
        if items:
            out.append("<ul>" + "".join(f"<li>{inline(i)}</li>" for i in items) + "</ul>")
            items.clear()

    for line in md.splitlines():
        stripped = line.strip()
        if not stripped:
            flush()
        elif stripped.startswith("#"):
            flush()
            level = min(len(stripped) - len(stripped.lstrip("#")) + 1, 6)
            out.append(f"<h{level}>{inline(stripped.lstrip('#').strip())}</h{level}>")
        elif stripped.startswith("- "):
            if para:
                flush()
            items.append(stripped[2:])
        elif stripped == "---":
            flush()
            out.append("<hr>")
        elif stripped.startswith("_") and stripped.endswith("_") and len(stripped) > 2:
            flush()
            out.append(f'<p class="muted"><i>{inline(stripped[1:-1])}</i></p>')
        else:
            para.append(stripped)
    flush()
    return "\n".join(out)


def sparkline(values: list[int]) -> str:
    if len(values) < 2:
        return '<span class="muted">-</span>'
    width, height = 90, 26
    step = width / (len(values) - 1)
    points = " ".join(
        f"{i * step:.1f},{height - 3 - (v / 100) * (height - 6):.1f}" for i, v in enumerate(values)
    )
    trend = "var(--ok)" if values[-1] >= values[0] else "var(--crit)"
    return (
        f'<svg class="spark" width="{width}" height="{height}" viewBox="0 0 {width} {height}" '
        f'role="img" aria-label="score history {", ".join(map(str, values))}">'
        f'<polyline fill="none" stroke="{trend}" stroke-width="2" points="{points}"/></svg>'
    )


def _cert(site: SiteResult) -> str:
    days = site.facts.get("tls_days_left")
    if days is None:
        bad = any(f.id in ("tls.expired", "tls.untrusted") for f in site.findings)
        return '<span class="chip critical">invalid</span>' if bad else '<span class="muted">-</span>'
    cls = "new" if days <= 7 else "fixed" if days > 30 else ""
    return f'<span class="n {cls}">{days} d</span>'


def render(
    history: list[Snapshot], reports: dict[str, str] | None = None, title: str = "Security rounds"
) -> str:
    if not history:
        raise ValueError("no snapshots yet: run `ronda run` first")
    reports = reports or {}
    latest = history[-1]
    previous = history[-2] if len(history) > 1 else None
    changes = {c.name: c for c in diff(previous, latest)}
    scores = {
        s.name: [score(snap.site(s.name).findings) for snap in history if snap.site(s.name)]
        for s in latest.sites
    }

    urgent = sum(1 for s in latest.sites for f in s.findings if f.severity >= Severity.HIGH)
    expiring = sum(1 for s in latest.sites if (s.facts.get("tls_days_left") or 999) <= 30)
    new = sum(len(c.new) + len(c.worse) for c in changes.values())
    fixed = sum(len(c.resolved) for c in changes.values())

    parts = [
        "<!doctype html>",
        '<html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        f"<title>{esc(title)}</title><style>{CSS}</style></head><body><main>",
        f"<h1>{esc(title)}</h1>",
        f'<p class="sub">Last round {esc(latest.taken_at.replace("T", " ").replace("Z", " UTC"))} · '
        f"{len(latest.sites)} sites · {len(history)} rounds on record</p>",
        '<div class="kpis">',
        _kpi(len(latest.sites), "sites watched", ""),
        _kpi(urgent, "urgent findings (high or critical)", "bad" if urgent else "good"),
        _kpi(expiring, "certificates expiring in 30 days", "warn" if expiring else "good"),
        _kpi(
            f"+{new} / -{fixed}" if previous else "first round",
            "new / fixed since last round",
            "bad" if new else "good",
        ),
        "</div>",
        "<h2>Sites</h2>",
        "<table><thead><tr><th>Grade</th><th>Site</th><th>Trend</th><th>Certificate</th>"
        "<th>Open findings</th><th>Since last round</th></tr></thead><tbody>",
    ]
    ordered = sorted(latest.sites, key=lambda s: (score(s.findings), s.name))
    for site in ordered:
        g = grade(site.findings)
        change = changes[site.name]
        counts = " ".join(
            f'<span class="chip {sev.label}" title="{sev.label}">{site.count(sev)}</span>'
            for sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)
            if site.count(sev)
        )
        if change.first_run:
            since = '<span class="muted">first round</span>'
        else:
            bits = []
            if change.new or change.worse:
                bits.append(f'<span class="new">+{len(change.new) + len(change.worse)} new</span>')
            if change.resolved:
                bits.append(f'<span class="fixed">-{len(change.resolved)} fixed</span>')
            since = " ".join(bits) or '<span class="muted">no change</span>'
        client = f'<br><span class="tag">{esc(site.client)}</span>' if site.client else ""
        parts.append(
            f'<tr><td><span class="grade" style="background:var(--{g})">{g}</span></td>'
            f'<td><a href="#{esc(site.slug)}">{esc(site.name)}</a>{client}</td>'
            f"<td>{sparkline(scores[site.name])}</td><td>{_cert(site)}</td>"
            f"<td>{counts or '<span class=fixed>none</span>'}</td><td>{since}</td></tr>"
        )
    parts.append("</tbody></table>")

    parts.append("<h2>Details</h2>")
    for site in ordered:
        parts.append(_site_section(site, changes[site.name], reports.get(site.slug)))

    parts.append(
        '<footer>Generated by <a href="https://github.com/victorbarrera1/ronda">ronda</a> '
        f"{esc(__version__)}. "
        "Passive checks only, on sites you own or may test. Findings are evidence from the last round, "
        "not a full penetration test.</footer></main></body></html>"
    )
    return "\n".join(parts) + "\n"


def _kpi(value: object, label: str, cls: str) -> str:
    return f'<div class="kpi {cls}"><b>{esc(value)}</b><span>{esc(label)}</span></div>'


def _site_section(site: SiteResult, change, report_md: str | None) -> str:
    g = grade(site.findings)
    new_ids = {f.id for f in change.new} | {after.id for _, after in change.worse}
    out = [
        f'<details class="site" id="{esc(site.slug)}"{" open" if g in ("D", "F") else ""}>',
        f'<summary><span class="grade" style="background:var(--{g})">{g}</span>{esc(site.name)} '
        f'<span class="tag">{esc(site.url)} · score {score(site.findings)}/100'
        f"{' · ' + esc(PLATFORMS[site.platform]) if site.platform in PLATFORMS else ''}</span></summary>",
    ]
    if site.error:
        out.append(f'<p class="new">{esc(site.error)}</p>')
    for f in site.sorted_findings():
        badge = ' <span class="new">new</span>' if f.id in new_ids else ""
        out.append(
            f'<div class="finding"><p><span class="chip {f.severity.label}">{f.severity.label}</span> '
            f"<b>{esc(f.title)}</b>{badge}</p>"
            f'<p class="ev">{inline(f.evidence)}</p><p>{inline(f.fix)}</p></div>'
        )
    if change.resolved:
        fixed = ", ".join(esc(f.title) for f in change.resolved)
        out.append(f'<div class="finding"><p class="fixed">Fixed since last round: {fixed}</p></div>')
    if not site.findings:
        out.append('<div class="finding"><p class="fixed">Every check passed.</p></div>')
    block = snippet(site.platform, site.findings)
    if block:
        where = PLATFORMS.get(site.platform or "generic", "any server")
        out.append(
            f'<div class="finding"><p><b>Paste this to add the missing headers</b> '
            f'<span class="tag">({esc(where)})</span></p><pre><code>{esc(block)}</code></pre></div>'
        )
    if report_md:
        out.append(
            f'<div class="report"><p><b>Client report</b> <span class="tag">'
            f'<a href="reports/{esc(site.slug)}.md">download .md</a></span></p>{markdown(report_md)}</div>'
        )
    out.append("</details>")
    return "\n".join(out)


def write(
    output: Path,
    history: list[Snapshot],
    reports: dict[str, str] | None = None,
    title: str = "Security rounds",
) -> Path:
    output.mkdir(parents=True, exist_ok=True)
    reports = reports or {}
    index = output / "index.html"
    index.write_text(render(history, reports, title), encoding="utf-8")
    (output / "latest.json").write_text(
        json.dumps(history[-1].to_dict(), indent=2, ensure_ascii=False), encoding="utf-8"
    )
    if reports:
        folder = output / "reports"
        folder.mkdir(exist_ok=True)
        for slug, md in reports.items():
            (folder / f"{slug}.md").write_text(md, encoding="utf-8")
    return index
