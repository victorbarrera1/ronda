"""Command line: ronda init | scan | run | dashboard | explain | fix | diff."""

from __future__ import annotations

import argparse
import json
import os
import sys
from importlib import resources
from pathlib import Path

from ronda import __version__, dashboard, history, report
from ronda.config import ALL_CHECKS, ConfigError, load
from ronda.dns import DnsError, FileResolver, SystemResolver
from ronda.fixes import PLATFORMS, snippet
from ronda.grade import grade, score
from ronda.http import Target
from ronda.models import Severity, SiteResult, Snapshot
from ronda.scan import scan_all

LEVELS = [s.label for s in Severity if s > Severity.INFO]
COLORS = {
    Severity.CRITICAL: "31;1",
    Severity.HIGH: "31",
    Severity.MEDIUM: "33",
    Severity.LOW: "36",
    Severity.INFO: "2",
}
GRADE_COLORS = {"A": "32;1", "B": "32", "C": "33", "D": "31", "F": "31;1"}


class Out:
    """Plain ASCII-friendly output, colored only on a terminal without NO_COLOR."""

    def __init__(self, stream=None):
        self.stream = stream or sys.stdout
        tty = hasattr(self.stream, "isatty") and self.stream.isatty()
        self.color = not os.environ.get("NO_COLOR") and (tty or bool(os.environ.get("FORCE_COLOR")))

    def paint(self, text: str, code: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.color else text

    def __call__(self, text: str = "") -> None:
        print(text, file=self.stream)


def shown(path: Path) -> str:
    """A path relative to the current folder when it is inside it, so output stays short."""
    try:
        return str(Path(path).resolve().relative_to(Path.cwd().resolve()))
    except ValueError:
        return str(path)


def _resolver(dns_file: str | None, enabled: bool = True):
    if not enabled:
        return None
    if dns_file:
        return FileResolver.from_file(dns_file)
    try:
        return SystemResolver()
    except Exception:  # no resolver configured on this machine: skip the email checks
        return None


def _cert(site: SiteResult) -> str:
    days = site.facts.get("tls_days_left")
    return "-" if days is None else f"{days} d"


def _counts(site: SiteResult) -> str:
    parts = [
        f"{site.count(sev)}{sev.label[0].upper()}"
        for sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)
        if site.count(sev)
    ]
    return " ".join(parts) or "none"


def _worst(snapshot: Snapshot) -> Severity | None:
    found = [f.severity for s in snapshot.sites for f in s.findings]
    return max(found) if found else None


def _failed(snapshot: Snapshot, fail_on: str | None) -> bool:
    worst = _worst(snapshot)
    return bool(fail_on and worst is not None and worst >= Severity.parse(fail_on))


def print_site(out: Out, site: SiteResult) -> None:
    g = grade(site.findings)
    extra = [f"cert {_cert(site)}"]
    if site.platform:
        extra.insert(0, PLATFORMS.get(site.platform, site.platform))
    out(f"{out.paint(site.name, '1')}  {site.url}")
    out(f"Grade {out.paint(g, GRADE_COLORS[g])} ({score(site.findings)}/100) - " + " - ".join(extra))
    if site.error:
        out(out.paint(f"! {site.error}", "31"))
    out()
    for f in site.sorted_findings():
        label = out.paint(f"{f.severity.label.upper():<8}", COLORS[f.severity])
        out(f"  {label}  {f.title}")
        out(f"            {f.evidence}")
        out(f"            fix: {f.fix}")
    if not site.findings:
        out("  Every check passed.")
    out()


def print_table(out: Out, snapshot: Snapshot, changes: list[history.SiteChange]) -> None:
    by_name = {c.name: c for c in changes}
    rows = []
    for site in sorted(snapshot.sites, key=lambda s: (score(s.findings), s.name)):
        change = by_name.get(site.name)
        if change is None or change.first_run:
            since = "first round"
        else:
            bits = []
            if change.new or change.worse:
                bits.append(f"+{len(change.new) + len(change.worse)} new")
            if change.resolved:
                bits.append(f"-{len(change.resolved)} fixed")
            since = ", ".join(bits) or "no change"
        rows.append(
            (grade(site.findings), site.name, str(score(site.findings)), _cert(site), _counts(site), since)
        )
    widths = [
        max(len(r[i]) for r in rows + [("GRADE", "SITE", "SCORE", "CERT", "OPEN", "")]) for i in range(5)
    ]
    head = ("GRADE", "SITE", "SCORE", "CERT", "OPEN", "SINCE LAST ROUND")
    out("  " + "  ".join(h.ljust(widths[i]) if i < 5 else h for i, h in enumerate(head)))
    for row in rows:
        cells = [row[i].ljust(widths[i]) for i in range(5)] + [row[5]]
        cells[0] = out.paint(cells[0], GRADE_COLORS[row[0]])
        out("  " + "  ".join(cells))


def summary_markdown(snapshot: Snapshot, changes: list[history.SiteChange]) -> str:
    by_name = {c.name: c for c in changes}
    lines = [
        f"## ronda: round of {snapshot.taken_at[:10]}",
        "",
        "| Grade | Site | Score | Certificate | Open | Since last round |",
        "|---|---|---|---|---|---|",
    ]
    for site in sorted(snapshot.sites, key=lambda s: (score(s.findings), s.name)):
        change = by_name.get(site.name)
        if change is None or change.first_run:
            since = "first round"
        else:
            since = f"+{len(change.new) + len(change.worse)} / -{len(change.resolved)}"
        name = site.name.replace("|", "\\|")
        row = [grade(site.findings), name, str(score(site.findings)), _cert(site), _counts(site), since]
        lines.append("| " + " | ".join(row) + " |")
    return "\n".join(lines) + "\n"


# --- commands -------------------------------------------------------------------------------


def cmd_init(args, out: Out) -> int:
    folder = Path(args.dir)
    targets = {
        folder / "ronda.toml": "ronda.toml",
        folder / ".github" / "workflows" / "ronda.yml": "ronda.yml",
    }
    existing = [p for p in targets if p.exists()]
    if existing and not args.force:
        out(f"Not overwriting {', '.join(str(p) for p in existing)} (use --force).")
        return 1
    for path, name in targets.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        text = resources.files("ronda").joinpath("templates", name).read_text(encoding="utf-8")
        path.write_text(text, encoding="utf-8")
        out(f"wrote {path}")
    out("")
    out("Next: list your sites in ronda.toml, then run `ronda run`.")
    out("Push to a PRIVATE GitHub repository to get a weekly round, an issue for new problems")
    out("and the dashboard as a download on every run.")
    return 0


def cmd_scan(args, out: Out) -> int:
    url = args.url if args.url.startswith(("http://", "https://")) else "https://" + args.url
    checks = tuple(c for c in ALL_CHECKS if c not in (args.skip or []))
    target = Target(
        name=args.name or url.split("//", 1)[1].split("/")[0],
        url=url.rstrip("/"),
        http_url=args.http_url,
        domain=args.domain,
        ca_file=args.ca_file,
        checks=checks,
    )
    snapshot = scan_all([target], resolver=_resolver(args.dns_file, "email" in checks), timeout=args.timeout)
    if args.json:
        out(json.dumps(snapshot.to_dict(), indent=2, ensure_ascii=False))
    else:
        print_site(out, snapshot.sites[0])
    return 1 if _failed(snapshot, args.fail_on) else 0


def cmd_run(args, out: Out) -> int:
    config = load(args.config)
    previous = history.load_all(config.history)
    snapshot = scan_all(config.sites, resolver=_resolver(args.dns_file), timeout=config.timeout)
    history.save(snapshot, config.history)
    changes = history.diff(previous[-1] if previous else None, snapshot)

    out(f"Round {snapshot.taken_at.replace('T', ' ').replace('Z', ' UTC')} - {len(snapshot.sites)} sites")
    out()
    print_table(out, snapshot, changes)
    out()

    if args.explain:
        _write_reports(config, snapshot, out)

    alert = Severity.parse(args.alert)
    issue = history.issue_markdown(changes, alert, args.dashboard_url)
    if args.issue:
        issue_path = Path(args.issue)
        if issue:
            issue_path.write_text(issue, encoding="utf-8")
            out(f"New problems rated {alert.label} or worse: wrote {issue_path}")
        elif issue_path.exists():
            issue_path.unlink()
    if args.summary:
        with open(args.summary, "a", encoding="utf-8") as fh:
            fh.write(summary_markdown(snapshot, changes))

    index = dashboard.write(config.output, history.load_all(config.history), _reports(config), config.title)
    out(f"Dashboard: {shown(index)}")
    return 1 if _failed(snapshot, args.fail_on) else 0


def _write_reports(config, snapshot: Snapshot, out: Out) -> None:
    client = report.client_from_settings(config.llm)
    config.reports.mkdir(parents=True, exist_ok=True)
    for site in snapshot.sites:
        result = report.explain(site, client, config.lang)
        path = config.reports / f"{site.slug}.md"
        path.write_text(result.markdown, encoding="utf-8")
        note = f" after {len(result.rejected)} rejected answer(s)" if result.rejected else ""
        out(f"Report for {site.name}: {shown(path)} ({result.source}{note})")
    out()


def _reports(config) -> dict[str, str]:
    if not config.reports.is_dir():
        return {}
    return {p.stem: p.read_text(encoding="utf-8") for p in sorted(config.reports.glob("*.md"))}


def _latest(config) -> list[Snapshot]:
    snaps = history.load_all(config.history)
    if not snaps:
        raise ConfigError("no rounds yet: run `ronda run` first")
    return snaps


def cmd_dashboard(args, out: Out) -> int:
    config = load(args.config)
    index = dashboard.write(config.output, _latest(config), _reports(config), config.title)
    out(f"Dashboard: {shown(index)}")
    return 0


def _site(config, name: str) -> SiteResult:
    snapshot = _latest(config)[-1]
    target = config.site(name)
    site = snapshot.site(target.name)
    if site is None:
        raise ConfigError(f"{target.name} is not in the last round yet: run `ronda run`")
    return site


def cmd_explain(args, out: Out) -> int:
    config = load(args.config)
    site = _site(config, args.site)
    client = None if args.no_llm else report.client_from_settings(config.llm)
    result = report.explain(site, client, args.lang or config.lang)
    for problems in result.rejected:
        print("rejected model answer: " + "; ".join(problems), file=sys.stderr)
    if args.output:
        Path(args.output).write_text(result.markdown, encoding="utf-8")
        out(f"wrote {args.output} ({result.source})")
    else:
        out(result.markdown.rstrip())
    return 0


def cmd_fix(args, out: Out) -> int:
    config = load(args.config)
    site = _site(config, args.site)
    platform = args.platform or site.platform
    block = snippet(platform, site.findings)
    if not block:
        out(f"{site.name}: no header changes needed.")
        return 0
    out(f"# {site.name}: {PLATFORMS.get(platform or 'generic', 'any server')}")
    out(block.rstrip())
    return 0


def cmd_diff(args, out: Out) -> int:
    config = load(args.config)
    snaps = _latest(config)
    changes = history.diff(snaps[-2] if len(snaps) > 1 else None, snaps[-1])
    if args.format == "issue":
        text = history.issue_markdown(changes, Severity.parse(args.alert))
        out(text.rstrip() if text else "Nothing new.")
        return 0
    for change in changes:
        if change.first_run:
            out(f"{change.name}: first round ({change.grade_after})")
            continue
        if not change.changed:
            out(f"{change.name}: no change ({change.grade_after})")
            continue
        out(f"{change.name}: {change.grade_before} -> {change.grade_after}")
        for f in change.new:
            out(f"  + {f.severity.label}: {f.title}")
        for before, after in change.worse:
            out(f"  ^ {before.severity.label} -> {after.severity.label}: {after.title}")
        for f in change.resolved:
            out(f"  - fixed: {f.title}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ronda",
        description="Weekly security rounds for the websites you look after.",
        epilog="Only scan sites you own or have permission to test.",
    )
    parser.add_argument("--version", action="version", version=f"ronda {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def with_config(p):
        p.add_argument("-c", "--config", default="ronda.toml", help="config file (default: ronda.toml)")
        return p

    p = sub.add_parser("init", help="write ronda.toml and a weekly GitHub Actions workflow")
    p.add_argument("--dir", default=".", help="folder to write into")
    p.add_argument("--force", action="store_true", help="overwrite existing files")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("scan", help="check one site now, without a config file")
    p.add_argument("url")
    p.add_argument("--name", help="name to show")
    p.add_argument("--domain", help="domain for SPF/DMARC/CAA (default: the URL host)")
    p.add_argument("--http-url", help="plain HTTP address, when it is not http://<host>")
    p.add_argument("--ca-file", help="extra CA certificate to trust (for a lab or an internal CA)")
    p.add_argument("--dns-file", help="answer DNS questions from this JSON file")
    p.add_argument("--skip", action="append", choices=ALL_CHECKS, help="skip a check (repeatable)")
    p.add_argument("--timeout", type=float, default=10.0)
    p.add_argument("--json", action="store_true", help="print the result as JSON")
    p.add_argument("--fail-on", choices=LEVELS, help="exit 1 when a finding is this bad or worse")
    p.set_defaults(func=cmd_scan)

    p = with_config(sub.add_parser("run", help="check every site, keep history, write the dashboard"))
    p.add_argument("--dns-file", help="answer DNS questions from this JSON file")
    p.add_argument("--explain", action="store_true", help="also write a client report per site")
    p.add_argument("--issue", help="write a GitHub issue body here when something new shows up")
    p.add_argument(
        "--alert", choices=LEVELS, default="high", help="lowest severity for --issue (default: high)"
    )
    p.add_argument("--dashboard-url", help="link to put in the issue")
    p.add_argument("--summary", help="append a Markdown summary to this file (e.g. $GITHUB_STEP_SUMMARY)")
    p.add_argument("--fail-on", choices=LEVELS, help="exit 1 when a finding is this bad or worse")
    p.set_defaults(func=cmd_run)

    p = with_config(sub.add_parser("dashboard", help="rebuild the HTML dashboard from the history"))
    p.set_defaults(func=cmd_dashboard)

    p = with_config(sub.add_parser("explain", help="write the client report for one site"))
    p.add_argument("site")
    p.add_argument("--lang", choices=["en", "es"], help="report language (default: from ronda.toml)")
    p.add_argument("--no-llm", action="store_true", help="use the built-in template even if [llm] is set")
    p.add_argument("-o", "--output", help="write to this file instead of the screen")
    p.set_defaults(func=cmd_explain)

    p = with_config(sub.add_parser("fix", help="print the header config to paste for one site"))
    p.add_argument("site")
    p.add_argument("--platform", choices=sorted(PLATFORMS), help="override the detected platform")
    p.set_defaults(func=cmd_fix)

    p = with_config(sub.add_parser("diff", help="what changed between the last two rounds"))
    p.add_argument("--format", choices=["text", "issue"], default="text")
    p.add_argument("--alert", choices=LEVELS, default="high", help="lowest severity for --format issue")
    p.set_defaults(func=cmd_diff)
    return parser


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(errors="replace")
            except (ValueError, OSError):
                pass
    args = build_parser().parse_args(argv)
    try:
        return args.func(args, Out())
    except (ConfigError, DnsError, OSError) as exc:
        print(f"ronda: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
