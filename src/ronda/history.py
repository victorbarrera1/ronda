"""Keep one JSON snapshot per run and say what changed between two runs."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from ronda.grade import grade
from ronda.models import Finding, Severity, Snapshot


def save(snapshot: Snapshot, folder: Path) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    stem = snapshot.taken_at.replace("-", "").replace(":", "")
    path = folder / f"{stem}.json"
    n = 1
    while path.exists():
        n += 1
        path = folder / f"{stem}-{n}.json"
    path.write_text(json.dumps(snapshot.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


def load_all(folder: Path) -> list[Snapshot]:
    if not folder.exists():
        return []
    loaded = []
    for path in folder.glob("*.json"):
        snap = Snapshot.from_dict(json.loads(path.read_text(encoding="utf-8")))
        _, _, n = path.stem.partition("-")
        loaded.append((snap.taken_at, int(n) if n.isdigit() else 1, snap))
    # Two runs in the same second share a timestamp: the -2, -3... suffix keeps their order.
    return [snap for _, _, snap in sorted(loaded, key=lambda item: item[:2])]


@dataclass
class SiteChange:
    name: str
    grade_before: str | None
    grade_after: str
    new: list[Finding] = field(default_factory=list)
    resolved: list[Finding] = field(default_factory=list)
    worse: list[tuple[Finding, Finding]] = field(default_factory=list)

    @property
    def first_run(self) -> bool:
        return self.grade_before is None

    @property
    def changed(self) -> bool:
        return bool(self.new or self.resolved or self.worse) or self.grade_before != self.grade_after

    def alerts(self, at_least: Severity) -> list[Finding]:
        """New or worsened findings at or above ``at_least``."""
        out = [f for f in self.new if f.severity >= at_least]
        out += [after for _, after in self.worse if after.severity >= at_least]
        return out


def diff(old: Snapshot | None, new: Snapshot) -> list[SiteChange]:
    changes = []
    for site in new.sites:
        before = old.site(site.name) if old else None
        change = SiteChange(
            name=site.name,
            grade_before=grade(before.findings) if before else None,
            grade_after=grade(site.findings),
        )
        if before is not None:
            old_by_id = {f.id: f for f in before.findings}
            new_by_id = {f.id: f for f in site.findings}
            change.new = [f for f in site.sorted_findings() if f.id not in old_by_id]
            change.resolved = [f for f in before.sorted_findings() if f.id not in new_by_id]
            change.worse = [
                (old_by_id[f.id], f)
                for f in site.sorted_findings()
                if f.id in old_by_id and f.severity > old_by_id[f.id].severity
            ]
        changes.append(change)
    return changes


def issue_markdown(changes: list[SiteChange], at_least: Severity, dashboard_url: str | None = None) -> str:
    """Markdown for a GitHub issue about new problems, or "" when there is nothing to report."""
    blocks = []
    for change in changes:
        alerts = change.alerts(at_least)
        if not alerts:
            continue
        lines = [f"### {change.name} ({change.grade_before or '-'} -> {change.grade_after})", ""]
        for f in alerts:
            lines.append(f"- **{f.severity.label}**: {f.title}. {f.evidence}")
            lines.append(f"  - Fix: {f.fix}")
        blocks.append("\n".join(lines))
    if not blocks:
        return ""
    head = f"ronda found new problems rated {at_least.label} or worse since the last run.\n"
    if dashboard_url:
        head += f"\nDashboard: {dashboard_url}\n"
    return head + "\n" + "\n\n".join(blocks) + "\n"
