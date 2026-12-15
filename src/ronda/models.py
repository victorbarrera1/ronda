"""Findings, site results and snapshots, with their JSON form."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.strip().upper()]
        except KeyError:
            names = ", ".join(s.label for s in cls)
            raise ValueError(f"unknown severity {value!r} (use one of: {names})") from None


@dataclass(frozen=True)
class Finding:
    """One thing a check proved about a site.

    ``evidence`` says what was observed, in facts only. ``details`` keeps the
    numbers behind it (days left, header values), so reports can quote them.
    """

    id: str
    category: str
    severity: Severity
    title: str
    evidence: str
    fix: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "category": self.category,
            "severity": self.severity.label,
            "title": self.title,
            "evidence": self.evidence,
            "fix": self.fix,
            "details": dict(self.details),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Finding:
        return cls(
            id=data["id"],
            category=data["category"],
            severity=Severity.parse(data["severity"]),
            title=data["title"],
            evidence=data["evidence"],
            fix=data["fix"],
            details=dict(data.get("details") or {}),
        )


@dataclass
class SiteResult:
    name: str
    url: str
    scanned_at: str
    findings: list[Finding] = field(default_factory=list)
    facts: dict[str, Any] = field(default_factory=dict)
    platform: str | None = None
    error: str | None = None
    client: str | None = None

    @property
    def slug(self) -> str:
        return slugify(self.name)

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (-f.severity, f.category, f.id))

    def count(self, severity: Severity) -> int:
        return sum(1 for f in self.findings if f.severity == severity)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "url": self.url,
            "client": self.client,
            "scanned_at": self.scanned_at,
            "platform": self.platform,
            "error": self.error,
            "facts": dict(self.facts),
            "findings": [f.to_dict() for f in self.sorted_findings()],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SiteResult:
        return cls(
            name=data["name"],
            url=data["url"],
            client=data.get("client"),
            scanned_at=data["scanned_at"],
            platform=data.get("platform"),
            error=data.get("error"),
            facts=dict(data.get("facts") or {}),
            findings=[Finding.from_dict(f) for f in data.get("findings") or []],
        )


@dataclass
class Snapshot:
    taken_at: str
    sites: list[SiteResult] = field(default_factory=list)
    version: str = ""

    def site(self, name: str) -> SiteResult | None:
        for site in self.sites:
            if site.name == name or site.slug == slugify(name):
                return site
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": 1,
            "ronda": self.version,
            "taken_at": self.taken_at,
            "sites": [s.to_dict() for s in self.sites],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Snapshot:
        return cls(
            taken_at=data["taken_at"],
            version=data.get("ronda", ""),
            sites=[SiteResult.from_dict(s) for s in data.get("sites") or []],
        )


def slugify(text: str) -> str:
    out = []
    for ch in text.lower():
        if ch.isascii() and ch.isalnum():
            out.append(ch)
        elif out and out[-1] != "-":
            out.append("-")
    return "".join(out).strip("-") or "site"
