"""Turn findings into a 0-100 score and an A-F grade.

The rule is short on purpose, so a client can be told why a site got its grade:
start at 100 and take off points per finding. Any critical finding means F,
and any high finding caps the grade at C.
"""

from __future__ import annotations

from collections.abc import Iterable

from ronda.models import Finding, Severity

PENALTY = {
    Severity.CRITICAL: 40,
    Severity.HIGH: 20,
    Severity.MEDIUM: 8,
    Severity.LOW: 3,
    Severity.INFO: 0,
}

THRESHOLDS = [(90, "A"), (80, "B"), (70, "C"), (60, "D")]


def score(findings: Iterable[Finding]) -> int:
    return max(0, 100 - sum(PENALTY[f.severity] for f in findings))


def grade(findings: Iterable[Finding]) -> str:
    findings = list(findings)
    worst = max((f.severity for f in findings), default=Severity.INFO)
    if worst >= Severity.CRITICAL:
        return "F"
    value = score(findings)
    letter = next((g for limit, g in THRESHOLDS if value >= limit), "F")
    if worst >= Severity.HIGH and letter in ("A", "B"):
        return "C"
    return letter
