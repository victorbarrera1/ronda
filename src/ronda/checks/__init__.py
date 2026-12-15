"""Passive checks. Each one takes a ``Context`` and returns the findings it proved."""

from __future__ import annotations

import datetime as dt
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from ronda.http import Probe
from ronda.models import Finding


@dataclass
class Context:
    probe: Probe
    resolver: Any = None
    facts: dict[str, Any] = field(default_factory=dict)
    now: dt.datetime = field(default_factory=lambda: dt.datetime.now(dt.timezone.utc))


Check = Callable[[Context], list[Finding]]
