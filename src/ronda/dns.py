"""DNS lookups behind a tiny interface, so checks can run offline in tests and demos."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Protocol


class DnsError(Exception):
    """The lookup itself failed (timeout, no server). An empty answer is not an error."""


class Resolver(Protocol):
    def lookup(self, name: str, rtype: str) -> list[str]: ...


class SystemResolver:
    """Uses dnspython and the system's resolvers."""

    def __init__(self, timeout: float = 5.0) -> None:
        import dns.resolver

        self._dns = dns
        self._resolver = dns.resolver.Resolver()
        self._resolver.lifetime = timeout

    def lookup(self, name: str, rtype: str) -> list[str]:
        import dns.exception
        import dns.resolver

        try:
            answer = self._resolver.resolve(name, rtype)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        except dns.exception.DNSException as exc:
            raise DnsError(f"{rtype} lookup for {name} failed: {exc.__class__.__name__}") from exc
        out = []
        for rdata in answer:
            if rtype == "TXT":
                out.append(b"".join(rdata.strings).decode("utf-8", errors="replace"))
            elif rtype == "MX":
                out.append(str(rdata.exchange).rstrip("."))
            else:
                out.append(rdata.to_text())
        return out


class FileResolver:
    """Answers from a JSON file: ``{"example.com": {"TXT": ["v=spf1 -all"], "MX": []}}``.

    Names that are not in the file have no records. Meant for tests and demos.
    """

    def __init__(self, records: dict[str, dict[str, list[str]]]) -> None:
        self.records = {k.lower().rstrip("."): v for k, v in records.items()}

    @classmethod
    def from_file(cls, path: str | Path) -> FileResolver:
        return cls(json.loads(Path(path).read_text(encoding="utf-8")))

    def lookup(self, name: str, rtype: str) -> list[str]:
        return list(self.records.get(name.lower().rstrip("."), {}).get(rtype.upper(), []))
