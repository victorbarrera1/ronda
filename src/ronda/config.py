"""Read ronda.toml."""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from pathlib import Path

from ronda.http import Target

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover
    import tomli as tomllib

ALL_CHECKS = ("https", "tls", "headers", "cookies", "exposure", "email")


class ConfigError(Exception):
    pass


@dataclass
class LLMSettings:
    base_url: str = ""
    model: str = ""
    api_key_env: str = "OPENAI_API_KEY"
    timeout: float = 120.0

    @property
    def enabled(self) -> bool:
        return bool(self.base_url and self.model)


@dataclass
class Config:
    path: Path
    sites: list[Target]
    timeout: float = 10.0
    history: Path = Path(".ronda/history")
    reports: Path = Path(".ronda/reports")
    output: Path = Path("site")
    lang: str = "en"
    title: str = "Security rounds"
    llm: LLMSettings = field(default_factory=LLMSettings)

    def site(self, name: str) -> Target:
        from ronda.models import slugify

        for target in self.sites:
            if name in (target.name, slugify(target.name)):
                return target
        names = ", ".join(t.name for t in self.sites)
        raise ConfigError(f"no site called {name!r} in {self.path.name} (sites: {names})")


def load(path: str | Path) -> Config:
    path = Path(path)
    if not path.exists():
        raise ConfigError(f"{path} not found. Run `ronda init` to create one.")
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{path}: {exc}") from exc
    base = path.resolve().parent
    settings = data.get("settings", {})
    sites = []
    for i, raw in enumerate(data.get("site", []), 1):
        if "url" not in raw:
            raise ConfigError(f"site #{i} in {path.name} has no url")
        url = str(raw["url"]).rstrip("/")
        if not url.startswith(("https://", "http://")):
            url = "https://" + url
        checks = tuple(raw.get("checks", ALL_CHECKS))
        unknown = set(checks) - set(ALL_CHECKS)
        if unknown:
            raise ConfigError(f"site {raw.get('name', url)}: unknown checks {sorted(unknown)}")
        ca_file = raw.get("ca_file")
        sites.append(
            Target(
                name=str(raw.get("name") or url.split("//", 1)[1]),
                url=url,
                http_url=raw.get("http_url"),
                domain=raw.get("domain"),
                ca_file=str(base / ca_file) if ca_file else None,
                client=raw.get("client"),
                checks=checks,
            )
        )
    if not sites:
        raise ConfigError(f"{path.name} lists no [[site]] entries")
    names = [s.name for s in sites]
    if len(set(names)) != len(names):
        raise ConfigError(f"{path.name}: site names must be unique")
    llm = data.get("llm", {})
    return Config(
        path=path,
        sites=sites,
        timeout=float(settings.get("timeout", 10)),
        history=base / settings.get("history", ".ronda/history"),
        reports=base / settings.get("reports", ".ronda/reports"),
        output=base / settings.get("output", "site"),
        lang=settings.get("lang", "en"),
        title=settings.get("title", "Security rounds"),
        llm=LLMSettings(
            base_url=llm.get("base_url", ""),
            model=llm.get("model", ""),
            api_key_env=llm.get("api_key_env", "OPENAI_API_KEY"),
            timeout=float(llm.get("timeout", 120)),
        ),
    )
