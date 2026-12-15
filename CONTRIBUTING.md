# Contributing to ronda

Thanks for helping! ronda is small on purpose: two runtime dependencies (`dnspython`, and `tomli` on Python 3.10), Python 3.10+, and checks simple enough to read before you run them against your clients' sites.

## Setup

```bash
git clone https://github.com/victorbarrera1/ronda && cd ronda
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest
ruff check . && ruff format --check .
```

Tests never touch a real site or a real DNS server: `tests/servers.py` starts local HTTPS servers signed by a throwaway certificate authority, and `FileResolver` answers DNS from a dictionary. Please keep it that way.

## Branches (git flow)

- `main` holds released versions only, each one tagged (`v0.1.0`, ...).
- `develop` is where the next version comes together.
- Work on `feature/<short-name>` branches created from `develop`, and open your PR against `develop`.
- Releases go through `release/<version>` and are merged into `main` and back into `develop`.
- Urgent fixes for a release go through `hotfix/<version>` from `main`.

## Commits

Small commits, one topic each, in the form `type(scope): description`, for example `feat(checks): detect exposed .npmrc`. Types: `feat`, `fix`, `docs`, `test`, `refactor`, `chore`.

## Adding a check

1. Write a function that takes the `Context` and returns a list of `Finding` in `src/ronda/checks/`, and register it in `ronda.scan.CHECKS` and `ronda.config.ALL_CHECKS` if it is a new area.
2. Stay passive: plain GET requests through `ctx.probe` (cached and size-limited) or DNS lookups through `ctx.resolver`. No payloads, no logins, no brute force.
3. Never put the content of a response in a finding. Say what was found, not what it contained.
4. Give every finding a stable id, a severity, evidence and a fix. Add a plain explanation in English and Spanish to `src/ronda/plain.py`.
5. Add tests with a local server, including a page that should **not** trigger the finding.

## What makes a good PR

- A test for every behavior change.
- No new runtime dependencies. Dev-only tools are fine.
- Update `CHANGELOG.md` under **Unreleased**.
