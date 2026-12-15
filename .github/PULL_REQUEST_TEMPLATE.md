## What this changes

## Why

## Checklist

- [ ] Branch created from `develop`, PR targets `develop`
- [ ] Tests added or updated, `pytest` passes
- [ ] `ruff check .` and `ruff format --check .` pass
- [ ] `CHANGELOG.md` updated under **Unreleased**
- [ ] New checks stay passive (plain GET requests and DNS lookups) and never store response content
- [ ] Tests use local servers or a DNS file, never a real site
