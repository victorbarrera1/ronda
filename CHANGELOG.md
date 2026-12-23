# Changelog

All notable changes to ronda are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed

- Lab demo: `lab.py demo --dir <relative path>` no longer nests the folder inside itself, which left the sites without a trusted certificate.

## [0.1.0] - 2026-12-15

### Added

- Passive checks: HTTPS and the redirect from HTTP, certificate expiry and trust, TLS version, security headers, version leaks, cookie flags.
- Exposed file checks verified by content: `.git`, `.env`, SQL dumps, `wp-config.php` backups, `phpinfo`, `server-status`, `.DS_Store`, plus `security.txt`.
- Email spoofing checks: SPF, DMARC and CAA, with the system resolver or a JSON file of answers.
- Grade from A to F and a score from 0 to 100 per site.
- `ronda.toml` with many sites, their clients and the checks to run.
- History: one JSON snapshot per round, and the changes since the last one (new, fixed, worse).
- Static HTML dashboard with no scripts: grades, trend sparklines, certificate days, findings, fixes and reports.
- Header config for the detected platform: nginx, Apache, Netlify, Vercel, Cloudflare or generic.
- Client reports in English or Spanish, from built-in wording or from an OpenAI-compatible model whose answer is checked against the findings, retried once and replaced by the template if it adds anything.
- CLI: `init`, `scan`, `run`, `diff`, `fix`, `explain`, `dashboard`.
- Weekly GitHub Actions workflow template: commits the history, opens an issue for new serious findings, writes a run summary and keeps the dashboard as an artifact.
- Local lab with three client sites and two weeks of changes, used by CI and by the demo GIF.
- CI on Python 3.10 to 3.14 on Linux, plus macOS and Windows.

[Unreleased]: https://github.com/victorbarrera1/ronda/compare/v0.1.0...develop
[0.1.0]: https://github.com/victorbarrera1/ronda/releases/tag/v0.1.0
