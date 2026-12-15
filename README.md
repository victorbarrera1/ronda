# ronda

**Weekly security rounds for every website you ship.**

ronda checks all your client sites at once (certificates, HTTPS, security headers, cookies, files that should never be public, and email spoofing protection), keeps a history so you see what changed since last week, opens a GitHub issue when something new and serious appears, and writes a report your client can read. An AI model can write that report, but ronda only accepts it when every sentence is backed by a real finding.

[![ci](https://github.com/victorbarrera1/ronda/actions/workflows/ci.yml/badge.svg)](https://github.com/victorbarrera1/ronda/actions/workflows/ci.yml)
![python](https://img.shields.io/badge/python-3.10%20to%203.14-blue)
![license](https://img.shields.io/badge/license-MIT-green)

![ronda running two weekly rounds against a local lab](docs/demo.gif)

*Real output against the local lab in `examples/lab`: week 1, then someone uploads a `.env` file to the bakery's server; ronda flags it, says what changed, prints the nginx config to paste and writes the client report in Spanish.*

## Why ronda

Good single-site scanners already exist: you paste a URL and get a grade. That answers "how is this site today?". Agencies, freelancers and small in-house teams have a different question: **"which of the 30 sites I look after got worse this week, and what do I tell the client?"**

| | Single-site scanners | ronda |
|---|---|---|
| Many sites, one config file | One URL at a time | `ronda.toml` lists every site and its client |
| History | A snapshot | Weekly JSON history committed to your repo, with trends |
| Change alerts | None | A GitHub issue only for **new** problems at the level you choose |
| Exposed files | Rarely | `.git`, `.env`, SQL dumps, config backups, `phpinfo`, `server-status`, verified by content |
| Email spoofing | Sometimes | SPF, DMARC and CAA, with plain explanations |
| Fixes | Generic advice | The exact config for the platform detected: nginx, Apache, Netlify, Vercel, Cloudflare |
| Client report | Technical | Plain language, English or Spanish, written by a template or an AI model that is fact-checked |
| Where it runs | Someone's server | Your laptop, or a scheduled GitHub Action in your private repo |

## What it checks

All checks are passive: ordinary GET requests to public paths and DNS lookups, the same a browser or a mail server makes. ronda never sends payloads, never logs in and never stores the content of a file it finds.

| Area | Finding ids | Severity |
|---|---|---|
| HTTPS | `https.unreachable`, `https.no_redirect` | high, medium |
| Certificate | `tls.expired`, `tls.untrusted`, `tls.expiring` (7 and 21 days), `tls.old_protocol` | critical to medium |
| Headers | `headers.missing.*` (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy), `headers.hsts.short`, `headers.csp.unsafe_inline`, `headers.version_leak.*` | medium to info |
| Cookies | `cookies.secure.*`, `cookies.httponly.*`, `cookies.samesite.*` | medium, low |
| Exposed files | `exposure.git`, `exposure.env`, `exposure.sql-dump`, `exposure.wp-config-backup`, `exposure.phpinfo`, `exposure.server-status`, `exposure.ds-store`, `exposure.no_security_txt` | critical to info |
| Email | `email.spf.*`, `email.dmarc.*`, `email.caa.missing` | high to info |

A file only counts as exposed when its content looks real (a Git `HEAD`, several `KEY=value` lines, SQL statements...), so sites that answer every path with a "not found" page in HTML don't produce false alarms.

**Grades.** Each site starts at 100 and loses 40 per critical, 20 per high, 8 per medium and 3 per low finding. A, B, C, D and F start at 90, 80, 70, 60 and below 60. Any critical finding means F; any high finding caps the grade at C.

## Quick start

```bash
pip install "ronda @ git+https://github.com/victorbarrera1/ronda@v0.1.0"

ronda scan example.com          # one site, right now
ronda init                      # writes ronda.toml and .github/workflows/ronda.yml
# edit ronda.toml: one [[site]] block per site
ronda run --explain             # check every site, keep history, write reports and the dashboard
```

`ronda run` prints a table, saves the round in `.ronda/history/`, writes client reports to `.ronda/reports/` and builds a single-file dashboard in `site/index.html` (no scripts, works offline, light and dark mode).

### Try it without touching a real site

The lab starts three fake client sites on your machine, with their own certificate authority and DNS answers from a file:

```bash
git clone https://github.com/victorbarrera1/ronda && cd ronda
pip install . cryptography
python examples/lab/lab.py demo
```

It runs week 1 and week 2 and tells you where the history, the issue text, the reports and the dashboard are. To explore by hand, run `python examples/lab/lab.py serve --week 2` and, in another terminal inside `examples/lab`, `ronda run --dns-file dns.json`.

## Weekly rounds on GitHub Actions

`ronda init` writes a workflow that runs every Monday (and on demand):

1. runs the round and writes the reports,
2. commits `.ronda/` so the history lives in your repository,
3. opens an issue when a site has a **new** finding rated high or worse (`--alert` changes the level),
4. adds a summary table to the run page and keeps the dashboard as a downloadable artifact for 90 days.

> **Keep that repository private.** The history, the issues and the dashboard describe weaknesses in your clients' sites. For the same reason the workflow does not publish the dashboard to GitHub Pages.

To let an AI model write the reports, add an `[llm]` section to `ronda.toml` and a repository secret called `RONDA_LLM_KEY`.

## Client reports an AI can't make up

Client reports are where AI helps most (turning "missing Content-Security-Policy" into something a bakery owner understands) and where it is most dangerous: a made-up vulnerability, a wrong number or a link to a "security product" in a report you send to a client is your problem.

ronda treats the model as a writer, not as a source:

1. The model receives only the findings and must answer in a fixed JSON shape, citing the ids of the findings behind each item.
2. ronda rejects the answer if it cites an unknown finding, skips a finding rated low or worse, leaves a field empty, or mentions a number, link or domain that is not in the findings.
3. On rejection the model gets the list of problems and one more try.
4. If it still fails, or there is no model at all, the report comes from ronda's own wording, in English or Spanish. The footer says which one wrote it.

```toml
[llm]                                   # any OpenAI-compatible API
base_url = "https://api.openai.com/v1"  # or OpenRouter, or a local Ollama: http://localhost:11434/v1
model = "gpt-4o-mini"
api_key_env = "OPENAI_API_KEY"          # name of the environment variable with the key
```

```bash
ronda explain "Client shop" --lang es -o informe.md
ronda explain "Client shop" --no-llm      # always the built-in wording
```

## Commands

| Command | What it does |
|---|---|
| `ronda scan URL` | Check one site now. `--json`, `--skip email`, `--domain`, `--fail-on high` |
| `ronda init` | Write `ronda.toml` and the weekly workflow |
| `ronda run` | Check every site, save the round, write the dashboard. `--explain`, `--issue FILE`, `--alert`, `--summary FILE`, `--fail-on`, `--dns-file` |
| `ronda diff` | What changed between the last two rounds. `--format issue` |
| `ronda fix SITE` | Print the header config to paste. `--platform nginx\|apache\|netlify\|vercel\|cloudflare\|generic` |
| `ronda explain SITE` | Write the client report. `--lang en\|es`, `--no-llm`, `-o FILE` |
| `ronda dashboard` | Rebuild the dashboard from the history |

`--fail-on` makes the command exit with code 1, which is handy as a check in a deploy pipeline. Configuration errors exit with code 2.

## Configuration

```toml
[settings]
title = "Agency client sites"
lang = "es"              # language of the client reports
timeout = 10
history = ".ronda/history"
reports = ".ronda/reports"
output = "site"

[[site]]
name = "Panaderia Lucia"
client = "Lucia's bakery"
url = "https://panaderia-lucia.example"
domain = "panaderia-lucia.example"   # for SPF, DMARC and CAA (default: the host without www.)
checks = ["https", "tls", "headers", "cookies", "exposure", "email"]
# http_url = "http://..."            # when plain HTTP lives somewhere else
# ca_file = "internal-ca.pem"        # for staging sites signed by your own CA
```

## Use it responsibly

Only add sites that you own or that you have permission to test, such as sites you built or maintain for a client. ronda's requests are ordinary and few (about a dozen per site per round), but checking someone else's site for exposed files can still be unwelcome or against the law where you live.

ronda is a weekly safety net, not a penetration test. A clean grade means these checks passed, not that the site is secure.

## Development

```bash
git clone https://github.com/victorbarrera1/ronda && cd ronda
pip install -e ".[dev]"
pytest
ruff check . && ruff format --check .
python scripts/demo_gif.py   # re-record docs/demo.gif
```

Tests never touch the internet: they run local HTTPS servers with a throwaway certificate authority and answer DNS from a dictionary. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Roadmap

- More platforms for `ronda fix` (Caddy, IIS, WordPress plugins).
- Slack and email notifications besides GitHub issues.
- Optional checks for outdated JavaScript libraries on the home page.
- A Spanish README.

## License

[MIT](LICENSE) © 2026 Victor Barrera
