# Security policy

## Supported versions

Security fixes go into the latest release.

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's
[private vulnerability reporting](https://github.com/victorbarrera1/ronda/security/advisories/new)
for this repository, with the ronda version, the steps to reproduce and what happened.

You can expect a first answer within a week. Once a fix is released, the advisory is
published with credit, unless you prefer otherwise.

## Scope

In scope: anything that makes ronda send more than passive GET requests and DNS lookups,
follow a redirect to another host, read more than its size limits, store or print the content
of an exposed file, run code from a scanned site, or let a model's report include something
that is not in the findings; HTML injection in the dashboard; crashes or hangs on crafted responses.

A missed problem or a false alarm is welcome as a normal issue, using the
"Wrong finding or missed problem" template, unless the example itself is sensitive.

Problems in the sites you scan are out of scope: report them to their owners.
