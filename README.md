# VAmPI API Security Lab

An authorization-focused security assessment of [VAmPI](https://github.com/erev0s/VAmPI), a deliberately
vulnerable REST API, run locally in Docker. Five findings, mapped to the OWASP API Security Top 10 (2023),
each with a reproduction, impact, root cause and remediation.

> **Scope.** All testing was against my own local Docker container (`http://localhost:5000`). VAmPI is
> published for training. No external systems were involved.

## Findings

| # | Finding | OWASP API Top 10 (2023) | Severity |
|---|---------|-------------------------|----------|
| 1 | Account takeover via unauthorized password change | API1 / API5 | Critical |
| 2 | Mass assignment: self-granted admin at registration | API3 | Critical |
| 3 | BOLA: reading another user's private object | API1 | High |
| 4 | Excessive data exposure via `/_debug` | API3 | High |
| 5 | Username enumeration via distinct login errors | API2 | Low |

**[Read the full report →](REPORT.md)**

## What this shows

The common thread is authorization: VAmPI repeatedly checks that a caller is *authenticated* but not that
they are *allowed* to act on a given object or function. That one gap explains four of the five findings.

The BOLA finding was also cross-checked with [bola-probe](https://github.com/kazeemabubakri20255-prog/bola-probe),
a tool I built that replays each object request across identities. It flags the cross-user reads on the
vulnerable build and reports everything enforced once VAmPI is run in secure mode (`-e vulnerable=0`).

## Reproducing

```bash
docker run -d -p 5000:5000 -e tokentimetolive=3600 erev0s/vampi:latest
curl http://localhost:5000/createdb
```

Then follow the steps in [REPORT.md](REPORT.md). Run the container with `-e vulnerable=0` to see the
secure behaviour for comparison.
