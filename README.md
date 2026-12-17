# linkatlas — OSINT link-analysis graph

A local workbench for OSINT link analysis: build an evidence graph of entities
(domains, IPs, people, emails, …) and pivot between them with 52 built-in
transforms. The interaction model works in a similar manner to desktop
link-analysis suites — select an entity, run a transform, pivot on the results —
except everything runs on your machine, with **no licensing, no credit limits
and no account**: every transform runs for every matching entity, forever.

![linkatlas screenshot](docs/screenshot.png)

## Run

```sh
./run.sh          # first run creates a Python 3.12 venv + installs deps
                  # then serves http://127.0.0.1:8383
```

Requires: Python 3.12 (`uv` or `pip`), outbound network. Optional, picked up
automatically when present: [`sherlock`](https://github.com/sherlock-project/sherlock)
on `PATH` or `~/.local/bin` (powers the social-profile sweep).

## What it does

- **Graph workspace** — vis-network canvas, per-entity-type shapes/colors,
  labeled transform edges, multi-select, context menus, auto-layout
  (Fruchterman-Reingold), undo/redo (snapshot history, 40 deep), multi-graph
  management, JSON/GraphML/GEXF export + re-importable JSON.
- **Transform engine** — 52 transforms in 10 categories run server-side in a
  background worker with live SSE progress, per-host rate limiting, and a TTL
  response cache. Results dedupe into the graph; new nodes are laid out
  radially around their seed automatically.
- **Entity model** — 23 typed entities (domains, IPs, ASNs, emails, people,
  usernames, phones, locations, hashes, BTC addresses, certificates, …) with
  smart type detection on add.
- **Inspector** — properties (incl. transform-merged seed props), connections,
  notes, and one-click transform launch per selected entity.
- **State** — SQLite (WAL). Everything persists locally; the server is the
  source of truth and the browser is a thin client.

## Transform categories

| Category | Examples |
|---|---|
| DNS | A/AAAA/CNAME/MX/NS/TXT/SOA, all-records, PTR, DNSSEC, SPF+DMARC, MX→IP, subdomain brute |
| WHOIS & Registration | domain, age, registrant emails, TLD info, netblock, similar domains (IANA per-TLD referrals) |
| Passive DNS & Certificates | crt.sh, CertSpotter, AlienVault OTX, Hackertarget, Wayback CDX, certificate details |
| Website & HTTP | fetch, meta/keywords, tech-stack fingerprint, redirects, external links |
| IP & Network | geo+ASN (ip-api), netblock, open ports, PTR, DNSBL, PeeringDB, optional Shodan |
| Email | gravatar, domain, SMTP recipient probe, variants |
| People & Social | sherlock sweep, GitHub profile, quick profile probe, username variants, person→domains |
| Phone | libphonenumber validation (national format uses a configurable default region) |
| Location & Places | Nominatim search + reverse geocode |
| Crypto & Data | BTC balance (blockstream), hash type detection |

## Settings

⚙ in the toolbar stores optional API keys **server-side** (SQLite, masked in
the UI, never sent to the browser raw): Shodan, OTX, VirusTotal, Censys.
linkatlas is fully usable without any of them — key-free sources cover most
transforms. It also stores a non-secret `default_region` (phone national-format
fallback, default `US`).

## Architecture

```
server.py            uvicorn entry
linkatlas/api.py     FastAPI: graph CRUD + undo/redo, run engine + SSE, exports, settings
linkatlas/db.py      SQLite schema, snapshots/undo, cache, kv
linkatlas/net.py     HTTP/WHOIS/TLS/port helpers, throttle + TTL cache
linkatlas/models.py  entity catalog, normalization, type detection
linkatlas/transforms/ 52 transforms (dns/whois/web/net/people/misc)
static/              vanilla-JS SPA + vendored vis-network 9.1.9 (no build step)
```

## Notes & honest edges

- crt.sh is intermittently busy (retried; errors surface in-UI).
- OTX's key-free tier can 403 — plug in a free OTX key in Settings if it does.
- Organization values are lowercased for dedup; display follows suit.
- The database (`linkatlas.db`) holds your graphs *and* any API keys — it is
  git-ignored; delete it to start fresh.

Built 2026-12. Runs fully offline-capable for cached lookups; live sources
require outbound network.