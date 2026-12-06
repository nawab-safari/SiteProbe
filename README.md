# SiteProbe

Modular CLI website audit tool — SEO, security, performance, accessibility and content signals in one pass, with executive-ready HTML/PDF/JSON reports.

- **Python 3.11+**, async `httpx`, `rich` terminal UI, `beautifulsoup4`, `dnspython`
- Non-destructive: active tests are opt-in behind `--active`
- Re-normalized executive weighting: **SEO 25% · Security 35% · Performance 20% · Accessibility 10% · Crawlability 10%**

## Install

```bash
python3 -m venv .venv
.venv/bin/pip install -r siteprobe/requirements.txt
```

## Usage

```bash
cd siteprobe
python main.py --url https://example.com --full
python main.py --url https://example.com --modules seo headers --format json
python main.py --url https://example.com --full --active --format html pdf json terminal
```

`--format` accepts `html json pdf terminal all` (default `all`). Reports are written to `siteprobe/reports/` (`report.html`, `report.json`, `report.pdf`).

## Modules

| Key | Module | What it checks |
|-----|--------|----------------|
| `seo` | SEO & Indexability | robots.txt, sitemap, meta/OG, headings, alt text, JSON-LD, viewport, hreflang, noindex, PSI |
| `ssl` | SSL / TLS Security | HTTPS, cert validity/expiry, protocol & cipher strength, mixed content |
| `headers` | HTTP Security Headers | CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy |
| `xss` | XSS & Injection Scanner | Reflected payloads, CSP baseline, cookie flags, eval/document.write (active tests behind `--active`) |
| `crawler` | Crawler & Broken Links | Crawl map, broken-link table, asset size report, robots.txt, redirect chains, orphans, duplicates (default max 100 pages, `--max-pages`, `--ignore-robots`) |
| `performance` | Performance & Loading | TTFB, page weight, PSI, render-blocking, lazy-loading, compression, cache headers, CDN, DNS timing (`--psi-key` / `GOOGLE_PSI_KEY`) |
| `accessibility` | Accessibility (WCAG 2.1) | lang attribute, form labels, image alt, inline contrast, ARIA roles, tab order, focus visibility, link/button names, table headers |
| `dns-security` | DNS & Email Security | SPF, DMARC, DKIM (common selectors), MX, MTA-STS, TLS-RPT, DNSSEC |
| `tech-fingerprint` | Technology Fingerprint | CMS/framework/server/runtime from headers, cookies, HTML; version leakage; known-EOL components |
| `sensitive-files` | Sensitive File Exposure | Probes well-known paths (`.env`, `.git/HEAD`, `wp-config.php.bak`, `actuator/*`, …). **Only module sending beyond-page requests — requires `--active`** |
| `cors` | CORS Audit | ACAO wildcard/reflection, credentials+ACAO, null origin, preflight (OPTIONS), `Vary: Origin` |
| `content-quality` | Content Quality & Freshness | Thin content, readability (Flesch-Kincaid), freshness (dateModified/Last-Modified), paragraph length, lorem ipsum, title–body alignment, media richness |
| `rich-results` | Rich Results Validator | JSON-LD syntax & required properties per schema.org `@type`, `@id` consistency, Open Graph, twitter:card, og:image |
| `redirect-hygiene` | Redirect & URL Hygiene | Redirect chain length/loops (`resp.history`), HTTPS destination, canonical match, URL hygiene (default ports, index files, session IDs, casing) |
| `favicon-pwa` | Favicon & PWA Readiness | Favicon, apple-touch-icon, web manifest (keys, 192/512 icons), theme-color, baseline installability |
| `privacy-consent` | Privacy & Consent Signals | Cookie flags (Secure/HttpOnly/SameSite), tracker detection, CMP/consent banner, privacy-policy link, GPC |

## Executive report (`ceo_report`)

Runs automatically after the modules. Terminal summary, `reports/report.html` (Chart.js), `reports/report.json`, `reports/report.pdf` (WeasyPrint with built-in minimal-PDF fallback).

- Weights re-normalized over the modules that actually ran
- **Google Indexability verdict**: READY only when no blocking SEO issue (robots/sitemap/meta/viewport/canonical FAIL, or noindex WARN)
- Top-5 critical issues (FAIL findings) and top-5 recommendations (WARN findings)
- Grades A+ … F

## Safety

- Active injection tests and the sensitive-file probes run **only** with `--active`, and only against targets you are authorized to test. Payloads are benign markers, never destructive, and are stored in `siteprobe/payloads.json`.
- The crawler respects `robots.txt` by default (`--ignore-robots` to override).
- `--skip-external` disables third-party API calls (Google PageSpeed Insights, crt.sh CT-log query); the audit then only contacts the target itself.
- `-k` / `--insecure` disables TLS verification of the target's certificate — testing convenience only; the SSL module still reports certificate trust accurately.

## Options worth knowing

| Flag | Purpose |
| --- | --- |
| `--full` / `--modules` | Run everything, or a subset |
| `--active` | Enable active (benign) injection probes |
| `--max-pages N` | Crawler page cap (default 100) |
| `--psi-key KEY` | Google PageSpeed Insights key (or `GOOGLE_PSI_KEY`) |
| `--skip-external` | No third-party API calls |
| `-k`, `--insecure` | Do not verify target TLS certificates |
| `--format {html,json,pdf,terminal,all}` | Report formats (default `all`) |

## Development

```sh
.venv/bin/python -m pytest tests/          # offline unit tests
.venv/bin/python -m ruff check siteprobe   # lint (13 intentional BLE001 left)
```

## Project layout

```
siteprobe/
├── main.py              # CLI entry (argparse) & orchestration
├── config.py            # AuditConfig (timeout, max-pages, --active, psi key, …)
├── payloads.json        # benign XSS test payloads
├── modules/             # one module per file, all returning {module, score, status, findings, metrics}
├── utils/               # http client, colors/console, logger
└── reports/             # generated reports + logs
```
