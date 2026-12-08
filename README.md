# 🔎 SiteProbe

<p align="center">
  <strong>A modular CLI website audit tool — SEO, security, performance, and content insights in one pass.</strong>
</p>

<p align="center">
  <a href="https://github.com/nawab-safari/SiteProbe"><img alt="GitHub Repo" src="https://img.shields.io/badge/GitHub-SiteProbe-181717?logo=github"></a>
  <img alt="Python" src="https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white">
  <img alt="License" src="https://img.shields.io/badge/License-MIT-yellow.svg">
  <img alt="Platform" src="https://img.shields.io/badge/Platform-Cross--platform-success">
</p>

SiteProbe turns a URL into an executive-ready audit directly from your terminal. Run the complete audit or choose only the modules you need, then export polished HTML, machine-readable JSON, and PDF reports.

> [!IMPORTANT]
> Only scan websites you own or have explicit permission to test. SiteProbe is an auditing tool and should be used responsibly.

## ✨ Features

- 🔍 **SEO analysis** — robots.txt, sitemap, meta/OG tags, headings, canonical, structured data, Core Web Vitals (PageSpeed Insights)
- 🔐 **SSL/TLS inspection** — certificate validity, expiry, chain trust, TLS version, ciphers (verified probe with unverified fallback)
- 🛡️ **Security headers** — CSP, HSTS (with `max-age` validation), X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, information leakage
- 🧪 **XSS & injection checks** — benign, opt-in active tests (`--active`) for reflected XSS, HTML injection, SQLi error markers, CRLF, open redirect, command injection
- 🕷️ **Website crawling** — crawl map, broken-link table, asset size report, robots.txt respect, orphan pages (default max 100 pages, `--max-pages`)
- ⚡ **Performance insights** — TTFB, page weight, render-blocking resources, lazy-loading, compression, cache headers, CDN detection, DNS timing
- ♿ **Accessibility (WCAG 2.1)** — lang, labels, alt text, ARIA roles, contrast, tab order, focus visibility
- 📊 **26 audit modules** — run everything or target specific modules
- 📄 **Reports** — rich terminal output, HTML (Chart.js), JSON, and PDF (WeasyPrint with built-in minimal-PDF fallback)
- 👔 **Executive (CEO) report** — weighted scores, A+…F grades, Google Indexability verdict, top-5 issues

## 🚀 Quick Start

### 1. Clone the repository

```bash
git clone https://github.com/nawab-safari/SiteProbe.git
cd SiteProbe
```

### 2. Create a virtual environment

```bash
python -m venv .venv
```

Activate it:

```bash
# Linux / macOS
source .venv/bin/activate

# Windows PowerShell
.venv\Scripts\Activate.ps1
```

### 3. Install dependencies

```bash
python -m pip install -r siteprobe/requirements.txt
```

### 4. Run an audit

```bash
python siteprobe/main.py --url https://example.com --full
```

If no modules are specified, SiteProbe runs all available modules.

```bash
python siteprobe/main.py --url example.com
```

## 🧰 Usage

```text
usage: siteprobe [-h] --url URL [--full]
                 [--modules {seo,ssl,headers,xss,crawler,performance,accessibility,dns-security,
                  tech-fingerprint,sensitive-files,cors,content-quality,rich-results,
                  redirect-hygiene,favicon-pwa,privacy-consent,csp,html-quality,sri,
                  securitytxt,js-cve,cookies,rdap,api-surface,i18n,transport} ...]
                 [--max-pages MAX_PAGES] [--timeout TIMEOUT] [--active]
                 [--ignore-robots] [--psi-key PSI_KEY] [--skip-external] [-k]
                 [--format {html,json,pdf,terminal,all} ...] [--open] [-v]
```

### Run specific modules

```bash
python siteprobe/main.py --url https://example.com --modules seo headers performance
```

### Limit crawler pages

```bash
python siteprobe/main.py --url https://example.com --modules crawler --max-pages 50
```

### Enable active (benign) injection tests

```bash
python siteprobe/main.py --url https://example.com --full --active
```

### Create reports in all formats

```bash
python siteprobe/main.py --url https://example.com --full --format all
```

### Enable verbose logging

```bash
python siteprobe/main.py --url https://example.com --full -v
```

### Command options

| Option | Description | Default |
|---|---|---:|
| `--url` | Target website URL | Required |
| `--full` | Run every audit module | Off |
| `--modules` | Run selected modules | All |
| `--active` | Enable active injection probes (benign markers; authorized targets only) | Off |
| `--max-pages` | Maximum pages for the crawler | `100` |
| `--ignore-robots` | Ignore robots.txt rules while crawling (authorized use only) | Off |
| `--timeout` | HTTP timeout in seconds | `15.0` |
| `--psi-key` | Google PageSpeed Insights API key (or `GOOGLE_PSI_KEY` env var) | — |
| `--skip-external` | No third-party API calls (PSI, crt.sh, RDAP, hreflang return-link checks); audit the target only | Off |
| `-k`, `--insecure` | Do not verify the target's TLS certificate (testing only) | Off |
| `--format` | Report format: `html`, `json`, `pdf`, `terminal`, or `all` | `all` |
| `--open` | Open the HTML report in a browser after generation | Off |
| `-v`, `--verbose` | Enable debug logging | Off |

Exit codes: `0` success · `1` unexpected error · `2` configuration error · `130` interrupted.

## 📦 Available Modules

| Module | Purpose |
|---|---|
| `seo` | robots.txt, sitemap, meta/OG tags, headings, canonical, JSON-LD, viewport, hreflang, noindex, PSI |
| `ssl` | HTTPS, certificate validity/expiry, chain trust, TLS version, ciphers, CT logs, OCSP |
| `headers` | CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, leakage headers |
| `xss` | CSP baseline, cookie flags, eval/document.write; reflected XSS & injection probes (behind `--active`) |
| `crawler` | Crawl map, broken links, asset sizes, robots.txt, redirect chains, orphans, duplicates |
| `performance` | TTFB, page weight, PSI/Core Web Vitals, render-blocking, lazy-loading, compression, CDN, DNS timing |
| `accessibility` | lang, form labels, image alt, ARIA roles, contrast, tab order, focus visibility |
| `dns-security` | SPF, DMARC, DKIM, MX, MTA-STS, TLS-RPT, DNSSEC |
| `tech-fingerprint` | CMS/framework/server fingerprinting, version leakage, known-EOL components |
| `sensitive-files` | Probes `.env`, `.git/HEAD`, `actuator/*`, … — only behind `--active` |
| `cors` | ACAO wildcard/reflection, credentials+ACAO, null origin, preflight, `Vary: Origin` |
| `content-quality` | Thin content, readability (Flesch–Kincaid), freshness, lorem ipsum, title–body alignment |
| `rich-results` | JSON-LD syntax & required properties per schema.org `@type`, OG tags, twitter:card |
| `redirect-hygiene` | Redirect chains/loops, HTTPS destination, canonical match, URL hygiene |
| `favicon-pwa` | Favicon, apple-touch-icon, web manifest, theme-color, baseline installability |
| `privacy-consent` | Cookie flags, tracker detection, CMP/consent banner, privacy-policy link, GPC |
| `csp` | CSP deep analysis: delivery, default-src, unsafe-inline/eval, object-src, base-uri, frame-ancestors, reporting |
| `html-quality` | Duplicate IDs/attributes, deprecated elements, inline handlers, inline styles, charset declaration |
| `sri` | Subresource Integrity for cross-origin scripts/styles (missing, weak sha256, CORS attribute, coverage %) |
| `securitytxt` | RFC 9116 deep validation: presence, Contact/Expires validity, Canonical match, PGP signature, field hygiene |
| `js-cve` | Known-vulnerable client-side JS libraries (retire.js-style signatures) in scripts, inline code, and HTML comments |
| `cookies` | Secure/HttpOnly/SameSite coverage, SameSite=None without Secure, auth-cookie hardening, Domain scope, `__Host-` prefixes |
| `rdap` | RDAP registration intel: age, expiry, registrar, DNSSEC delegation, status (external call; `--skip-external` to disable) |
| `api-surface` | OpenAPI/Swagger exposure at common paths, GraphQL endpoint + introspection probe (introspection only with `--active`) |
| `i18n` | `html lang`, Content-Language, hreflang validity/x-default/self-reference/return-links (external fetch, `--skip-external` disables), RTL `dir` |
| `transport` | HTTP version negotiation (h2 ALPN if `h2` installed), Alt-Svc HTTP/3 advertisement, Server version disclosure, Server-Timing leakage |

## 📊 Reports

Reports are generated in:

```text
siteprobe/reports/
```

- `report.html` — interactive report (Chart.js)
- `report.json` — automation-ready machine output
- `report.pdf` — WeasyPrint output; falls back to a built-in minimal PDF generator when system Pango libraries are unavailable
- `siteprobe.log` — detailed execution log

## 👔 Executive report

Runs automatically after the modules. Terminal summary, HTML, JSON, and PDF with:

- **Weighted category scores** — SEO 25% · Security 35% · Performance 20% · Accessibility 10% · Crawlability 10% (re-normalized over the modules that ran)
- **Grades A+ … F** and an overall score with a **Google Indexability verdict** (READY / NOT READY)
- Top-5 critical issues (FAIL) and top-5 recommendations (WARN)

## 🔒 Safety

- Active injection tests and sensitive-file probes run **only** with `--active`, and only against targets you own or are authorized to test. Payloads are benign markers, never destructive, stored in `siteprobe/payloads.json`.
- The crawler respects `robots.txt` by default (`--ignore-robots` to override).
- `--skip-external` disables third-party API calls (Google PageSpeed Insights, crt.sh, RDAP registration lookup, hreflang return-link fetches); the audit then only contacts the target.
- `-k` / `--insecure` disables TLS verification of the target's certificate — testing only; the SSL module still reports certificate trust accurately.

## 🗂️ Project Structure

```text
SiteProbe/
├── siteprobe/
│   ├── main.py             # CLI entry point (argparse) & orchestration
│   ├── config.py           # Audit configuration
│   ├── payloads.json       # benign active-test payload markers
│   ├── requirements.txt    # Python dependencies
│   ├── modules/            # one module per audit area (26 modules)
│   ├── reports/            # generated reports + logs
│   ├── scripts/            # supporting scripts
│   └── utils/              # http client, logging, terminal output
├── tests/                  # offline unit tests (pytest)
├── .gitignore
├── README.md
├── LICENSE
└── CONTRIBUTING.md
```

## 🛠️ Development

```bash
.venv/bin/python -m pytest tests/          # offline unit tests
.venv/bin/python -m ruff check .           # lint (BLE001 sites are intentional never-crash guards, annotated noqa)
```

## 🤝 Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) for setup instructions, coding conventions, and pull-request guidance.

## 📄 License

SiteProbe is licensed under the [MIT License](LICENSE).

## ⚠️ Responsible Use

Security checks can interact with external websites. Use the tool only on authorized targets, avoid abusive request rates, and follow applicable laws and policies.
