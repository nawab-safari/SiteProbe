# 🔎 SiteProbe

<p align="center">
  <strong>A modular CLI website audit tool for SEO, security, performance, and HTTP insights.</strong>
</p>

<p align="center">
  <a href="https://github.com/nawab-safari/SiteProbe"><img alt="GitHub Repo" src="https://img.shields.io/badge/GitHub-SiteProbe-181717?logo=github"></a>
  <img alt="Python" src="https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white">
  <img alt="License" src="https://img.shields.io/badge/License-MIT-yellow.svg">
  <img alt="Platform" src="https://img.shields.io/badge/Platform-Cross--platform-success">
</p>

SiteProbe turns a URL into an easy-to-read audit directly from your terminal. Run the complete audit or choose only the modules you need, then export polished HTML and machine-readable JSON reports.

> [!IMPORTANT]
> Only scan websites you own or have explicit permission to test. SiteProbe is an auditing tool and should be used responsibly.

## ✨ Features

- 🔍 **SEO analysis** — titles, descriptions, headings, canonical tags, images, links, and metadata
- 🔐 **SSL inspection** — certificate details and HTTPS configuration
- 🛡️ **Security headers** — review recommended HTTP security headers
- 🧪 **XSS checks** — perform basic, non-destructive reflected input checks
- 🕷️ **Website crawling** — discover internal pages and crawl boundaries
- ⚡ **Performance insights** — response time and resource-related indicators
- 📊 **Rich terminal output** — clear tables, progress indicators, scores, and findings
- 📄 **HTML & JSON reports** — save both human-friendly and automation-ready reports
- 🧩 **Modular design** — run every check or target specific modules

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
                 [--modules {seo,ssl,headers,xss,crawler,performance} ...]
                 [--max-pages MAX_PAGES] [--timeout TIMEOUT]
                 [--format {html,json,both}] [-v]
```

### Run specific modules

```bash
python siteprobe/main.py --url https://example.com --modules seo headers performance
```

### Limit crawler pages

```bash
python siteprobe/main.py --url https://example.com --modules crawler --max-pages 50
```

### Create only a JSON report

```bash
python siteprobe/main.py --url https://example.com --full --format json
```

### Create only an HTML report

```bash
python siteprobe/main.py --url https://example.com --full --format html
```

### Enable verbose logging

```bash
python siteprobe/main.py --url https://example.com --full --verbose
```

### Command options

| Option | Description | Default |
|---|---|---:|
| `--url` | Target website URL | Required |
| `--full` | Run every audit module | Off |
| `--modules` | Run selected modules | All |
| `--max-pages` | Maximum pages for the crawler | `25` |
| `--timeout` | HTTP timeout in seconds | `15.0` |
| `--format` | Report format: `html`, `json`, or `both` | `both` |
| `-v`, `--verbose` | Enable debug logging | Off |

## 📦 Available Modules

| Module | Purpose |
|---|---|
| `seo` | Analyze metadata, heading structure, links, images, and canonical information |
| `ssl` | Inspect HTTPS certificates and SSL/TLS configuration |
| `headers` | Check important HTTP response headers and security policies |
| `xss` | Run basic, non-destructive reflected-input checks |
| `crawler` | Discover and crawl pages within the target domain |
| `performance` | Measure response speed and report resource-related findings |

## 📊 Reports

Reports are generated in:

```text
siteprobe/reports/
```

SiteProbe can generate:

- `HTML` reports for interactive viewing in a browser
- `JSON` reports for scripts, dashboards, and CI/CD automation
- `siteprobe.log` for detailed execution information

## 🗂️ Project Structure

```text
SiteProbe/
├── siteprobe/
│   ├── main.py             # CLI entry point
│   ├── config.py           # Audit configuration
│   ├── requirements.txt    # Python dependencies
│   ├── modules/            # SEO, SSL, headers, XSS, crawler, performance
│   ├── reports/            # Generated reports
│   ├── scripts/            # Supporting scripts
│   └── utils/              # HTTP, logging, and terminal helpers
├── .gitignore
├── README.md
├── LICENSE
└── CONTRIBUTING.md
```

## 🤝 Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) for setup instructions, coding conventions, and pull request guidance.

## 📄 License

SiteProbe is licensed under the [MIT License](LICENSE).

## ⚠️ Responsible Use

Security checks can interact with external websites. Use the tool only on authorized targets, avoid abusive request rates, and follow applicable laws and policies.
