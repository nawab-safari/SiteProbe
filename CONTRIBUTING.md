# Contributing to SiteProbe

Thank you for helping improve SiteProbe. Contributions of code, documentation, tests, bug reports, and feature ideas are welcome.

## Getting Started

1. Fork the repository.
2. Clone your fork:

   ```bash
   git clone https://github.com/<your-username>/SiteProbe.git
   cd SiteProbe
   ```

3. Create a virtual environment:

   ```bash
   python -m venv .venv
   source .venv/bin/activate
   ```

   On Windows PowerShell:

   ```powershell
   .venv\Scripts\Activate.ps1
   ```

4. Install dependencies:

   ```bash
   python -m pip install -r siteprobe/requirements.txt
   ```

5. Create a feature branch:

   ```bash
   git checkout -b feature/your-change
   ```

## Ways to Contribute

- Fix bugs or incorrect audit findings
- Improve SEO, SSL, header, crawler, XSS, or performance checks
- Add tests and edge-case coverage
- Improve HTML or JSON reports
- Improve terminal output and user experience
- Expand documentation and examples

## Development Guidelines

- Use Python 3.10 or newer.
- Follow the existing module structure and asynchronous patterns.
- Keep audit modules independent whenever practical.
- Return findings through the existing module result structure.
- Use clear function and variable names.
- Add docstrings and comments where behavior is not obvious.
- Avoid making unnecessary third-party dependencies a requirement.
- Keep network checks safe, bounded, and authorized.

## Adding an Audit Module

A new module should generally:

1. Live under `siteprobe/modules/`.
2. Expose an async `run(config, http, logger)` function.
3. Return a dictionary containing:
   - `module`
   - `score`
   - `findings`
4. Register the runner in `AVAILABLE_MODULES` inside `siteprobe/main.py`.
5. Add the module to CLI choices and relevant README documentation.

## Testing Changes

Run the CLI against a public website you are authorized to test:

```bash
python siteprobe/main.py --url https://example.com --full
```

Test individual modules while developing:

```bash
python siteprobe/main.py --url https://example.com --modules seo
python siteprobe/main.py --url https://example.com --modules headers
```

Check that:

- The CLI exits successfully for valid URLs.
- Invalid URLs are handled clearly.
- HTTP failures do not crash the complete audit unexpectedly.
- HTML and JSON reports are generated in `siteprobe/reports/`.
- New findings include useful details and recommendations.

## Reporting Bugs

Please open a GitHub issue and include:

- Your operating system and Python version
- The SiteProbe command you ran
- The target URL, if safe and authorized to share
- Expected and actual behavior
- Relevant terminal output or logs
- Steps to reproduce the issue

Do not include secrets, authentication cookies, private credentials, or sensitive website data.

## Submitting a Pull Request

1. Rebase or merge the latest `main` branch into your branch.
2. Verify that the CLI and affected modules work as expected.
3. Keep the pull request focused on one change.
4. Explain what changed and why.
5. Link the related issue when applicable.
6. Include screenshots or report examples for output changes.

### Pull request checklist

- [ ] Changes are limited to the requested feature or fix
- [ ] Code follows the existing project style
- [ ] New behavior is documented
- [ ] CLI output and reports were tested
- [ ] No credentials or private data are included
- [ ] The target used for testing was authorized

## Responsible Security Contributions

Do not submit code that:

- Targets third parties without permission
- Adds brute-force, destructive, or credential-testing behavior
- Disables safety limits or bypasses domain boundaries
- Harvests personal or sensitive data
- Violates applicable laws or platform terms

Basic verification checks are welcome when they are non-destructive and use strict request limits.

## Questions

Open a GitHub issue or discussion if repository discussions are enabled. Be specific and include enough context for someone else to reproduce or understand the request.
