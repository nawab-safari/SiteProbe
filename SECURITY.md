# Security Policy

## Supported Versions

Security fixes are applied to the latest version on the `main` branch. Releases and older tags are not automatically backported unless maintainers explicitly decide otherwise.

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for a suspected security vulnerability.

Report vulnerabilities privately through GitHub's private vulnerability reporting feature:

1. Open the repository's **Security** tab.
2. Select **Report a vulnerability**.
3. Provide enough detail to reproduce the issue, including affected files or functions, the SiteProbe version or commit, and a minimal proof of concept.

If private vulnerability reporting is unavailable, contact the repository maintainer through a verified private channel. Do not disclose sensitive details in public issues or pull requests.

## What to Include

- A clear description of the vulnerability and its potential impact
- Steps to reproduce it
- The affected SiteProbe command, module, or API surface
- Relevant logs or stack traces, with secrets removed
- Any suggested mitigation
- Your preferred credit name, if you want to be acknowledged

Please remove credentials, cookies, private data, API keys, and other sensitive information from reports and attachments.

## Scope

This policy covers vulnerabilities in the SiteProbe repository and CLI distributed from this project.

Please only test this project, its dependencies, and websites or systems that you own or have explicit permission to assess. SiteProbe's safety limits and authorization checks do not replace obtaining authorization.

In-scope examples include:

- Remote code execution or arbitrary command execution
- Authentication or credential disclosure
- Unsafe handling of supplied URLs or report data
- Sensitive data exposure
- Injection vulnerabilities introduced by audit modules or report generation
- Path traversal or unsafe file output
- Vulnerabilities that bypass declared safety limits

Out of scope for a security report is behavior that is solely the result of scanning a target without authorization. A vulnerability in an external website or third-party service should be reported to that website or service.

## Safe Testing

- Use local or explicitly authorized test targets.
- Prefer non-destructive payloads and strict request limits.
- Do not test with real credentials or production customer data.
- Do not attempt denial-of-service or destructive actions.
- Do not bypass consent, domain boundaries, robots.txt restrictions, or safety controls.

## Response Expectations

Maintainainers aim to acknowledge valid reports promptly and will coordinate the investigation and remediation as time and resources permit. The exact response and resolution timeline will vary depending on severity and complexity.

After a fix is available, maintainers may publish a release or security advisory. Reporters will be credited when appropriate and when they have not requested anonymity.

## Coordinated Disclosure

Please give maintainers a reasonable opportunity to investigate and address a vulnerability before publishing details. Public disclosure should be coordinated to avoid unnecessarily exposing users or third-party targets.
