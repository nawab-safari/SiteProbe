"""XSS & injection audit module.

Passive hygiene checks always run. Active, detect-only checks (benign marker
payloads from payloads.json) run only with --active and never exploit anything.
"""

import json
import logging
import re
import secrets
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse

from bs4 import BeautifulSoup
from config import AuditConfig
from utils.http import HttpClient

CSRF_TOKEN_RE = re.compile(
    r"(csrf|xsrf|_token|authenticity_token|antiforgery|csrfmiddleware|__requestverificationtoken|verification_token)",
    re.IGNORECASE,
)
SINK_RE = re.compile(
    r"(innerHTML|outerHTML|insertAdjacentHTML|\.html\s*\(|jQuery\s*\(\s*[^)]*\)\s*\.html\s*\()",
    re.IGNORECASE,
)
EVAL_RE = re.compile(r"(\beval\s*\(|\bnew\s+Function\s*\(|\bdocument\.writeln?\s*\()", re.IGNORECASE)
SOURCE_RE = re.compile(
    r"(location\.(search|hash|href|pathname|origin)|document\.(URL|documentURI|referrer|cookie)"
    r"|window\.name|URLSearchParams|postMessage|localStorage|sessionStorage)",
    re.IGNORECASE,
)
PAYLOADS_PATH = Path(__file__).resolve().parent.parent / "payloads.json"


def _load_payloads() -> dict[str, list[str]]:
    """Load the detect-only payload library from payloads.json."""
    try:
        with PAYLOADS_PATH.open(encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError as exc:
        raise RuntimeError(f"payloads.json not found at {PAYLOADS_PATH}") from exc
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"payloads.json is invalid JSON: {exc}") from exc
    return {key: list(value) for key, value in data.items()}


def _fill(template: str, marker: str) -> str:
    """Substitute the {marker} placeholder in a payload template with a random token."""
    return template.replace("{marker}", marker)


def _mask_userinfo(url: str) -> str:
    parsed = urlparse(url)
    if parsed.username or parsed.password:
        host = parsed.hostname or ""
        netloc = f"***@{host}"
        if parsed.port:
            netloc = f"***@{host}:{parsed.port}"
        return parsed._replace(netloc=netloc).geturl()
    return url


def _add_vuln(
    findings: list[dict[str, str]],
    *,
    check: str,
    status: str,
    detail: str,
    recommendation: str,
    url: str,
    parameter: str,
    vuln_type: str,
    severity: str,
    fix: str,
) -> None:
    """Append a vulnerability finding carrying the vulnerability-table columns."""
    findings.append(
        {
            "check": check,
            "status": status,
            "detail": detail,
            "recommendation": recommendation,
            "url": _mask_userinfo(url),
            "parameter": parameter,
            "type": vuln_type,
            "severity": severity,
            "fix": fix,
        }
    )


MAX_EXTERNAL_SCRIPTS = 10
# Marker authority used to detect open-redirect behaviour. We never fetch it —
# we only inspect the redirect Location header.
OPEN_REDIRECT_MARKER = "https://evil.com/siteprobe-open-redirect"
MAX_ACTIVE_PARAMS = 5
MAX_ACTIVE_FORMS = 3
MAX_ACTIVE_FIELDS_PER_FORM = 3
CMD_OUTPUT_RE = re.compile(r"uid=\d+\([^)]*\)\s+gid=\d+", re.IGNORECASE)
CMD_ERROR_RE = re.compile(
    r"(sh|bash|zsh)[:\s][^\n]{0,60}?(not found|command not found|Permission denied)|/bin/(sh|bash)\b",
    re.IGNORECASE,
)
SQLI_ERROR_RE = re.compile(
    r"(SQL syntax|mysql|mariadb|PostgreSQL|ORA-\d{3,5}|sqlite3?|ODBC Driver|SQLSTATE|"
    r"syntax error at or near|unclosed quotation mark|Microsoft OLE DB|PDOException|"
    r"Warning:\s*mysqli|pg_query|SQLServer|psycopg2|ORA-00933|mysql_fetch)",
    re.IGNORECASE,
)


async def run(
    config: AuditConfig,
    http: HttpClient,
    logger: logging.Logger,
) -> dict[str, Any]:
    """Run the passive XSS & injection audit against the target URL."""
    url = config.target_url
    findings: list[dict[str, str]] = []
    metrics: dict[str, Any] = {}

    timed = await http.get(url)
    if timed.response is None:
        logger.error("XSS scan failed for %s: %s", url, timed.error)
        return {
            "module": "XSS & Injection Scanner",
            "score": 0,
            "status": "FAIL",
            "findings": [
                {
                    "check": "Page Fetch",
                    "status": "FAIL",
                    "detail": f"Could not fetch {url}: {timed.error}",
                    "recommendation": "Verify the target URL is reachable.",
                }
            ],
            "metrics": {},
        }

    resp = timed.response
    headers = resp.headers
    body = resp.text
    soup = BeautifulSoup(body, "lxml")

    # --- CSP baseline (kept from hygiene audit) ---------------------------
    csp = headers.get("Content-Security-Policy", "")
    if not csp:
        findings.append(
            {
                "check": "0. CSP XSS Baseline",
                "status": "WARN",
                "detail": "No Content-Security-Policy header found.",
                "recommendation": "Implement a strict CSP without 'unsafe-inline' or 'unsafe-eval'.",
            }
        )
    elif "'unsafe-inline'" in csp or "'unsafe-eval'" in csp:
        findings.append(
            {
                "check": "0. CSP XSS Baseline",
                "status": "WARN",
                "detail": "CSP permits 'unsafe-inline' or 'unsafe-eval'.",
                "recommendation": "Replace 'unsafe-inline'/'unsafe-eval' with nonces or hashes.",
            }
        )
    else:
        findings.append(
            {
                "check": "0. CSP XSS Baseline",
                "status": "PASS",
                "detail": "CSP is present without 'unsafe-inline' or 'unsafe-eval'.",
                "recommendation": "None.",
            }
        )

    # --- PASSIVE 1. Forms: GET forms are risky; missing CSRF tokens --------
    forms = soup.find_all("form")
    get_forms = 0
    missing_csrf = 0
    for form in forms:
        method = (form.get("method") or "get").strip().lower()
        if method == "get":
            get_forms += 1
        hidden_names = [
            (inp.get("name") or "") for inp in form.find_all("input", attrs={"type": "hidden"})
        ]
        if not any(CSRF_TOKEN_RE.search(name) for name in hidden_names if name):
            missing_csrf += 1
    metrics["forms_count"] = len(forms)
    metrics["get_forms"] = get_forms
    metrics["forms_missing_csrf"] = missing_csrf
    if forms and (get_forms or missing_csrf):
        findings.append(
            {
                "check": "1. Forms & CSRF Tokens",
                "status": "WARN",
                "detail": (
                    f"{len(forms)} form(s): {get_forms} use method=GET, "
                    f"{missing_csrf} missing a CSRF token hidden field."
                ),
                "recommendation": (
                    "Use POST for state-changing forms and add a per-session CSRF token "
                    "(e.g. name='csrf_token') verified server-side."
                ),
            }
        )
    elif forms:
        findings.append(
            {
                "check": "1. Forms & CSRF Tokens",
                "status": "PASS",
                "detail": f"All {len(forms)} form(s) use POST and include a CSRF token.",
                "recommendation": "None.",
            }
        )
    else:
        findings.append(
            {
                "check": "1. Forms & CSRF Tokens",
                "status": "INFO",
                "detail": "No <form> elements found on page.",
                "recommendation": "None.",
            }
        )

    # --- PASSIVE 2. URL parameters reflected in page output ----------------
    parsed = urlparse(url)
    query_params = parse_qsl(parsed.query, keep_blank_values=True)
    reflected: list[str] = []
    for name, value in query_params:
        if len(value) >= 3 and value in body:
            reflected.append(f"{name}={value}")
    metrics["query_params"] = [k for k, _ in query_params]
    metrics["reflected_params"] = [p.split("=", 1)[0] for p in reflected]
    if reflected:
        findings.append(
            {
                "check": "2. URL Parameter Reflection",
                "status": "WARN",
                "detail": f"Query parameter value(s) reflected verbatim in output: {', '.join(reflected)}.",
                "recommendation": (
                    "Context-encode reflected values (HTML-escape) and never echo raw input; "
                    "verify with a true reflected-XSS test."
                ),
            }
        )
    else:
        findings.append(
            {
                "check": "2. URL Parameter Reflection",
                "status": "PASS",
                "detail": (
                    f"None of the {len(query_params)} query parameter value(s) appear verbatim in the page body."
                    if query_params
                    else "No query parameters in target URL to reflect."
                ),
                "recommendation": "None.",
            }
        )

    # Collect inline + external JS sources for checks 3-5 -------------------
    inline_scripts = [(s.string or s.get_text() or "") for s in soup.find_all("script") if not s.get("src")]
    script_srcs = [urljoin(url, s.get("src")) for s in soup.find_all("script", src=True)]
    external_js: list[tuple[str, str]] = []
    for src in script_srcs[:MAX_EXTERNAL_SCRIPTS]:
        js_timed = await http.get(src)
        if js_timed.response is not None and js_timed.response.status_code == 200:
            external_js.append((src, js_timed.response.text))
    metrics["external_scripts_scanned"] = len(external_js)
    metrics["external_scripts_total"] = len(script_srcs)
    js_corpus = [("inline", code) for code in inline_scripts] + external_js

    # --- PASSIVE 3. innerHTML / dangerous sinks in JS -----------------------
    sink_hits: list[str] = []
    for origin, code in js_corpus:
        for match in SINK_RE.finditer(code):
            sink_hits.append(f"{origin}: {match.group(0).strip()}")
    metrics["dangerous_sinks"] = len(sink_hits)
    if sink_hits:
        findings.append(
            {
                "check": "3. innerHTML & Dangerous Sinks",
                "status": "WARN",
                "detail": f"Found {len(sink_hits)} dangerous sink(s): {'; '.join(sink_hits[:6])}",
                "recommendation": (
                    "Avoid innerHTML/outerHTML/insertAdjacentHTML with untrusted data; "
                    "use textContent or DOMPurify sanitization."
                ),
            }
        )
    else:
        findings.append(
            {
                "check": "3. innerHTML & Dangerous Sinks",
                "status": "PASS",
                "detail": f"No innerHTML-family sinks found in {len(js_corpus)} script source(s).",
                "recommendation": "None.",
            }
        )

    # --- PASSIVE 4. Inline scripts using user-controlled data ----------------
    dom_xss_combos: list[str] = []
    sources_only: list[str] = []
    for idx, code in enumerate(inline_scripts, start=1):
        has_source = bool(SOURCE_RE.search(code))
        has_sink = bool(SINK_RE.search(code) or EVAL_RE.search(code))
        if has_source and has_sink:
            dom_xss_combos.append(f"inline script #{idx}")
        elif has_source:
            sources_only.append(f"inline script #{idx}")
    metrics["dom_xss_combos"] = dom_xss_combos
    if dom_xss_combos:
        findings.append(
            {
                "check": "4. User-Controlled Data in Inline Scripts",
                "status": "WARN",
                "detail": (
                    f"{len(dom_xss_combos)} inline script(s) reference both a user-controlled source "
                    f"(location.*, document.*, postMessage, storage) and a dangerous sink: {', '.join(dom_xss_combos)}."
                ),
                "recommendation": (
                    "Sanitize data from location/referrer/storage before use; prefer safe sinks "
                    "(textContent, setAttribute) and a strict CSP."
                ),
            }
        )
    elif sources_only:
        findings.append(
            {
                "check": "4. User-Controlled Data in Inline Scripts",
                "status": "INFO",
                "detail": f"{len(sources_only)} inline script(s) read user-controlled sources but show no dangerous sink: {', '.join(sources_only)}.",
                "recommendation": "Review each source read for proper encoding/validation.",
            }
        )
    else:
        findings.append(
            {
                "check": "4. User-Controlled Data in Inline Scripts",
                "status": "PASS",
                "detail": "No inline scripts combine user-controlled sources with dangerous sinks.",
                "recommendation": "None.",
            }
        )

    # --- PASSIVE 5. eval() / document.write() in source ----------------------
    eval_hits: list[str] = []
    for origin, code in js_corpus:
        for match in EVAL_RE.finditer(code):
            eval_hits.append(f"{origin}: {match.group(0).strip()}")
    metrics["eval_document_write"] = len(eval_hits)
    if eval_hits:
        findings.append(
            {
                "check": "5. eval() / document.write()",
                "status": "WARN" if not any("eval" in h.lower() for h in eval_hits) else "FAIL",
                "detail": f"Found {len(eval_hits)} dangerous call(s): {'; '.join(eval_hits[:6])}",
                "recommendation": (
                    "Remove eval()/new Function() entirely; replace document.write() with "
                    "DOM APIs (createElement/appendChild) or template rendering."
                ),
            }
        )
    else:
        findings.append(
            {
                "check": "5. eval() / document.write()",
                "status": "PASS",
                "detail": f"No eval()/new Function()/document.write() found in {len(js_corpus)} script source(s).",
                "recommendation": "None.",
            }
        )

    # --- Kept hygiene metrics: cookies & inline handler inventory ------------
    # (active checks run before scoring so results feed the same table/report)
    if getattr(config, "active", False):
        try:
            active_findings, active_metrics = await _run_active_tests(http, url, soup)
            findings.extend(active_findings)
            metrics.update(active_metrics)
        except Exception as exc:
            logger.exception("Active tests failed")
            findings.append(
                {
                    "check": "ACTIVE Tests",
                    "status": "FAIL",
                    "detail": f"Active tests aborted: {exc}",
                    "recommendation": "Check that payloads.json exists and is valid JSON; re-run with -v for details.",
                }
            )
    else:
        findings.append(
            {
                "check": "ACTIVE Tests (Reflected XSS / HTML inj / SQLi)",
                "status": "INFO",
                "detail": "Skipped — re-run with --active to send test payloads to the target.",
                "recommendation": "Pass --active only against targets you are authorized to test.",
            }
        )

    set_cookies = resp.headers.get_list("set-cookie")
    metrics["cookies_count"] = len(set_cookies)
    if set_cookies:
        missing_httponly = sum(1 for c in set_cookies if "httponly" not in c.lower())
        if missing_httponly > 0:
            findings.append(
                {
                    "check": "Cookie Security Flags",
                    "status": "WARN",
                    "detail": f"{missing_httponly}/{len(set_cookies)} cookies missing HttpOnly flag.",
                    "recommendation": "Set HttpOnly on session and sensitive cookies.",
                }
            )

    inline_handlers = 0
    js_uris = 0
    for tag in soup.find_all(True):
        for attr, val in tag.attrs.items():
            if attr.lower().startswith("on"):
                inline_handlers += 1
            if isinstance(val, str) and val.strip().lower().startswith("javascript:"):
                js_uris += 1
    metrics["inline_event_handlers"] = inline_handlers
    metrics["javascript_uris"] = js_uris
    metrics["inputs_count"] = len(soup.find_all(["input", "textarea", "select"]))

    score = _calculate_score(findings)
    status = "PASS" if score >= 80 else ("WARN" if score >= 50 else "FAIL")
    return {
        "module": "XSS & Injection Scanner",
        "score": score,
        "status": status,
        "findings": findings,
        "metrics": metrics,
    }


async def _run_active_tests(
    http: HttpClient,
    url: str,
    soup: BeautifulSoup,
) -> tuple[list[dict[str, str]], dict[str, Any]]:
    """ACTIVE tests — detect-only. Benign marker payloads from payloads.json.

    This function NEVER exploits anything: it sends a small number of inert
    marker strings (and classic error-triggering tokens like a single quote),
    observes reflections / headers / error signatures, and reports. It does
    not chain, escalate, extract data, or modify server state.
    """
    findings: list[dict[str, str]] = []
    metrics: dict[str, Any] = {"payloads_sent": 0}
    payloads = _load_payloads()
    parsed = urlparse(url)
    params = parse_qsl(parsed.query, keep_blank_values=True)[:MAX_ACTIVE_PARAMS]

    marker = secrets.token_hex(4)
    xss_payloads = [_fill(t, marker) for t in payloads.get("reflected_xss", [])]
    html_payloads = [_fill(t, marker) for t in payloads.get("html_injection", [])]
    sqli_payloads = payloads.get("sqli_error_markers", ["'"])
    crlf_payloads = [_fill(t, marker) for t in payloads.get("crlf_injection", [])]
    open_redirect_markers = payloads.get("open_redirect", [])
    open_redirect_marker = open_redirect_markers[0] if open_redirect_markers else OPEN_REDIRECT_MARKER
    cmd_payloads = payloads.get("command_injection", ["; id"])
    base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"

    def build_url_for(index: int, payload: str) -> str:
        replaced = [
            (k, payload if i == index else v)
            for i, (k, v) in enumerate(params)
        ]
        return base + "?" + urlencode(replaced)

    xss_reflected: list[str] = []
    xss_encoded: list[str] = []
    html_reflected: list[str] = []
    sqli_hits: list[tuple[str, str]] = []  # (param, signature)
    crlf_hits: list[str] = []
    crlf_inconclusive: list[str] = []
    open_redirects: list[str] = []

    for idx, (name, _value) in enumerate(params):
        # Check 4 — CRLF injection marker in headers
        for template in crlf_payloads:
            crlf_resp = await http.get(build_url_for(idx, template))
            metrics["payloads_sent"] += 1
            if crlf_resp.response is not None:
                hop_responses = [crlf_resp.response, *crlf_resp.response.history]
                if any(
                    marker in (r.headers.get("x-siteprobe-crlf") or "")
                    for r in hop_responses
                ):
                    crlf_hits.append(name)
            elif crlf_resp.error:
                crlf_inconclusive.append(name)
        # Check 5 — Open redirect marker (do NOT follow the redirect)
        redirect_resp = await http.get(
            build_url_for(idx, open_redirect_marker),
            follow_redirects=False,
        )
        metrics["payloads_sent"] += 1
        if redirect_resp.response is not None:
            location = redirect_resp.response.headers.get("location", "")
            if (
                redirect_resp.response.status_code in (301, 302, 303, 307, 308)
                and location.startswith(open_redirect_marker)
            ):
                open_redirects.append(name)
        # Check 1 — Reflected XSS marker
        for payload in xss_payloads:
            xss_url = build_url_for(idx, payload)
            xss_resp = await http.get(xss_url)
            metrics["payloads_sent"] += 1
            if xss_resp.response is not None:
                body = xss_resp.response.text
                if payload in body:
                    xss_reflected.append(name)
                elif marker in body:
                    xss_encoded.append(name)

        # Check 2 — HTML injection marker
        for payload in html_payloads:
            html_url = build_url_for(idx, payload)
            html_resp = await http.get(html_url)
            metrics["payloads_sent"] += 1
            if html_resp.response is not None and payload in html_resp.response.text:
                html_reflected.append(name)

        # Check 3 — SQL injection error-based markers
        for payload in sqli_payloads:
            sqli_url = build_url_for(idx, payload)
            sqli_resp = await http.get(sqli_url)
            metrics["payloads_sent"] += 1
            if sqli_resp.response is not None:
                match = SQLI_ERROR_RE.search(sqli_resp.response.text)
                if match and (name, match.group(0)) not in sqli_hits:
                    sqli_hits.append((name, match.group(0)))

    if not params:
        for check in (
            "A1. Reflected XSS",
            "A2. HTML Injection",
            "A3. SQL Injection Markers",
            "A4. CRLF Injection (Headers)",
            "A5. Open Redirect",
        ):
            findings.append(
                {
                    "check": check,
                    "status": "INFO",
                    "detail": "No query parameters in target URL to inject into.",
                    "recommendation": "Supply a URL with query parameters to exercise this check.",
                }
            )

    # Report check 1 — Reflected XSS (High)
    if not params:
        pass
    elif xss_reflected:
        for param in xss_reflected:
            _add_vuln(
                findings,
                check="A1. Reflected XSS",
                status="FAIL",
                detail=f"Payload reflected UNESCAPED in parameter '{param}'.",
                recommendation="Context-encode all reflected output; add a strict CSP.",
                url=url,
                parameter=param,
                vuln_type="Reflected XSS",
                severity="High",
                fix="HTML-encode reflected values (or use a templating engine with autoescaping); add a strict CSP.",
            )
    elif xss_encoded:
        findings.append(
            {
                "check": "A1. Reflected XSS",
                "status": "PASS",
                "detail": f"Payload reflected but HTML-encoded in: {', '.join(xss_encoded)}.",
                "recommendation": "Verify encoding is applied consistently across all contexts.",
            }
        )
    else:
        findings.append(
            {
                "check": "A1. Reflected XSS",
                "status": "PASS",
                "detail": f"Marker payload not reflected in {len(params)} tested parameter(s).",
                "recommendation": "None.",
            }
        )

    # Report check 2 — HTML injection (Medium)
    if not params:
        pass
    elif html_reflected:
        for param in html_reflected:
            _add_vuln(
                findings,
                check="A2. HTML Injection",
                status="FAIL",
                detail=f"Raw HTML marker reflected unescaped in parameter '{param}'.",
                recommendation="HTML-escape user-supplied values before output.",
                url=url,
                parameter=param,
                vuln_type="HTML Injection",
                severity="Medium",
                fix="HTML-escape all user-supplied output; never interpolate raw input into markup.",
            )
    else:
        findings.append(
            {
                "check": "A2. HTML Injection",
                "status": "PASS",
                "detail": f"HTML marker not reflected raw in {len(params)} tested parameter(s).",
                "recommendation": "None.",
            }
        )

    # Report check 3 — SQL injection error-based markers (High)
    if not params:
        pass
    elif sqli_hits:
        for param, signature in sqli_hits:
            _add_vuln(
                findings,
                check="A3. SQL Injection Markers",
                status="FAIL",
                detail=f"Database error signature '{signature}' via parameter '{param}'.",
                recommendation="Use parameterized queries/prepared statements; suppress DB errors.",
                url=url,
                parameter=param,
                vuln_type="SQL Injection (error-based marker)",
                severity="High",
                fix="Use parameterized queries/prepared statements; never build SQL from string concatenation; suppress DB errors in production.",
            )
    else:
        findings.append(
            {
                "check": "A3. SQL Injection Markers",
                "status": "PASS",
                "detail": f"No database error signatures triggered in {len(params)} tested parameter(s).",
                "recommendation": "None.",
            }
        )

    # Check 6 — Command injection patterns in forms (Critical)
    cmd_hits: list[tuple[str, str, str]] = []  # (field, form_action, payload)
    cmd_forms_tested = 0
    text_types = {"text", "search", "url", "tel", "email", "number"}
    for form in soup.find_all("form")[:MAX_ACTIVE_FORMS]:
        method = (form.get("method") or "get").strip().lower()
        if method not in ("get", "post"):
            continue
        action = urljoin(url, form.get("action") or "")
        hidden_data = {
            inp.get("name"): inp.get("value", "")
            for inp in form.find_all("input", attrs={"type": "hidden"})
            if inp.get("name")
        }
        text_fields = []
        for el in form.find_all(["input", "textarea"]):
            el_type = (el.get("type") or "text").strip().lower()
            if (el.name == "textarea" or el_type in text_types) and el.get("name"):
                text_fields.append(el.get("name"))
        text_fields = text_fields[:MAX_ACTIVE_FIELDS_PER_FORM]
        if not text_fields:
            continue
        cmd_forms_tested += 1
        for fname in text_fields:
            for payload in cmd_payloads:
                data = {**hidden_data, fname: payload}
                if method == "post":
                    cmd_resp = await http.post(action, data=data)
                else:
                    cmd_resp = await http.get(action, params=data)
                metrics["payloads_sent"] += 1
                if cmd_resp.response is not None:
                    body = cmd_resp.response.text
                    if CMD_OUTPUT_RE.search(body) or CMD_ERROR_RE.search(body):
                        hit = (fname, action, payload.strip())
                        if hit not in cmd_hits:
                            cmd_hits.append(hit)

    # Report check 4 — CRLF injection (Medium)
    if not params:
        pass
    elif crlf_hits:
        for param in crlf_hits:
            _add_vuln(
                findings,
                check="A4. CRLF Injection (Headers)",
                status="FAIL",
                detail=f"Injected 'X-SiteProbe-Crlf' header observed via parameter '{param}'.",
                recommendation="Strip/encode CR and LF before placing user input in headers.",
                url=url,
                parameter=param,
                vuln_type="CRLF Injection (HTTP Header Injection)",
                severity="Medium",
                fix="Strip or percent-encode CR/LF (\\r, \\n) from any user input written to response headers; validate header values.",
            )
    elif crlf_inconclusive:
        for param in crlf_inconclusive:
            _add_vuln(
                findings,
                check="A4. CRLF Injection (Headers)",
                status="WARN",
                detail=f"Response rejected by the client parser for '{param}' (inconclusive).",
                recommendation="Manually verify header injection behavior.",
                url=url,
                parameter=param,
                vuln_type="CRLF Injection (unverified)",
                severity="Low",
                fix="Manually verify with curl/Burp; if confirmed, strip or encode CR/LF in header values.",
            )
    else:
        findings.append(
            {
                "check": "A4. CRLF Injection (Headers)",
                "status": "PASS",
                "detail": f"No injected headers observed in {len(params)} tested parameter(s).",
                "recommendation": "None.",
            }
        )

    # Report check 5 — Open redirect (Medium)
    if not params:
        pass
    elif open_redirects:
        for param in open_redirects:
            _add_vuln(
                findings,
                check="A5. Open Redirect",
                status="FAIL",
                detail=f"Parameter '{param}' redirects to the attacker-controlled marker URL.",
                recommendation="Allow-list redirect destinations.",
                url=url,
                parameter=param,
                vuln_type="Open Redirect",
                severity="Medium",
                fix="Allow-list redirect destinations (or use relative paths only); never 302 to raw user input.",
            )
    else:
        findings.append(
            {
                "check": "A5. Open Redirect",
                "status": "PASS",
                "detail": f"No parameter in {len(params)} tested caused a redirect to the marker domain.",
                "recommendation": "None.",
            }
        )

    # Report check 6 — Command injection in forms
    if cmd_hits:
        seen_fields: set[tuple[str, str]] = set()
        for fname, action, payload in cmd_hits:
            if (action, fname) in seen_fields:
                continue
            seen_fields.add((action, fname))
            _add_vuln(
                findings,
                check="A6. Command Injection (Forms)",
                status="FAIL",
                detail=f"Possible command execution via field '{fname}' (e.g. payload '{payload}').",
                recommendation="Never pass user input to a shell.",
                url=action,
                parameter=fname,
                vuln_type="Command Injection",
                severity="Critical",
                fix="Never pass user input to a shell; use safe APIs/argument arrays; strict input validation allow-lists.",
            )
    elif cmd_forms_tested:
        findings.append(
            {
                "check": "A6. Command Injection (Forms)",
                "status": "PASS",
                "detail": f"No command-output or shell-error signatures in {cmd_forms_tested} tested form(s).",
                "recommendation": "None.",
            }
        )
    else:
        findings.append(
            {
                "check": "A6. Command Injection (Forms)",
                "status": "INFO",
                "detail": "No injectable (text-like) form fields found.",
                "recommendation": "None.",
            }
        )

    metrics["active_params_tested"] = [name for name, _ in params]
    metrics["active_forms_tested"] = cmd_forms_tested
    return findings, metrics



def _calculate_score(findings: list[dict[str, str]]) -> int:
    scored = [f for f in findings if f["status"] != "INFO"]
    if not scored:
        return 100
    points = 0.0
    for f in scored:
        if f["status"] == "PASS":
            points += 1.0
        elif f["status"] == "WARN":
            points += 0.5
    return round((points / len(scored)) * 100)
