"""Offline unit tests for the newer SiteProbe modules (pure helpers only)."""

from datetime import datetime

from modules import (
    cookies,
    csp,
    html_quality,
    i18n,
    js_cve,
    rdap,
    securitytxt,
    sri,
    transport,
)

# --- CSP parsing --------------------------------------------------------------

def test_parse_csp_splits_directives():
    parsed = csp._parse_csp("default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.example.com")
    assert parsed["default-src"] == ["'self'"]
    assert parsed["script-src"] == ["'self'", "'unsafe-inline'", "https://cdn.example.com"]


def test_parse_csp_tolerates_junk():
    parsed = csp._parse_csp(";; ;default-src 'none';;")
    assert parsed["default-src"] == ["'none'"]


# --- JS CVEs ------------------------------------------------------------------

def test_js_cve_detects_versioned_cdn_url():
    issues = js_cve.scan_text("https://cdnjs.cloudflare.com/ajax/libs/jquery/3.4.1/jquery.min.js")
    assert [i["library"] for i in issues] == ["jQuery"]
    assert issues[0]["version"] == "3.4.1"


def test_js_cve_detects_inline_banner():
    issues = js_cve.scan_text("// jQuery v2.2.4 embedded")
    assert issues and issues[0]["library"] == "jQuery"


def test_js_cve_clean_url_has_no_issues():
    assert js_cve.scan_text("https://example.com/assets/site.js") == []


def test_js_cve_fixed_version_not_flagged():
    assert js_cve.scan_text("https://code.jquery.com/jquery-3.7.1.min.js") == []


def test_js_cve_jqueryui_not_misread_as_jquery_core():
    issues = js_cve.scan_text("https://cdnjs.cloudflare.com/ajax/libs/jqueryui/1.12.1/jquery-ui.min.js")
    libs = {i["library"] for i in issues}
    assert "jQuery UI" in libs
    assert "jQuery" not in libs


# --- Cookies ------------------------------------------------------------------

def test_parse_set_cookie_full_attributes():
    parsed = cookies._parse_set_cookie("session=abc; Path=/; HttpOnly; Secure; SameSite=Lax; Domain=.example.com")
    assert parsed["name"] == "session"
    assert parsed["path"] == "/"
    assert "httponly" in parsed
    assert "secure" in parsed
    assert cookies._same_site(parsed) == "lax"


def test_parse_set_cookie_bare_name():
    parsed = cookies._parse_set_cookie("flag")
    assert parsed["name"] == "flag"
    assert parsed["value"] == ""


# --- security.txt ---------------------------------------------------------------

def test_securitytxt_expires_z_format():
    dt = securitytxt._parse_expires("2099-01-01T00:00:00Z")
    assert dt is not None and dt.tzinfo is not None


def test_securitytxt_expires_offset_format():
    dt = securitytxt._parse_expires("2099-06-30T10:00:00+02:00")
    assert dt is not None


def test_securitytxt_expires_garbage():
    assert securitytxt._parse_expires("not-a-date") is None


def test_parse_security_txt_fields():
    fields, noise = securitytxt._parse_security_txt(
        "# comment\nContact: mailto:sec@example.com\nExpires: 2099-01-01T00:00:00Z\n"
    )
    assert ("contact", "mailto:sec@example.com") in fields
    assert ("expires", "2099-01-01T00:00:00Z") in fields
    assert noise == []


# --- RDAP ----------------------------------------------------------------------

def test_rdap_parse_registration_event():
    payload = {
        "entities": [
            {
                "roles": ["registrar"],
                "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar LLC"]]],
            }
        ],
        "events": [
            {"eventAction": "registration", "eventDate": "2020-05-01T00:00:00Z"},
            {"eventAction": "expiration", "eventDate": "2030-05-01T00:00:00Z"},
        ],
        "status": ["clientTransferProhibited"],
        "nameservers": [{"ldhName": "ns1.example.com"}, {"ldhName": "ns2.example.com"}],
        "secureDNS": {"delegationSigned": True},
    }
    facts = rdap._parse_rdap(payload)
    assert facts["registrar"] == "Example Registrar LLC"
    assert isinstance(facts["registration_date"], datetime)
    assert facts["dnssec"] is True
    assert facts["nameservers"] == 2


def test_rdap_parse_tolerates_missing_sections():
    facts = rdap._parse_rdap({})
    assert facts["registrar"] == "unknown"
    assert facts["dnssec"] is False
    assert facts["status"] == []


# --- i18n -----------------------------------------------------------------------

def test_normalize_url_strips_trailing_slash_and_fragment():
    assert i18n._normalize_url("https://example.com/fr/") == "https://example.com/fr"


# --- SRI / transport helpers ------------------------------------------------------

def test_sri_third_party_detection():
    assert sri._is_third_party("https://cdn.example.com/x.js", "example.com") is True
    assert sri._is_third_party("https://example.com/x.js", "example.com") is False


def test_sri_algorithm_strength():
    assert sri._algorithm_strength("sha512-abc sha384-def") == "sha512"
    assert sri._algorithm_strength("sha256-abc") == "sha256"


def test_server_version_disclosure():
    assert transport._server_version_disclosure("Apache/2.4.41 (Ubuntu)") is True
    assert transport._server_version_disclosure("cloudflare") is False


# --- HTML quality -----------------------------------------------------------------

def test_find_duplicate_ids():
    from bs4 import BeautifulSoup

    soup = BeautifulSoup('<div id="a"></div><p id="a"></p><span id="b"></span>', "lxml")
    assert html_quality.find_duplicate_ids(soup) == ["a"]
