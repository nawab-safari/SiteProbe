"""Offline unit tests for SiteProbe's pure helpers.

These cover the classes of bugs that were found during deep testing:
robots.txt group semantics, date parsing, HTML-document sniffing,
URL normalization, masking, and scoring semantics.
"""

from datetime import UTC, datetime

import pytest

from config import AuditConfig, normalize_url
from modules import content_quality, crawler, seo, sensitive_files, xss
from modules.ceo_report import _grade, _severity_rank
from utils.colors import esc


# --- URL normalization ------------------------------------------------------

def test_normalize_url_adds_https_by_default():
    assert normalize_url("example.com") == "https://example.com"


def test_normalize_url_rejects_whitespace():
    with pytest.raises(ValueError):
        normalize_url("exa mple.com")


def test_normalize_url_rejects_empty():
    with pytest.raises(ValueError):
        normalize_url("")


def test_normalize_url_rejects_non_http_scheme():
    with pytest.raises(ValueError):
        normalize_url("ftp://example.com/")


def test_display_url_masks_userinfo():
    cfg = AuditConfig(target_url="https://user:secret@example.com/path")
    assert "secret" not in cfg.display_url
    assert "user" not in cfg.display_url
    assert cfg.display_url == "https://***@example.com/path"


# --- Escaping ----------------------------------------------------------------

def test_esc_neutralizes_rich_markup():
    assert "[" not in esc("[/] hostile") or "\\[" in esc("[/] hostile")
    assert esc("plain") == "plain"


# --- robots.txt parsing -------------------------------------------------------

def test_seo_robots_disallow_other_bot_not_googlebot():
    assert seo._robots_blocks_googlebot("User-agent: Bingbot\nDisallow: /\n") is False


def test_seo_robots_disallow_googlebot():
    assert seo._robots_blocks_googlebot("User-agent: Googlebot\nDisallow: /\n") is True


def test_seo_robots_star_group_blocks():
    assert seo._robots_blocks_googlebot("User-agent: *\nDisallow: /\n") is True


def test_seo_robots_consecutive_agents_one_group():
    txt = "User-agent: Bingbot\nUser-agent: Googlebot\nDisallow: /\n"
    assert seo._robots_blocks_googlebot(txt) is True


def test_crawler_robots_group_semantics():
    txt = "User-agent: Bingbot\nDisallow: /private\n\nUser-agent: *\nDisallow: /secret\n"
    rules = crawler._parse_robots(txt)
    assert ("/secret", False) in rules
    assert ("/private", False) not in rules  # Bingbot-only group must not leak


def test_crawler_robots_orphan_rules_ignored():
    txt = "Disallow: /orphan\nUser-agent: *\nDisallow: /real\n"
    rules = crawler._parse_robots(txt)
    assert ("/orphan", False) not in rules
    assert ("/real", False) in rules


def test_crawler_robots_longest_match_wins():
    rules = [("/a/", False), ("/a/b", True)]
    assert crawler._robots_allows("http://x/a/", rules) is False
    assert crawler._robots_allows("http://x/a/b", rules) is True


def test_crawler_robots_allow_overrides_shorter_disallow():
    rules = [("/a/", False), ("/a/b/", True)]
    assert crawler._robots_allows("http://x/a/b/", rules) is True


# --- Date parsing -------------------------------------------------------------

def test_parse_date_rfc1123_last_modified():
    parsed = content_quality._parse_date("Wed, 21 Oct 2015 07:28:00 GMT")
    assert parsed is not None
    assert (parsed.year, parsed.month, parsed.day) == (2015, 10, 21)


def test_parse_date_iso_with_z():
    parsed = content_quality._parse_date("2026-12-06T10:00:00Z")
    assert parsed is not None
    assert parsed.tzinfo is not None


def test_parse_date_garbage_returns_none():
    assert content_quality._parse_date("not a date") is None


# --- Sensitive-file heuristics -------------------------------------------------

def test_looks_real_rejects_html_document():
    html_body = "<!DOCTYPE html><html><head><title>404</title></head><body>not found</body></html>"
    assert sensitive_files._looks_real("/db.sql", html_body, "text/html") is False


def test_looks_real_accepts_plain_env_file():
    assert sensitive_files._looks_real("/.env", "DB_PASSWORD=secret\nAPP_KEY=x\n", "text/plain") is True


def test_looks_real_empty_body_rejected():
    assert sensitive_files._looks_real("/.git/HEAD", "", "text/plain") is False


# --- XSS helpers -----------------------------------------------------------------

def test_mask_userinfo_hides_credentials():
    assert "secret" not in xss._mask_userinfo("https://u:secret@example.com/x")
    assert xss._mask_userinfo("https://example.com/x") == "https://example.com/x"


# --- Scoring & grading ----------------------------------------------------------

def test_severity_rank_default_medium():
    assert _severity_rank({}) == 2
    assert _severity_rank({"severity": "CRITICAL"}) == 0


@pytest.mark.parametrize(
    "score,expected",
    [(100, "A+"), (90, "A"), (80, "B"), (65, "C"), (50, "D"), (10, "F")],
)
def test_grade_bands(score, expected):
    assert _grade(score) == expected
