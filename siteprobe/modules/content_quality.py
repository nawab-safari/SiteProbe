"""Content quality & freshness module — thin content, readability, freshness signals."""

import logging
import re
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any

from bs4 import BeautifulSoup
from config import AuditConfig
from utils.http import HttpClient

MIN_WORDS = 300
THIN_PARAGRAPH_WORDS = 40

# Sentence-ending punctuation
SENTENCE_SPLIT = re.compile(r"[.!?]+(?:\s|$)")
WORD_RE = re.compile(r"[A-Za-z0-9]+(?:['’\-][A-Za-z0-9]+)*")


def _readability_score(text: str) -> float | None:
    """Flesch-Kincaid grade level estimate."""
    words = WORD_RE.findall(text)
    if not words:
        return None
    sentences = max(len(SENTENCE_SPLIT.split(text)) , 1)
    syllables = sum(_count_syllables(w) for w in words)
    wpi = len(words) / sentences
    spw = syllables / len(words)
    if wpi > 40:
        # FK is meaningless on pathological input (e.g. one giant sentence / machine text)
        return None
    return 0.39 * wpi + 11.8 * spw - 15.59


def _count_syllables(word: str) -> int:
    word = word.lower()
    groups = re.findall(r"[aeiouy]+", word)
    count = len(groups)
    if word.endswith("e") and count > 1:
        count -= 1
    return max(1, count)


def _parse_date(value: str) -> datetime | None:
    value = value.strip()
    for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S"):
        try:
            parsed = datetime.strptime(value.replace("Z", "+0000") if fmt.endswith("%z") else value, fmt)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=UTC)
            return parsed
        except ValueError:
            continue
    try:
        parsed = datetime.fromisoformat(value)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed
    except ValueError:
        pass
    try:
        parsed = parsedate_to_datetime(value)  # HTTP Last-Modified (RFC 1123)
        if parsed is None:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed
    except (TypeError, ValueError):
        return None


async def run(
    config: AuditConfig,
    http: HttpClient,
    logger: logging.Logger,
) -> dict[str, Any]:
    """Audit content depth, readability, and freshness."""
    url = config.target_url
    findings: list[dict[str, str]] = []
    metrics: dict[str, Any] = {}

    timed = await http.get(url)
    if timed.response is None:
        logger.error("Content quality check failed for %s: %s", url, timed.error)
        return {
            "module": "Content Quality & Freshness",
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

    soup = BeautifulSoup(timed.response.text, "lxml")
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()
    text = soup.get_text(" ", strip=True)
    word_count = len(WORD_RE.findall(text))
    metrics["word_count"] = word_count

    # 1. Thin content
    if word_count >= MIN_WORDS:
        findings.append({"check": "1. Content Depth", "status": "PASS",
                         "detail": f"{word_count} words — above the {MIN_WORDS}-word threshold.",
                         "recommendation": "None."})
    elif word_count >= 100:
        findings.append({"check": "1. Content Depth", "status": "WARN",
                         "detail": f"Only {word_count} words — consider expanding (aim for {MIN_WORDS}+).",
                         "recommendation": "Expand the page with original, useful content or merge with related pages."})
    else:
        findings.append({"check": "1. Content Depth", "status": "FAIL",
                         "detail": f"Thin content — only {word_count} words.",
                         "recommendation": "Add substantive original content; thin pages often underperform in search."})

    # 2. Readability (Flesch-Kincaid grade level)
    grade = _readability_score(text)
    metrics["flesch_kincaid_grade"] = round(grade, 1) if grade is not None else None
    if grade is None:
        findings.append({"check": "2. Readability", "status": "INFO",
                         "detail": "Not enough text (or sentences too long) to estimate readability.",
                         "recommendation": "None."})
    elif grade <= 10:
        findings.append({"check": "2. Readability", "status": "PASS",
                         "detail": f"Flesch-Kincaid grade level ≈ {grade:.1f} — generally accessible.",
                         "recommendation": "None."})
    elif grade <= 13:
        findings.append({"check": "2. Readability", "status": "WARN",
                         "detail": f"Flesch-Kincaid grade level ≈ {grade:.1f} — dense for general audiences.",
                         "recommendation": "Shorten sentences and prefer simpler words."})
    else:
        findings.append({"check": "2. Readability", "status": "FAIL",
                         "detail": f"Flesch-Kincaid grade level ≈ {grade:.1f} — very dense.",
                         "recommendation": "Rewrite for clarity; aim for grade level ≤ 10 for web audiences."})

    # 3. Freshness signals (dateModified / article:modified_time / Last-Modified)
    modified_candidates: list[str] = []
    if soup.find("meta", attrs={"property": "article:modified_time"}):
        modified_candidates.append(soup.find("meta", attrs={"property": "article:modified_time"}).get("content", ""))
    if soup.find("meta", attrs={"name": "last-modified"}):
        modified_candidates.append(soup.find("meta", attrs={"name": "last-modified"}).get("content", ""))
    for el in soup.find_all(attrs={"itemprop": "dateModified"}):
        modified_candidates.append(el.get("datetime") or el.get_text(strip=True))
    ld_dates = re.findall(r'"dateModified"\s*:\s*"([^"]+)"', timed.response.text)
    modified_candidates.extend(ld_dates)
    header_last_modified = timed.response.headers.get("Last-Modified", "")
    if header_last_modified:
        modified_candidates.append(header_last_modified)

    parsed_dates = [d for d in (_parse_date(c) for c in modified_candidates if c) if d]
    latest = max(parsed_dates) if parsed_dates else None
    metrics["last_modified"] = latest.isoformat() if latest else None
    if latest:
        age_days = (datetime.now(UTC) - latest).days
        if age_days <= 365:
            findings.append({"check": "3. Content Freshness", "status": "PASS",
                             "detail": f"Last modified {age_days} day(s) ago ({latest.date().isoformat()}).",
                             "recommendation": "None."})
        elif age_days <= 730:
            findings.append({"check": "3. Content Freshness", "status": "WARN",
                             "detail": f"Content last modified {age_days} day(s) ago — may be stale.",
                             "recommendation": "Review and refresh dated material; update dateModified."})
        else:
            findings.append({"check": "3. Content Freshness", "status": "FAIL",
                             "detail": f"Content is {age_days} day(s) old — likely stale.",
                             "recommendation": "Refresh the content or consolidate it."})
    else:
        findings.append({"check": "3. Content Freshness", "status": "WARN",
                         "detail": "No modification-date signal found (meta/JSON-LD/Last-Modified).",
                         "recommendation": "Add article:modified_time or JSON-LD dateModified for freshness."})

    # 4. Paragraph length / wall of text
    paragraphs = [p.get_text(" ", strip=True) for p in soup.find_all("p")]
    long_paragraphs = sum(1 for p in paragraphs if len(WORD_RE.findall(p)) > THIN_PARAGRAPH_WORDS * 6)
    metrics["paragraphs"] = len(paragraphs)
    metrics["wall_of_text_paragraphs"] = long_paragraphs
    if long_paragraphs:
        findings.append({"check": "4. Paragraph Length", "status": "WARN",
                         "detail": f"{long_paragraphs} paragraph(s) are very long — hurts scannability.",
                         "recommendation": "Break long paragraphs; use headings, lists, and short paragraphs."})
    else:
        findings.append({"check": "4. Paragraph Length", "status": "PASS",
                         "detail": f"Paragraph lengths are reasonable ({len(paragraphs)} paragraph(s)).",
                         "recommendation": "None."})

    # 5. Lorem ipsum / placeholder text
    if re.search(r"lorem\s+ipsum|dolor\s+sit\s+amet", text, re.IGNORECASE):
        findings.append({"check": "5. Placeholder Text", "status": "FAIL",
                         "detail": "Lorem ipsum placeholder text detected.",
                         "recommendation": "Replace placeholder copy with real content before launch."})
    else:
        findings.append({"check": "5. Placeholder Text", "status": "PASS",
                         "detail": "No placeholder (lorem ipsum) text found.",
                         "recommendation": "None."})

    # 6. Title & headings match content language (simple sanity: non-empty title)
    title = (soup.title.string.strip() if soup.title and soup.title.string else "")
    metrics["title"] = title
    if title and word_count > 0:
        title_words = WORD_RE.findall(title.lower())
        body_words = set(WORD_RE.findall(text.lower()))
        overlap = sum(1 for w in title_words if w in body_words)
        if title_words and overlap / len(title_words) >= 0.5:
            findings.append({"check": "6. Title–Body Alignment", "status": "PASS",
                             "detail": f"Title terms appear in the body ({overlap}/{len(title_words)} matched).",
                             "recommendation": "None."})
        else:
            findings.append({"check": "6. Title–Body Alignment", "status": "WARN",
                             "detail": "Title wording barely appears in the body — topic mismatch?",
                             "recommendation": "Align the title with the page's actual content."})
    else:
        findings.append({"check": "6. Title–Body Alignment", "status": "WARN",
                         "detail": "Missing title or empty body.",
                         "recommendation": "Add a descriptive <title>."})

    # 7. Media presence (images/video enrich content)
    media = len(soup.find_all("img")) + len(soup.find_all(["video", "audio", "iframe"]))
    metrics["media_count"] = media
    if word_count >= MIN_WORDS and media == 0 and len(paragraphs) > 3:
        findings.append({"check": "7. Media Richness", "status": "WARN",
                         "detail": "Text-only page — no images/video/audio found.",
                         "recommendation": "Add relevant images, diagrams, or embeds to improve engagement."})
    elif media == 0:
        findings.append({"check": "7. Media Richness", "status": "INFO",
                         "detail": "No media elements found (thin page — not penalized).",
                         "recommendation": "Add relevant images/diagrams if the page is long-form."})
    else:
        findings.append({"check": "7. Media Richness", "status": "PASS",
                         "detail": f"Page includes {media} media element(s).",
                         "recommendation": "None."})

    score = _calculate_score(findings)
    status = "PASS" if score >= 80 else ("WARN" if score >= 50 else "FAIL")
    return {
        "module": "Content Quality & Freshness",
        "score": score,
        "status": status,
        "findings": findings,
        "metrics": metrics,
    }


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
