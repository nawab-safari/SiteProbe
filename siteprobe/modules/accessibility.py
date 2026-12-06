"""Accessibility (WCAG 2.1 quick audit) module."""

import logging
from typing import Any

from bs4 import BeautifulSoup
from config import AuditConfig
from utils.http import HttpClient

COMMON_ARIA_ROLES = {
    "alert", "alertdialog", "application", "article", "banner", "button", "cell",
    "checkbox", "columnheader", "combobox", "complementary", "contentinfo", "dialog",
    "document", "feed", "form", "grid", "gridcell", "group", "heading", "img", "link",
    "list", "listitem", "main", "navigation", "none", "note", "option", "presentation",
    "progressbar", "radio", "radiogroup", "region", "row", "rowgroup", "rowheader",
    "scrollbar", "search", "searchbox", "separator", "slider", "spinbutton", "status",
    "switch", "tab", "table", "tablist", "tabpanel", "textbox", "timer", "tooltip",
    "tree", "treegrid", "treeitem", "menu", "menuitem", "menubar", "directory",
    "figure", "listbox", "log", "marquee", "meter", "math", "definition",
    # ARIA 1.2 additions commonly seen in the wild
    "generic", "mark", "suggestion", "comment", "time", "code", "blockquote",
    "paragraph", "term", "deletion", "insertion", "subscript", "superscript",
}


def _hex_to_rgb(value: str) -> tuple[int, int, int] | None:
    value = value.strip().lstrip("#")
    if len(value) == 3:
        value = "".join(c * 2 for c in value)
    if len(value) != 6:
        return None
    try:
        return int(value[0:2], 16), int(value[2:4], 16), int(value[4:6], 16)
    except ValueError:
        return None


def _rel_luminance(rgb: tuple[int, int, int]) -> float:
    def channel(c: int) -> float:
        c_srgb = c / 255.0
        return c_srgb / 12.92 if c_srgb <= 0.03928 else ((c_srgb + 0.055) / 1.055) ** 2.4

    r, g, b = (channel(c) for c in rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def _contrast_ratio(fg: tuple[int, int, int], bg: tuple[int, int, int]) -> float:
    l1, l2 = _rel_luminance(fg), _rel_luminance(bg)
    lighter, darker = max(l1, l2), min(l1, l2)
    return (lighter + 0.05) / (darker + 0.05)


def _css_color(style: str, prop: str) -> tuple[int, int, int] | None:
    for part in style.lower().split(";"):
        if ":" not in part:
            continue
        key, value = (p.strip() for p in part.split(":", 1))
        if key == prop:
            if value.startswith("#"):
                return _hex_to_rgb(value)
            if value.startswith("rgb("):
                nums = value[value.index("(") + 1 : value.rindex(")")].split(",")
                try:
                    return tuple(int(n.strip()) for n in nums[:3])  # type: ignore[return-value]
                except ValueError:
                    return None
    return None


async def run(
    config: AuditConfig,
    http: HttpClient,
    logger: logging.Logger,
) -> dict[str, Any]:
    """Quick WCAG 2.1 audit: lang, labels, alt, contrast, ARIA, focus, names."""
    url = config.target_url
    findings: list[dict[str, str]] = []
    metrics: dict[str, Any] = {}

    timed = await http.get(url)
    if timed.response is None:
        logger.error("Accessibility check failed for %s: %s", url, timed.error)
        return {
            "module": "Accessibility (WCAG 2.1)",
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

    # 1. <html lang> attribute
    html_tag = soup.find("html")
    lang = (html_tag.get("lang") or "").strip() if html_tag else ""
    if lang:
        findings.append({"check": "1. Document Language", "status": "PASS",
                         "detail": f"<html lang=\"{lang}\"> declared.", "recommendation": "None."})
    else:
        findings.append({"check": "1. Document Language", "status": "FAIL",
                         "detail": "Missing or empty <html lang> attribute.",
                         "recommendation": "Set <html lang=\"en\"> (or the page language)."})

    # 2. Form controls have accessible names
    label_for_ids = {label.get("for") for label in soup.find_all("label", attrs={"for": True})}
    unlabeled = 0
    placeholder_only = 0
    controls = soup.find_all(["input", "textarea", "select"])
    for el in controls:
        el_type = (el.get("type") or "text").lower()
        if el_type == "hidden" or (el.name == "input" and el_type in ("submit", "button", "image", "reset")):
            continue
        el_id = el.get("id")
        has_label = bool(el_id and el_id in label_for_ids) or bool(el.find_parent("label"))
        aria_ok = bool(el.get("aria-label") or el.get("aria-labelledby") or el.get("title"))
        if not has_label and not aria_ok:
            if el.get("placeholder"):
                placeholder_only += 1
            else:
                unlabeled += 1
    metrics["controls_unlabeled"] = unlabeled
    metrics["controls_placeholder_only"] = placeholder_only
    if unlabeled or placeholder_only:
        findings.append({"check": "2. Form Labels", "status": "WARN",
                         "detail": f"{unlabeled} control(s) with no accessible name; {placeholder_only} rely on placeholder alone.",
                         "recommendation": "Associate every control with a <label for> or aria-label; placeholder is not a label."})
    else:
        findings.append({"check": "2. Form Labels", "status": "PASS",
                         "detail": f"All {len(controls)} form control(s) have an accessible name.",
                         "recommendation": "None."})

    # 3. Image alt text — missing vs suspicious
    images = soup.find_all("img")
    missing_alt = sum(1 for i in images if i.get("alt") is None)
    filename_like = sum(
        1 for i in images
        if i.get("alt") and i["alt"].strip().lower().endswith((".png", ".jpg", ".jpeg", ".gif", ".webp"))
    )
    metrics["images_missing_alt"] = missing_alt
    if missing_alt:
        findings.append({"check": "3. Image Alt Text", "status": "FAIL",
                         "detail": f"{missing_alt}/{len(images)} <img> missing alt attribute.",
                         "recommendation": "Add alt text; use alt=\"\" only for decorative images."})
    elif filename_like:
        findings.append({"check": "3. Image Alt Text", "status": "WARN",
                         "detail": f"{filename_like} image alt(s) look like filenames (e.g. 'hero.png').",
                         "recommendation": "Write descriptive alt text, not filenames."})
    else:
        findings.append({"check": "3. Image Alt Text", "status": "PASS",
                         "detail": f"All {len(images)} image(s) have acceptable alt text.",
                         "recommendation": "None."})

    # 4. Color contrast (inline styles only — no CSS rendering)
    low_contrast = 0
    for el in soup.find_all(style=True):
        style = el["style"]
        fg = _css_color(style, "color")
        bg = _css_color(style, "background-color") or _css_color(style, "background")
        if fg and bg:
            ratio = _contrast_ratio(fg, bg)
            if ratio < 4.5:
                low_contrast += 1
    metrics["low_contrast_inline"] = low_contrast
    if low_contrast:
        findings.append({"check": "4. Color Contrast (inline)", "status": "WARN",
                         "detail": f"{low_contrast} element(s) with inline color/background contrast < 4.5:1.",
                         "recommendation": "Meet WCAG AA contrast (4.5:1 normal text, 3:1 large text)."})
    else:
        findings.append({"check": "4. Color Contrast (inline)", "status": "PASS",
                         "detail": "No low-contrast inline color pairs found.",
                         "recommendation": "None."})

    # 5. ARIA roles validity
    invalid_roles = [
        el.get("role").strip().lower()
        for el in soup.find_all(attrs={"role": True})
        if el.get("role", "").strip().lower() not in COMMON_ARIA_ROLES
        and not el.get("role", "").strip().lower().startswith("doc-")  # DPUB-ARIA roles
    ]
    invalid_roles = [r for r in invalid_roles if r]
    metrics["invalid_aria_roles"] = len(invalid_roles)
    if invalid_roles:
        findings.append({"check": "5. ARIA Roles", "status": "WARN",
                         "detail": f"{len(invalid_roles)} unrecognized role(s): {', '.join(sorted(set(invalid_roles))[:5])}.",
                         "recommendation": "Use standard WAI-ARIA roles (e.g. button, navigation, dialog)."})
    else:
        findings.append({"check": "5. ARIA Roles", "status": "PASS",
                         "detail": "All role attributes use recognized ARIA roles.",
                         "recommendation": "None."})

    # 6. tabindex misuse
    positive_tabindex = sum(
        1 for el in soup.find_all(attrs={"tabindex": True})
        if (el.get("tabindex") or "").strip().isdigit() and int(el["tabindex"].strip()) > 0
    )
    metrics["positive_tabindex"] = positive_tabindex
    if positive_tabindex:
        findings.append({"check": "6. Tab Order", "status": "WARN",
                         "detail": f"{positive_tabindex} element(s) with positive tabindex.",
                         "recommendation": "Avoid tabindex > 0; reorder DOM or use tabindex=\"0\"/\"-1\"."})
    else:
        findings.append({"check": "6. Tab Order", "status": "PASS",
                         "detail": "No positive tabindex values found.",
                         "recommendation": "None."})

    # 7. outline:none without a visible focus alternative
    style_blocks = " ".join(s.get_text() or "" for s in soup.find_all("style"))
    inline_styles = " ".join(el.get("style", "") for el in soup.find_all(style=True))
    css_blob = (style_blocks + " " + inline_styles).lower()
    has_outline_none = "outline:none" in css_blob.replace(" ", "") or "outline:0" in css_blob.replace(" ", "")
    has_focus_visible = ":focus-visible" in css_blob or ":focus" in css_blob
    if has_outline_none and not has_focus_visible:
        findings.append({"check": "7. Focus Visibility", "status": "WARN",
                         "detail": "CSS removes outline (outline:none/0) with no :focus replacement.",
                         "recommendation": "Provide a visible focus indicator (e.g. :focus-visible outline)."})
    else:
        findings.append({"check": "7. Focus Visibility", "status": "PASS",
                         "detail": "No evidence of focus outlines being suppressed without replacement.",
                         "recommendation": "None."})

    # 8. Links with discernible text
    empty_links = 0
    for a in soup.find_all("a"):
        if a.get("aria-label") or a.get("aria-labelledby") or a.get("title"):
            continue
        text = a.get_text(strip=True)
        if not text:
            img = a.find("img")
            if not img or not (img.get("alt") or "").strip():
                empty_links += 1
    metrics["empty_links"] = empty_links
    if empty_links:
        findings.append({"check": "8. Link Names", "status": "WARN",
                         "detail": f"{empty_links} link(s) with no discernible name.",
                         "recommendation": "Add link text, aria-label, or alt text on linked images."})
    else:
        findings.append({"check": "8. Link Names", "status": "PASS",
                         "detail": "All links have discernible text.",
                         "recommendation": "None."})

    # 9. Buttons with discernible text
    empty_buttons = 0
    for btn in soup.find_all(["button"]) + soup.find_all("input", attrs={"type": ["button", "submit", "reset"]}):
        if btn.name == "input":
            if (btn.get("value") or btn.get("aria-label") or btn.get("title") or "").strip():
                continue
            empty_buttons += 1
            continue
        if (btn.get("aria-label") or btn.get("aria-labelledby") or btn.get("title")):
            continue
        text = btn.get_text(strip=True)
        img = btn.find("img")
        if not text and not (img and (img.get("alt") or "").strip()):
            empty_buttons += 1
    metrics["empty_buttons"] = empty_buttons
    if empty_buttons:
        findings.append({"check": "9. Button Names", "status": "WARN",
                         "detail": f"{empty_buttons} button(s) with no discernible name.",
                         "recommendation": "Add button text, value, or aria-label."})
    else:
        findings.append({"check": "9. Button Names", "status": "PASS",
                         "detail": "All buttons have discernible names.",
                         "recommendation": "None."})

    # 10. Tables have header cells (basic)
    tables = soup.find_all("table")
    tables_without_th = sum(1 for t in tables if not t.find("th"))
    metrics["tables_without_th"] = tables_without_th
    if tables and tables_without_th:
        findings.append({"check": "10. Table Headers", "status": "WARN",
                         "detail": f"{tables_without_th}/{len(tables)} <table> element(s) have no <th> cells.",
                         "recommendation": "Use <th> with scope for row/column headers."})
    else:
        findings.append({"check": "10. Table Headers", "status": "PASS",
                         "detail": ("All tables use <th> headers." if tables else "No tables found."),
                         "recommendation": "None."})

    score = _calculate_score(findings)
    status = "PASS" if score >= 80 else ("WARN" if score >= 50 else "FAIL")
    return {
        "module": "Accessibility (WCAG 2.1)",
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
