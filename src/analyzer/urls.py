from typing import List, Dict, Any, Tuple
from urllib.parse import urlparse
import re
import requests
from bs4 import BeautifulSoup

from .rules import Scorecard
from ..utils import has_punycode, looks_like_ip, SHORTENERS, SUSPICIOUS_TLDS

# Regex to find plain text URLs in bodies
URL_REGEX = re.compile(r'https?://[^\s<>"\'\)]+', re.I)


def extract_urls_from_parts(parts: list) -> List[str]:
    """
    Extract URLs from both text/plain and text/html parts.
    Returns a de-duplicated list preserving order.
    """
    urls: List[str] = []
    for ctype, payload in parts:
        text = ""
        if ctype == "text/html":
            try:
                soup = BeautifulSoup(payload.decode(errors="ignore"), "lxml")
                # hrefs
                for a in soup.find_all("a", href=True):
                    urls.append(a["href"])
                # also parse visible text for naked links
                text = soup.get_text(" ", strip=True)
            except Exception:
                text = payload.decode(errors="ignore")
        else:
            text = payload.decode(errors="ignore")
        urls.extend(URL_REGEX.findall(text))

    # de-dup while preserving order
    seen = set()
    uniq: List[str] = []
    for u in urls:
        if u not in seen:
            uniq.append(u)
            seen.add(u)
    return uniq


def analyze_urls(
    urls: List[str],
    enable_urlhaus: bool = True,
    enable_safebrowsing: bool = False,
    safebrowsing_key: str = "",
) -> Tuple[Scorecard, List[Dict[str, Any]]]:
    """
    Analyze a list of URLs. Returns (Scorecard, rows).
    Rows contain url, host, reputation hits, and notes.
    """
    sc = Scorecard()
    url_rows: List[Dict[str, Any]] = []

    def safe_parse(u: str):
        # Tolerate junk around URLs, e.g., trailing punctuation
        cleaned = u.strip().strip(").,];'\"")
        try:
            p = urlparse(cleaned)
            return p, cleaned
        except Exception:
            # If urlparse explodes (e.g., invalid IPv6), record a low-sev finding and skip
            sc.add("LOW", "URL_PARSE_ERROR", "Unparseable URL", cleaned[:200], 5)
            return None, cleaned

    for u in urls:
        p, cleaned = safe_parse(u)
        if p is None:
            # skip completely invalid URLs
            continue

        # Only handle http/https; skip mailto:, javascript:, etc.
        if p.scheme not in ("http", "https"):
            continue

        host = p.hostname or ""
        reasons: List[str] = []

        if has_punycode(host):
            reasons.append("Punycode hostname (lookalike risk)")
            sc.add("MED", "URL_PUNYCODE", "Punycode hostname", cleaned, 20)

        if looks_like_ip(host):
            reasons.append("Direct IP in URL (often used by phish)")
            sc.add("MED", "URL_IP_LITERAL", "IP literal in URL", cleaned, 20)

        for t in SUSPICIOUS_TLDS:
            if host.endswith(t):
                reasons.append(f"Suspicious TLD {t}")
                sc.add("LOW", "URL_SUS_TLD", "Suspicious TLD", f"{cleaned} in {t}", 10)
                break

        if any(short in host for short in SHORTENERS):
            reasons.append("Shortener used (hides destination)")
            sc.add("LOW", "URL_SHORTENER", "URL shortener", cleaned, 10)

        # Optional: URLhaus lookup
        urlhaus_hit = None
        if enable_urlhaus:
            try:
                r = requests.post("https://urlhaus.abuse.ch/api/", data={"url": cleaned}, timeout=10)
                j = r.json()
                if j.get("query_status") == "ok" and j.get("url_status") == "online":
                    urlhaus_hit = "online"
                    sc.add("CRIT", "URL_URLHAUS_HIT", "URLhaus lists URL", cleaned, 100)
                elif j.get("query_status") == "ok" and j.get("url_status") == "offline":
                    urlhaus_hit = "offline"
                    sc.add("HIGH", "URL_URLHAUS_SEEN", "URLhaus has seen URL (offline)", cleaned, 60)
            except Exception:
                # Don’t crash if URLhaus is unavailable or returns unexpected data
                pass

        # Optional: Google Safe Browsing
        sb_hit = None
        if enable_safebrowsing and safebrowsing_key:
            try:
                body = {
                    "client": {"clientId": "local-phish-analyzer", "clientVersion": "1.0"},
                    "threatInfo": {
                        "threatTypes": [
                            "MALWARE",
                            "SOCIAL_ENGINEERING",
                            "UNWANTED_SOFTWARE",
                            "POTENTIALLY_HARMFUL_APPLICATION",
                        ],
                        "platformTypes": ["ANY_PLATFORM"],
                        "threatEntryTypes": ["URL"],
                        "threatEntries": [{"url": cleaned}],
                    },
                }
                resp = requests.post(
                    f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={safebrowsing_key}",
                    json=body,
                    timeout=10,
                )
                j = resp.json()
                if j.get("matches"):
                    sb_hit = "match"
                    sc.add("CRIT", "URL_SAFEBROWSING", "Google Safe Browsing match", cleaned, 100)
            except Exception:
                pass

        url_rows.append(
            {
                "url": cleaned,
                "host": host,
                "urlhaus": urlhaus_hit,
                "safe_browsing": sb_hit,
                "notes": "; ".join(reasons),
            }
        )

    return sc, url_rows