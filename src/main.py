import argparse, os, time
from typing import Dict, Any, List, Tuple, Union

import yaml

from .gmail_client import get_service, search_messages, get_message_raw, get_message_metadata
from .utils import parse_raw_message, walk_parts
from .analyzer.headers import analyze_headers
from .analyzer.urls import extract_urls_from_parts, analyze_urls
from .analyzer.body import analyze_body_text
from .analyzer.attachments import analyze_attachments
from .analyzer.rules import Scorecard
from .reporting import save_reports


def load_config() -> Dict[str, Any]:
    path = os.path.join(os.getcwd(), "config.yaml")
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            return yaml.safe_load(f)
    # sane defaults if config.yaml missing
    return {
        "days_back": 7,
        "gmail_query": "",
        "max_messages": 200,
        "checks": {"urlhaus": True, "malwarebazaar": True, "safebrowsing": False},
        "api_keys": {"safebrowsing_key": ""},
        "output": {"html_report": True, "csv_report": True, "json_report": True},
    }


def build_query(days: int, extra: str) -> str:
    base = f"newer_than:{days}d in:inbox"
    if extra:
        base += " " + extra
    return base


def merge_scorecards(total: Scorecard, result: Union[Scorecard, Tuple[Scorecard, Any]]):
    """
    Some analyzers return just a Scorecard; others return (Scorecard, rows).
    This merges the score/findings safely in both cases.
    """
    sc = result[0] if isinstance(result, tuple) else result
    total.score += sc.score
    total.findings.extend(sc.findings)


def main():
    ap = argparse.ArgumentParser(description="Analyze recent Gmail for phishing indicators")
    ap.add_argument("--days", type=int, default=None, help="How many days back to scan (default from config.yaml)")
    ap.add_argument("--max", type=int, default=None, help="Max messages to analyze (default from config.yaml)")
    args = ap.parse_args()

    cfg = load_config()
    days = args.days if args.days is not None else int(cfg.get("days_back", 7))
    max_msgs = args.max if args.max is not None else int(cfg.get("max_messages", 200))
    query = build_query(days, cfg.get("gmail_query", ""))

    checks = cfg.get("checks", {})
    sb_key = cfg.get("api_keys", {}).get("safebrowsing_key", "")

    service = get_service()
    ids = search_messages(service, query, max_results=max_msgs)

    rows = []
    for mid in ids:
        meta = get_message_metadata(service, mid)
        raw = get_message_raw(service, mid)
        msg, _ = parse_raw_message(raw["raw"])

        headers = {h["name"]: h["value"] for h in meta.get("payload", {}).get("headers", [])}
        subject = headers.get("Subject", "")
        from_addr = headers.get("From", "")
        date = headers.get("Date", "")

        parts = walk_parts(msg)
        texts = [p.decode(errors="ignore") for ct, p in parts if ct in ("text/plain", "text/html")]
        urls = extract_urls_from_parts(parts)

        sc_total = Scorecard()

        # Collect results from each analyzer
        res_headers = analyze_headers(headers)
        res_body = analyze_body_text(texts)
        res_urls = analyze_urls(
            urls,
            enable_urlhaus=checks.get("urlhaus", True),
            enable_safebrowsing=checks.get("safebrowsing", False),
            safebrowsing_key=sb_key,
        )
        res_attach = analyze_attachments(parts, enable_malwarebazaar=checks.get("malwarebazaar", True))

        # Merge scores/findings no matter if the analyzer returned Scorecard or (Scorecard, data)
        for res in (res_headers, res_body, res_urls, res_attach):
            merge_scorecards(sc_total, res)

        rows.append(
            {
                "id": mid,
                "subject": subject,
                "from": from_addr,
                "date": date,
                "score": sc_total.score,
                "findings": [f.__dict__ for f in sc_total.findings],
                "url_count": len(urls),
            }
        )

    out_csv, out_json, out_html = save_reports(rows, os.path.join(os.getcwd(), "reports"))
    print("Saved:", out_csv, out_json, out_html)


if __name__ == "__main__":
    main()