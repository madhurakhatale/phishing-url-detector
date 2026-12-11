"""Heuristic phishing URL detector."""
import re
from urllib.parse import urlparse

SUSPICIOUS_WORDS = [
    "login", "verify", "secure", "account", "update", "bank", "signin",
    "confirm", "password", "paypal", "wallet", "free", "bonus", "gift",
]
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly"}
RISKY_TLDS = {"xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "zip", "work"}


def analyze_url(url: str) -> dict:
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    reasons, score = [], 0

    def flag(points, text):
        nonlocal score
        score += points
        reasons.append(text)

    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        flag(30, "Uses an IP address instead of a domain name")
    if parsed.scheme != "https":
        flag(15, "Does not use HTTPS")
    if "@" in url:
        flag(25, "Contains '@' (can hide the real destination)")
    if len(url) > 75:
        flag(10, f"Very long URL ({len(url)} characters)")
    if host.count(".") >= 4:
        flag(15, "Too many subdomains")
    if host.count("-") >= 2:
        flag(10, "Multiple hyphens in domain")
    if host.startswith("xn--") or ".xn--" in host:
        flag(20, "Punycode domain (possible lookalike characters)")
    if host in SHORTENERS:
        flag(15, "URL shortener hides the real destination")
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in RISKY_TLDS:
        flag(15, f"Frequently abused TLD (.{tld})")
    hits = [w for w in SUSPICIOUS_WORDS if w in url.lower()]
    if hits:
        flag(min(5 * len(hits), 20), f"Suspicious keywords: {', '.join(hits)}")
    if sum(c.isdigit() for c in host) >= 4:
        flag(10, "Many digits in domain name")
    if url.count("//") > 1:
        flag(10, "Extra '//' redirect pattern in URL")

    score = min(score, 100)
    verdict = "Likely Phishing" if score >= 60 else "Suspicious" if score >= 30 else "Likely Safe"
    return {"url": url, "host": host, "risk_score": score,
            "verdict": verdict, "reasons": reasons or ["No red flags found"]}


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else input("Enter URL: ")
    res = analyze_url(target)
    print(f"\nURL     : {res['url']}\nVerdict : {res['verdict']} (risk {res['risk_score']}/100)")
    for r in res["reasons"]:
        print(" -", r)
