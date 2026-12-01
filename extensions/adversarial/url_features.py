"""
Two feature extractors that work on the raw URL string only (no network access):

  original_url_features(url)  - the 8 address-bar features of the ORIGINAL project,
                                computed by calling the original functions in URLFeatureExtraction.py
  improved_url_features(url)  - our redesigned lexical features (numeric, host-focused)

Design idea of the improved features
  The attacker already owns their phishing domain, but they can rewrite everything after it
  (path, query) for free. The original features are mostly 0/1 flags about that free part
  (length >= 54, depth, '//' ...). Our features describe the HOST in detail (length, digits,
  hyphens, sub-domains, entropy, free-hosting services, brand words, TLD), and describe the
  path with numeric values instead of coarse 0/1 flags.
"""

import math
import os
import re
import sys
from collections import Counter
from urllib.parse import urlparse

REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
sys.path.insert(0, REPO)
import URLFeatureExtraction as orig   # noqa: E402  (original project code, unmodified)

ORIGINAL_URL_FEATURE_NAMES = ["Have_IP", "Have_At", "URL_Length", "URL_Depth",
                              "Redirection", "https_Domain", "TinyURL", "Prefix/Suffix"]


def canonicalize(url: str) -> str:
    """Remove dataset artefacts the attacker controls anyway: scheme (http/https) and 'www.'."""
    url = url.strip()
    url = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", url)
    url = re.sub(r"^www\.", "", url, flags=re.I)
    return "http://" + url


def original_url_features(url: str):
    return [orig.havingIP(url), orig.haveAtSign(url), orig.getLength(url), orig.getDepth(url),
            orig.redirection(url), orig.httpDomain(url), orig.tinyURL(url), orig.prefixSuffix(url)]


# ---------------------------------------------------------------- improved features
FREE_HOSTING = ("blogspot.", "000webhost", "weebly.", "wixsite.", "firebaseapp.", "firebasestorage.",
                "googleapis.", "docs.google.", "sites.google.", "github.io", "herokuapp.", "netlify.",
                "glitch.me", "web.app", "azurewebsites.", "wordpress.com", "yolasite.", "godaddysites.",
                "ngrok.", "repl.co", "square.site", "webflow.io", "myshopify.", "zoho.", "sharepoint.")
BRANDS = ("paypal", "apple", "icloud", "microsoft", "office", "outlook", "live", "google", "gmail",
          "amazon", "facebook", "instagram", "netflix", "bank", "chase", "wellsfargo", "dropbox",
          "adobe", "docusign", "dhl", "fedex", "ebay", "alibaba", "steam", "whatsapp", "linkedin")
SUSPICIOUS_WORDS = ("login", "signin", "sign-in", "logon", "verify", "verification", "account",
                    "update", "secure", "security", "confirm", "password", "webscr", "billing",
                    "wallet", "recover", "unlock", "suspend", "invoice", "auth")
COMMON_TLDS = ("com", "net", "org", "edu", "gov")

IMPROVED_FEATURE_NAMES = [
    # host (the part the attacker cannot change without a new domain)
    "host_len", "host_dots", "host_hyphens", "host_digits", "host_digit_ratio", "host_entropy",
    "host_is_ip", "host_longest_token", "tld_len", "tld_is_common", "host_free_hosting",
    "host_brand_word", "host_suspicious_word",
    # path / query (attacker-controllable, but numeric instead of coarse 0/1 flags)
    "path_len", "path_segments", "query_len", "query_params", "path_digit_ratio",
    "path_special_chars", "path_suspicious_words", "path_brand_word", "path_has_php_html",
    "url_len",
]


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values())


def improved_url_features(url: str):
    p = urlparse(url)
    host = p.netloc.lower().split(":")[0]
    path = (p.path or "").lower()
    query = (p.query or "").lower()
    rest = path + ("?" + query if query else "")
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    tokens = re.split(r"[.\-]", host)
    try:
        import ipaddress
        ipaddress.ip_address(host)
        is_ip = 1
    except ValueError:
        is_ip = 0
    host_digits = sum(ch.isdigit() for ch in host)
    path_digits = sum(ch.isdigit() for ch in rest)
    return [
        len(host), host.count("."), host.count("-"), host_digits,
        host_digits / max(len(host), 1), _entropy(host), is_ip,
        max((len(t) for t in tokens), default=0), len(tld), int(tld in COMMON_TLDS),
        int(any(h in host for h in FREE_HOSTING)),
        int(any(b in host for b in BRANDS)),
        int(any(w in host for w in SUSPICIOUS_WORDS)),
        len(path), len([s for s in path.split("/") if s]), len(query),
        len([q for q in query.split("&") if q]), path_digits / max(len(rest), 1),
        sum(rest.count(ch) for ch in "@~%=&_-.!*+$,;"),
        sum(w in rest for w in SUSPICIOUS_WORDS), int(any(b in rest for b in BRANDS)),
        int(bool(re.search(r"\.(php|html?|aspx?)\b", path))),
        len(url),
    ]
