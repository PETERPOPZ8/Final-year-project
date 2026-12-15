import ipaddress
import math
import re
from collections import Counter
from urllib.parse import urlsplit

import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin

SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "work",
    "zip", "mov", "rest", "loan", "win", "bid", "icu", "cam", "buzz",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rb.gy", "cutt.ly", "shorturl.at", "tiny.cc",
}

SUSPICIOUS_URL_KEYWORDS = [
    "login", "signin", "sign-in", "verify", "verification", "secure",
    "account", "update", "confirm", "banking", "bank", "wallet", "crypto",
    "password", "passcode", "otp", "kyc", "suspend", "locked", "unlock",
    "prize", "winner", "lottery", "claim", "free", "gift", "reward",
    "paypal", "appleid", "microsoft", "amazon", "netflix", "support",
    "billing", "invoice", "refund", "urgent",
]

FEATURE_NAMES = [
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "is_https",
    "has_ip_host",
    "subdomain_count",
    "dot_count",
    "hyphen_count",
    "at_symbol_count",
    "question_count",
    "equal_count",
    "ampersand_count",
    "percent_count",
    "slash_count",
    "digit_count",
    "digit_ratio",
    "has_punycode",
    "has_userinfo",
    "has_nonstandard_port",
    "suspicious_tld",
    "suspicious_keyword_count",
    "hostname_entropy",
    "is_shortener",
]


def _normalize_url(raw_url: str) -> str:
    url = str(raw_url or "").strip()
    if url and not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    return url


def _is_ip_address(hostname: str) -> bool:
    if not hostname:
        return False
    host = hostname.strip("[]")
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def extract_url_feature_vector(raw_url: str) -> list[float]:
    """Extract structural and lexical features from a URL string without fetching it."""
    url = _normalize_url(raw_url)
    try:
        parsed = urlsplit(url)
    except ValueError:
        parsed = urlsplit("http://invalid")

    scheme = (parsed.scheme or "").lower()
    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""

    url_len = len(url)
    host_len = len(hostname)
    path_len = len(path)
    query_len = len(query)

    is_https = 1.0 if scheme == "https" else 0.0
    has_ip = 1.0 if _is_ip_address(hostname) else 0.0

    labels = [lbl for lbl in hostname.split(".") if lbl]
    subdomain_count = float(max(0, len(labels) - 2)) if not has_ip else 0.0
    tld = labels[-1] if labels else ""

    dot_count = float(url.count("."))
    hyphen_count = float(hostname.count("-"))
    at_count = float(url.count("@"))
    q_count = float(url.count("?"))
    eq_count = float(url.count("="))
    amp_count = float(url.count("&"))
    pct_count = float(url.count("%"))
    slash_count = float(url.count("/"))

    digit_count = float(sum(ch.isdigit() for ch in url))
    digit_ratio = digit_count / max(1, url_len)

    has_punycode = 1.0 if "xn--" in hostname else 0.0
    has_userinfo = 1.0 if (parsed.username or parsed.password) else 0.0

    try:
        port = parsed.port
    except ValueError:
        port = None
    has_nonstandard_port = 1.0 if (port is not None and port not in (80, 443)) else 0.0

    suspicious_tld = 1.0 if tld in SUSPICIOUS_TLDS else 0.0
    lowered = url.lower()
    kw_count = float(sum(1 for kw in SUSPICIOUS_URL_KEYWORDS if kw in lowered))
    entropy = _shannon_entropy(hostname)
    is_shortener = 1.0 if hostname in URL_SHORTENERS else 0.0

    return [
        float(url_len),
        float(host_len),
        float(path_len),
        float(query_len),
        is_https,
        has_ip,
        subdomain_count,
        dot_count,
        hyphen_count,
        at_count,
        q_count,
        eq_count,
        amp_count,
        pct_count,
        slash_count,
        digit_count,
        digit_ratio,
        has_punycode,
        has_userinfo,
        has_nonstandard_port,
        suspicious_tld,
        kw_count,
        entropy,
        is_shortener,
    ]


def extract_url_indicators(raw_url: str) -> list[str]:
    """Return human-readable structural observations for a URL without visiting it."""
    url = _normalize_url(raw_url)
    parsed = urlsplit(url)
    hostname = (parsed.hostname or "").lower()
    labels = [lbl for lbl in hostname.split(".") if lbl]
    tld = labels[-1] if labels else ""
    indicators: list[str] = []

    if (parsed.scheme or "").lower() != "https":
        indicators.append("URL does not use HTTPS transport encryption.")
    else:
        indicators.append("Uses HTTPS (note: HTTPS does not prove a site is legitimate or safe).")

    if _is_ip_address(hostname):
        indicators.append("Hostname is a raw IP address rather than a domain name.")
    if "xn--" in hostname:
        indicators.append("Hostname contains Punycode (xn--) internationalized characters.")
    if parsed.username or parsed.password or "@" in url:
        indicators.append("Contains '@' or embedded user credentials in the URL authority.")
    if len(labels) > 4:
        indicators.append(f"Contains excessive subdomains ({len(labels) - 2} subdomain levels).")
    if hostname.count("-") >= 2:
        indicators.append("Hostname contains multiple hyphens, common in lookalike domains.")
    if len(url) > 90:
        indicators.append(f"Unusually long URL ({len(url)} characters).")
    if tld in SUSPICIOUS_TLDS:
        indicators.append(f"Uses a top-level domain (.{tld}) frequently abused in phishing campaigns.")
    if hostname in URL_SHORTENERS:
        indicators.append("Uses a URL shortener that obscures the final destination.")

    matched_kws = [kw for kw in SUSPICIOUS_URL_KEYWORDS if kw in url.lower()]
    if matched_kws:
        sample = ", ".join(matched_kws[:4])
        indicators.append(f"Contains sensitive or lure keywords in URL structure ({sample}).")

    if len(indicators) == 1 and indicators[0].startswith("Uses HTTPS"):
        indicators.append("No major structural anomalies detected in domain or path syntax.")
    return indicators


class URLFeatureExtractor(BaseEstimator, TransformerMixin):
    """Scikit-learn transformer converting URL strings to numeric feature matrices."""

    def fit(self, X, y=None):
        return self

    def transform(self, X):
        rows = [extract_url_feature_vector(item) for item in X]
        return np.asarray(rows, dtype=np.float64)
