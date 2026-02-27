import re
import socket
from urllib.parse import urlparse
import tldextract

# Common phishing-related trigger words
SUSPICIOUS_WORDS = set([
    "login", "verify", "update", "free", "bonus", "win",
    "secure", "confirm", "account", "bank", "invoice",
    "gift", "password"
])

def is_ip(host: str) -> bool:
    """Check if host is an IP address (IPv4 or IPv6)."""
    try:
        socket.inet_aton(host)   # IPv4
        return True
    except OSError:
        try:
            socket.inet_pton(socket.AF_INET6, host)  # IPv6
            return True
        except OSError:
            return False

def extract(url: str) -> dict:
    """Return lexical/host-based features for the URL."""
    p = urlparse(url)
    host = p.netloc or ""
    path = p.path or ""
    ext = tldextract.extract(host)
    subdomain = ext.subdomain

    features = {}
    url_str = url

    features["len_url"] = len(url_str)
    features["num_digits"] = sum(ch.isdigit() for ch in url_str)
    features["num_specials"] = len(re.findall(r"[._\-@?&=%$!#,+*]", url_str))
    features["has_ip_host"] = 1 if is_ip(host) else 0
    features["num_subdomains"] = 0 if not subdomain else len(subdomain.split("."))
    features["tld_len"] = len(ext.suffix or "")
    features["path_depth"] = 0 if not path.strip("/") else len(path.strip("/").split("/"))
    features["contains_suspicious_word"] = 1 if any(w in url_str.lower() for w in SUSPICIOUS_WORDS) else 0
    features["uses_http"] = 1 if p.scheme.lower() == "http" else 0
    features["has_at_symbol"] = 1 if "@" in url_str else 0
    features["has_long_query"] = 1 if (p.query and len(p.query) > 60) else 0
    return features

# Heuristic scoring (static-like). Each feature maps to a weighted risk score.
def feature_scores(feat: dict) -> dict:
    scores = {}

    # Weak indicators (benign websites can trigger these!)
    # make length thresholds more forgiving (normal long URLs won't be flagged)
    scores["len_url"] = 1 if feat["len_url"] < 100 else 2 if feat["len_url"] < 200 else 3

    scores["num_digits"] = 1 if feat["num_digits"] < 3 else 3 if feat["num_digits"] < 8 else 5
    scores["num_specials"] = 1 if feat["num_specials"] < 4 else 2 if feat["num_specials"] < 10 else 3
    scores["num_subdomains"] = 1 if feat["num_subdomains"] == 0 else 2 if feat["num_subdomains"] <= 2 else 3
    scores["tld_len"] = 1 if feat["tld_len"] in (2,3) else 2 if feat["tld_len"] in (0,1,4) else 3
    scores["path_depth"] = 1 if feat["path_depth"] <= 1 else 2 if feat["path_depth"] <= 3 else 3

    # Strong phishing indicators (red flags)
    scores["has_ip_host"] = 5 if feat["has_ip_host"] else 1
    scores["contains_suspicious_word"] = 5 if feat["contains_suspicious_word"] else 1
    scores["uses_http"] = 6 if feat["uses_http"] else 1
    scores["has_at_symbol"] = 5 if feat["has_at_symbol"] else 1
    scores["has_long_query"] = 4 if feat["has_long_query"] else 1

    return scores


