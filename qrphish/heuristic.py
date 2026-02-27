from typing import Dict, Tuple, Union
from .features import extract, feature_scores

HEURISTIC_THRESHOLD = 260  # lowered further to catch more suspicious URLs

# Additional helper functions for WiFi payload heuristic
def is_weak_password(pw: str) -> bool:
    weak_passwords = {"password", "123456", "12345678", "admin", "guest", ""}
    return pw.lower() in weak_passwords

def contains_brand_or_suspicious(ssid: str) -> bool:
    suspicious_terms = {"paypal", "free", "login", "verify", "starbux", "bank", "secure", "wifi", "guest"}
    ssid_lower = ssid.lower()
    return any(term in ssid_lower for term in suspicious_terms)

def contains_url_like(ssid: str) -> bool:
    return ssid.startswith("http://") or ssid.startswith("https://") or "://" in ssid

def contains_unicode_homoglyph(ssid: str) -> bool:
    # crude check for unicode chars outside ascii range
    return any(ord(c) > 127 for c in ssid)

def is_ip_like(ssid: str) -> bool:
    import re
    ip_pattern = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
    return bool(ip_pattern.match(ssid))

def evaluate(payload: Union[str, Dict], redirect_hops: int = 0, payload_type: str = "url") -> Tuple[str, Dict]:
    """
    Evaluate heuristic for URL or WiFi payload.
    payload_type: "url" or "wifi"
    For wifi, payload is dict with keys: primary (SSID), meta (auth, password, hidden)
    """
    if payload_type == "wifi":
        ssid = payload.get("primary", "") if isinstance(payload, dict) else ""
        meta = payload.get("meta", {}) if isinstance(payload, dict) else {}

        score = 0
        reasons = []

        # Open network (nopass) is higher risk
        if meta.get("auth", "").lower() == "nopass":
            score += 50
            reasons.append("Open WiFi network (no password) detected.")

        # Weak password
        if is_weak_password(meta.get("password", "")):
            score += 40
            reasons.append("Weak or default WiFi password.")

        # Suspicious SSID terms
        if contains_brand_or_suspicious(ssid):
            score += 40
            reasons.append("SSID contains suspicious or brand-related terms.")

        # URL-like SSID
        if contains_url_like(ssid):
            score += 40
            reasons.append("SSID contains URL-like text.")

        # Unicode homoglyphs
        if contains_unicode_homoglyph(ssid):
            score += 30
            reasons.append("SSID contains unusual unicode characters.")

        # IP-like SSID
        if is_ip_like(ssid):
            score += 30
            reasons.append("SSID looks like an IP address.")

        # Hidden SSID alone is not necessarily bad, but add small score
        if meta.get("hidden", False):
            score += 10
            reasons.append("Hidden SSID.")

        total = score
        decision = "malicious" if total >= 50 else "benign"

        details = {
            "features": {
                "ssid": ssid,
                "auth": meta.get("auth", ""),
                "password": meta.get("password", ""),
                "hidden": meta.get("hidden", False),
            },
            "scores": {
                "wifi_risk_score": total
            },
            "total": total,
            "contributors": [(r, 0) for r in reasons],
            "redirect_hops": redirect_hops
        }
        return decision, details

    else:
        # Default URL heuristic evaluation
        feat = extract(payload)
        scores = feature_scores(feat)

        # --- gentler redirect scoring ---
        # small penalty for 2-3 hops, larger only for many redirects
        if redirect_hops <= 1:
            scores["redirect_hops"] = 0
        elif redirect_hops == 2:
            scores["redirect_hops"] = 1
        elif redirect_hops == 3:
            scores["redirect_hops"] = 2
        else:
            scores["redirect_hops"] = 3

        total = sum(v * 20 for v in scores.values())
        decision = "malicious" if total >= HEURISTIC_THRESHOLD else "benign"
        contrib = sorted(((k, v*20) for k,v in scores.items()), key=lambda x: x[1], reverse=True)

        # include redirect_hops separately so explainers can use it directly
        details = {
            "features": feat,
            "scores": scores,
            "total": total,
            "contributors": contrib[:5],
            "redirect_hops": redirect_hops
        }
        return decision, details
