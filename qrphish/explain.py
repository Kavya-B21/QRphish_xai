from typing import Dict, List

def summarize_heuristic(details: Dict) -> List[str]:
    msgs = []
    for k, score20 in details["contributors"]:
        if k == "has_ip_host" and details["features"]["has_ip_host"]:
            msgs.append("The URL uses a raw IP address as the host, which is uncommon for legitimate sites and often used in phishing.")
        elif k == "contains_suspicious_word" and details["features"]["contains_suspicious_word"]:
            msgs.append("The URL contains suspicious words commonly found in phishing attempts, such as 'login' or 'verify'.")
        elif k == "uses_http" and details["features"]["uses_http"]:
            msgs.append("The URL uses HTTP instead of HTTPS, meaning the connection is not secure.")
        elif k == "len_url":
            msgs.append("The URL is unusually long, which can be a tactic to hide malicious intent.")
        elif k == "num_subdomains" and details["features"]["num_subdomains"] > 2:
            msgs.append("The URL has an excessive number of subdomains, which can be used to confuse users.")
    # separate redirect message using explicit hop count
    if details.get("redirect_hops", 0) >= 3:
        msgs.append("The URL has multiple redirects, which can be used to obfuscate the final destination.")
    return msgs[:5]

def explain_ml_contributors(contributors: List[Dict]) -> List[str]:
    msgs = []
    for contrib in contributors:
        name = contrib.get("name", "")
        val = contrib.get("value", 0)
        direction = "increases" if val > 0 else "decreases"
        val_abs = abs(val)
        if name == "num_digits":
            msgs.append(f"The URL contains {int(val_abs)} digits, which {direction} the risk.")
        elif name == "uses_http":
            msgs.append(f"The URL uses HTTP (not HTTPS), which {direction} the risk.")
        elif name == "len_url":
            msgs.append(f"The URL length contributes {val_abs:.2f} to the risk, which {direction} the risk.")
        elif name == "tld_len":
            msgs.append(f"The length of the top-level domain contributes {val_abs:.2f} to the risk, which {direction} the risk.")
        elif name == "num_specials":
            msgs.append(f"The number of special characters contributes {val_abs:.2f} to the risk, which {direction} the risk.")
        else:
            msgs.append(f"The feature '{name}' contributes {val_abs:.2f} to the risk, which {direction} the risk.")
    return msgs
