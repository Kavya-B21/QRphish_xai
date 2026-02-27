
import requests
from urllib.parse import urlparse, urlunparse

def normalize_url(url: str) -> str:
    try:
        p = urlparse(url.strip())
        scheme = p.scheme or "http"
        netloc = p.netloc.lower()
        path = p.path or "/"
        return urlunparse((scheme, netloc, path, "", "", ""))
    except Exception:
        return url

def resolve_redirects(url: str, max_hops: int = 5, timeout: float = 8.0):
    """Follow redirects (HEAD then GET fallback) and return final URL and hop count."""
    current = url
    hops = 0
    session = requests.Session()
    session.max_redirects = max_hops
    try:
        resp = session.head(current, allow_redirects=True, timeout=timeout)
        final = resp.url
        hops = len(resp.history)
        if hops == 0 and resp.is_redirect:
            hops = 1
        return final, hops
    except Exception:
        # fallback GET
        try:
            resp = session.get(current, allow_redirects=True, timeout=timeout)
            return resp.url, len(resp.history)
        except Exception:
            return current, hops
