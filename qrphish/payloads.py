import re
from dataclasses import dataclass, field
from typing import List, Optional

URL_RE = re.compile(r'((?:https?://|ftp://)[^\s]+)', re.I)

@dataclass
class ParsedPayload:
    type: str                 # 'url' | 'wifi' | 'text' | 'calendar'
    primary: Optional[str]    # canonical main string (e.g., URL, SSID, text title)
    raw: str                  # original payload
    urls: List[str] = field(default_factory=list)  # extracted URLs from non-URL payloads
    meta: dict = field(default_factory=dict)       # payload-specific fields

def parse(payload: str) -> ParsedPayload:
    s = payload.strip()
    # URL direct
    if s.lower().startswith(("http://", "https://", "ftp://")):
        return ParsedPayload(type="url", primary=s, raw=payload, urls=[s])
    # WIFI:
    if s.upper().startswith("WIFI:"):
        # WIFI:T:WPA;S:mynetwork;P:mypass;H:true;;
        fields = {}
        for part in s[5:].split(";"):
            if ":" in part:
                k,v = part.split(":",1)
                fields[k.upper()] = v
        ssid = fields.get("S")
        return ParsedPayload(type="wifi", primary=ssid, raw=payload, meta={
            "auth": fields.get("T",""),
            "password": fields.get("P",""),
            "hidden": fields.get("H","false").lower() == "true",
        }, urls=URL_RE.findall(payload))
    # VCALENDAR / VEVENT
    if "BEGIN:VEVENT" in s or "BEGIN:VCALENDAR" in s:
        # crude parse: collect SUMMARY, DESCRIPTION, URL
        meta = {}
        for line in s.splitlines():
            if line.startswith("SUMMARY:"):
                meta["summary"] = line[8:].strip()
            if line.startswith("DESCRIPTION:"):
                meta["description"] = line[12:].strip()
            if line.startswith("URL:"):
                meta["url"] = line[4:].strip()
        urls = []
        if "url" in meta: urls.append(meta["url"])
        urls += URL_RE.findall(meta.get("description",""))
        primary = meta.get("summary") or meta.get("url") or "event"
        return ParsedPayload(type="calendar", primary=primary, raw=payload, urls=urls, meta=meta)
    # Plain text (extract URLs if any)
    urls = URL_RE.findall(s)
    return ParsedPayload(type="text", primary=s[:80], raw=payload, urls=urls, meta={})
