"""Entity type catalog + value normalization / type detection.

Every type carries display metadata the UI needs: icon, color, vis-network
shape, and palette group. Type ids are stable strings used in the DB.
"""
from __future__ import annotations

import ipaddress
import re

# ---------------------------------------------------------------- type catalog

ENTITY_TYPES = [
    # people & social
    {"id": "person",          "name": "Person",           "icon": "👤", "color": "#ef4444", "shape": "circle",   "group": "People & Social"},
    {"id": "username",        "name": "Username",         "icon": "🏷️", "color": "#f97316", "shape": "circle",   "group": "People & Social"},
    {"id": "socialprofile",   "name": "Social Profile",   "icon": "🌐", "color": "#ec4899", "shape": "circle",   "group": "People & Social"},
    {"id": "organization",    "name": "Organization",     "icon": "🏢", "color": "#f59e0b", "shape": "hexagon",  "group": "People & Social"},
    # contact
    {"id": "emailaddress",    "name": "Email Address",    "icon": "✉️", "color": "#eab308", "shape": "circle",   "group": "Contact"},
    {"id": "phonenumber",     "name": "Phone Number",     "icon": "☎️", "color": "#a855f7", "shape": "circle",   "group": "Contact"},
    # domain & dns
    {"id": "domainname",      "name": "Domain Name",      "icon": "🌍", "color": "#3b82f6", "shape": "box",      "group": "Domain & DNS"},
    {"id": "hostname",        "name": "DNS Name",         "icon": "🔗", "color": "#60a5fa", "shape": "box",      "group": "Domain & DNS"},
    {"id": "nameserver",      "name": "Name Server",      "icon": "NS", "color": "#0ea5e9", "shape": "box",      "group": "Domain & DNS"},
    {"id": "mailserver",      "name": "Mail Server",      "icon": "MX", "color": "#14b8a6", "shape": "box",      "group": "Domain & DNS"},
    {"id": "txtrecord",       "name": "TXT Record",       "icon": "TXT", "color": "#a3a3a3", "shape": "box",     "group": "Domain & DNS"},
    # infrastructure
    {"id": "ipv4address",     "name": "IPv4 Address",     "icon": "🖥", "color": "#06b6d4", "shape": "diamond",  "group": "Infrastructure"},
    {"id": "ipv6address",     "name": "IPv6 Address",     "icon": "🖥", "color": "#0e7490", "shape": "diamond",  "group": "Infrastructure"},
    {"id": "netblock",        "name": "Netblock",         "icon": "▦", "color": "#64748b", "shape": "box",      "group": "Infrastructure"},
    {"id": "asnumber",        "name": "AS Number",        "icon": "AS", "color": "#475569", "shape": "box",      "group": "Infrastructure"},
    {"id": "port",            "name": "Port",             "icon": "⇄", "color": "#0891b2", "shape": "box",      "group": "Infrastructure"},
    # web
    {"id": "website",         "name": "Website",          "icon": "🕸", "color": "#22c55e", "shape": "diamond",  "group": "Web"},
    {"id": "keyword",         "name": "Keyword",          "icon": "#",  "color": "#ca8a04", "shape": "circle",   "group": "Web"},
    {"id": "certificate",     "name": "Certificate",      "icon": "📜", "color": "#10b981", "shape": "hexagon",  "group": "Web"},
    # location
    {"id": "location",        "name": "Location",         "icon": "📍", "color": "#84cc16", "shape": "circle",   "group": "Location"},
    # crypto & data
    {"id": "bitcoinaddress",  "name": "Bitcoin Address",  "icon": "₿",  "color": "#f7931a", "shape": "circle",   "group": "Crypto & Data"},
    {"id": "hash",            "name": "Hash",             "icon": "#️⃣", "color": "#71717a", "shape": "circle",   "group": "Crypto & Data"},
    # other
    {"id": "document",        "name": "Document",         "icon": "📄", "color": "#94a3b8", "shape": "box",      "group": "Other"},
]

BY_ID = {t["id"]: t for t in ENTITY_TYPES}
GROUPS = ["People & Social", "Contact", "Domain & DNS", "Infrastructure",
          "Web", "Location", "Crypto & Data", "Other"]

# types whose values are case-insensitive (stored lowercased)
_LOWER = {"domainname", "hostname", "nameserver", "mailserver", "emailaddress",
          "username", "socialprofile", "organization"}


def normalize(type_id: str, value: str) -> str:
    """Canonical form of a value for a type — used for dedup + display."""
    v = str(value).strip()
    if type_id in _LOWER:
        v = v.lower().lstrip("@").rstrip(".")
    elif type_id == "website":
        if v and not re.match(r"^https?://", v):
            v = "https://" + v
        v = v.rstrip("/")
    elif type_id in ("asnumber",):
        m = re.match(r"^AS\s*(\d+)$", v, re.I)
        v = "AS" + m.group(1) if m else v.upper()
    return v


_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9\-]*[a-z0-9])?\.)+[a-z]{2,}$", re.I)
_BTC_RE = re.compile(r"^(bc1[a-z0-9]{25,90}|[13][a-km-zA-HJ-NP-Z1-9]{25,39})$")
_HEX_RE = {32: "MD5", 40: "SHA-1", 48: "SHA-384?", 56: "?", 64: "SHA-256", 128: "SHA-512?"}


def detect(value: str) -> tuple[str | None, str]:
    """Best-effort entity type detection from a raw value (smart-add).

    Returns (type_id or None, normalized_value).
    """
    v = str(value).strip()
    if not v:
        return None, ""
    if _EMAIL_RE.match(v):
        return "emailaddress", normalize("emailaddress", v)
    try:
        ip = ipaddress.ip_address(v)
        return ("ipv4address" if ip.version == 4 else "ipv6address"), v
    except ValueError:
        pass
    if re.match(r"^https?://", v):
        return "website", normalize("website", v)
    m = re.match(r"^AS\s*(\d+)$", v, re.I)
    if m:
        return "asnumber", normalize("asnumber", v)
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$", v):
        return "netblock", v
    low = v.lower()
    if low in _HEX_RE:
        return "hash", low
    if _BTC_RE.match(v):
        return "bitcoinaddress", v
    if _DOMAIN_RE.match(v) and " " not in v:
        return "domainname", normalize("domainname", v)
    if re.match(r"^\+?[\d\s().\-]{7,20}$", v):
        return "phonenumber", v
    if re.match(r"^[A-Za-z0-9._\-]{2,64}$", v):
        return "username", normalize("username", v)
    return None, v


def type_meta(type_id: str) -> dict:
    return BY_ID.get(type_id, {"id": type_id, "name": type_id, "icon": "?",
                               "color": "#94a3b8", "shape": "circle", "group": "Other"})