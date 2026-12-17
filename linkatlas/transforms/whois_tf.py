"""WHOIS & registration transforms — raw WHOIS via IANA referrals (cached
24h), domain age, registrant emails, TLD info, similar-domain guessing."""
from __future__ import annotations

import concurrent.futures as cf
import re
from datetime import datetime, timezone

import dns.resolver

from .. import db, net
from . import R, tf

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_YEAR_RE = re.compile(r"\b(19|20)\d{2}\b")
_DATE_FORMATS = ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d",
                 "%Y.%m.%d", "%d.%m.%Y", "%Y/%m/%d", "%d-%b-%Y", "%d-%b-%y",
                 "%b %d %Y", "%d %b %Y")

# curated TLD table (ccTLD → country; gTLD → purpose)
TLD_TABLE = {
    "com": ("gTLD", "commercial"), "net": ("gTLD", "network"), "org": ("gTLD", "organizations"),
    "info": ("gTLD", "general"), "io": ("ccTLD", "British Indian Ocean Territory"),
    "co": ("ccTLD", "Colombia"), "ai": ("ccTLD", "Anguilla"), "me": ("ccTLD", "Montenegro"),
    "tv": ("ccTLD", "Tuvalu"), "cc": ("ccTLD", "Cocos Islands"), "dev": ("gTLD", "developers"),
    "app": ("gTLD", "applications"), "xyz": ("gTLD", "general"), "online": ("gTLD", "general"),
    "site": ("gTLD", "websites"), "tech": ("gTLD", "technology"), "store": ("gTLD", "retail"),
    "uk": ("ccTLD", "United Kingdom"), "co.uk": ("ccTLD", "United Kingdom"),
    "de": ("ccTLD", "Germany"), "fr": ("ccTLD", "France"), "jp": ("ccTLD", "Japan"),
    "au": ("ccTLD", "Australia"), "ca": ("ccTLD", "Canada"), "nl": ("ccTLD", "Netherlands"),
    "se": ("ccTLD", "Sweden"), "no": ("ccTLD", "Norway"), "ch": ("ccTLD", "Switzerland"),
    "at": ("ccTLD", "Austria"), "be": ("ccTLD", "Belgium"), "it": ("ccTLD", "Italy"),
    "es": ("ccTLD", "Spain"), "pl": ("ccTLD", "Poland"), "ru": ("ccTLD", "Russia"),
    "br": ("ccTLD", "Brazil"), "in": ("ccTLD", "India"), "cn": ("ccTLD", "China"),
    "kr": ("ccTLD", "South Korea"), "sg": ("ccTLD", "Singapore"), "hk": ("ccTLD", "Hong Kong"),
    "tw": ("ccTLD", "Taiwan"), "nz": ("ccTLD", "New Zealand"), "za": ("ccTLD", "South Africa"),
    "ie": ("ccTLD", "Ireland"), "fi": ("ccTLD", "Finland"), "dk": ("ccTLD", "Denmark"),
    "cz": ("ccTLD", "Czechia"), "gr": ("ccTLD", "Greece"), "pt": ("ccTLD", "Portugal"),
    "ro": ("ccTLD", "Romania"), "hu": ("ccTLD", "Hungary"), "il": ("ccTLD", "Israel"),
    "ae": ("ccTLD", "UAE"), "sa": ("ccTLD", "Saudi Arabia"), "tr": ("ccTLD", "Turkey"),
    "mx": ("ccTLD", "Mexico"), "ar": ("ccTLD", "Argentina"), "cl": ("ccTLD", "Chile"),
    "pe": ("ccTLD", "Peru"), "ua": ("ccTLD", "Ukraine"), "kz": ("ccTLD", "Kazakhstan"),
    "eu": ("ccTLD", "European Union"), "asia": ("gTLD", "regional"), "biz": ("gTLD", "business"),
    "wiki": ("gTLD", "knowledge"), "sh": ("ccTLD", "St. Helena"), "ly": ("ccTLD", "Libya"),
    "gg": ("ccTLD", "Guernsey"), "so": ("ccTLD", "Somalia"), "to": ("ccTLD", "Tonga"),
}


def whois_cached(domain: str, ttl: float = 86400) -> tuple[str | None, str | None]:
    """WHOIS text with 24h SQLite cache. Returns (text, error)."""
    key = net.cache_key("whois", domain.lower())
    hit = db.cache_get(key)
    if hit is not None:
        return hit, None
    try:
        txt = net.whois(domain)
        db.cache_put(key, txt, ttl)
        return txt, None
    except OSError as e:
        return None, f"whois failed: {e}"


def _parse_date(s: str) -> datetime | None:
    s = s.strip()
    for fmt in _DATE_FORMATS:
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            continue
    m = re.search(r"(\d{4})-(\d{2})-(\d{2})", s)
    if m:
        try:
            return datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        except ValueError:
            return None
    return None


def _fields(txt: str) -> dict:
    return net.parse_whois_fields(txt)


@tf("whois_domain", "WHOIS Details", "WHOIS & Registration", ["domainname"],
    "Full WHOIS record: registrar, dates, name servers, status, contacts.",
    level=2, source="WHOIS (IANA referral)", )
def whois_domain(value, ctx):
    txt, err = whois_cached(value)
    if err:
        return {"results": [], "error": err}
    f = _fields(txt)
    out = []
    registrar = (f.get("registrar") or [""])[0][:100]
    if registrar and not registrar.lower().startswith(("http", "whois")):
        out.append(R("organization", registrar, role="registrar", domain=value))
    for ns in (f.get("name server") or [])[:8]:
        out.append(R("nameserver", ns.lower().rstrip("."), domain=value))
    emails = list(dict.fromkeys(_EMAIL_RE.findall(txt)))[:5]
    for e in emails:
        out.append(R("emailaddress", e.lower(), role="whois-contact", domain=value))
    created = (f.get("creation date") or f.get("created") or [""])[0]
    expires = (f.get("registry expiry date") or f.get("expiration date") or
               f.get("expires") or [""])[0]
    status = (f.get("domain status") or f.get("status") or [""])[0]
    seed_props = {}
    if registrar:
        seed_props["registrar"] = registrar
    if created:
        seed_props["created"] = created[:40]
    if expires:
        seed_props["expires"] = expires[:40]
    if status:
        seed_props["status"] = status[:60]
    summary = f"registrar={registrar or '?'}"
    if created:
        summary += f" created={created[:24]}"
    if expires:
        summary += f" expires={expires[:24]}"
    return {"results": out, "summary": summary, "seed_props": seed_props}


@tf("domain_age", "Domain Age", "WHOIS & Registration", ["domainname"],
    "Compute domain age in days from the WHOIS creation date.",
    level=2, source="WHOIS")
def domain_age(value, ctx):
    txt, err = whois_cached(value)
    if err:
        return {"results": [], "error": err}
    f = _fields(txt)
    created_s = (f.get("creation date") or f.get("created") or [""])[0]
    dt = _parse_date(created_s)
    if not dt:
        m = _YEAR_RE.search(created_s or txt[:2000])
        if not m:
            return {"results": [], "error": "no creation date in WHOIS record"}
        dt = datetime(int(m.group(0)), 1, 1)
    age = (datetime.now(timezone.utc) - dt.replace(tzinfo=dt.tzinfo or timezone.utc)).days
    return {"results": [], "summary": f"created {dt.date()} — {age} days old (~{age // 365}y)",
            "seed_props": {"domain_age_days": str(age), "domain_created": str(dt.date())}}


@tf("domain_emails", "Registrant Emails", "WHOIS & Registration", ["domainname"],
    "Extract contact emails from the WHOIS record (may be redacted).",
    level=2, source="WHOIS")
def domain_emails(value, ctx):
    txt, err = whois_cached(value, ttl=3600)
    if err:
        return {"results": [], "error": err}
    emails = sorted(set(_EMAIL_RE.findall(txt)))[:10]
    emails = [e for e in emails if not e.lower().endswith(
        (".example", ".domain", ".registry")) and "@" in e]
    return {"results": [R("emailaddress", e.lower(), role="whois", domain=value)
                        for e in emails],
            "summary": f"{len(emails)} email(s) in WHOIS record" if emails
                       else "no emails (registrant data redacted?)"}


@tf("tld_info", "TLD Info", "WHOIS & Registration", ["domainname"],
    "Look up the top-level domain in the curated TLD table.", source="curated table")
def tld_info(value, ctx):
    parts = value.lower().split(".")
    tld2 = ".".join(parts[-2:]) if len(parts) >= 2 else ""
    tld1 = parts[-1] if parts else ""
    info = TLD_TABLE.get(tld2) or TLD_TABLE.get(tld1)
    if not info:
        return {"results": [], "summary": f"TLD .{tld1} not in curated table",
                "seed_props": {"tld": "." + tld1}}
    kind, desc = info
    return {"results": [],
            "summary": f".{tld1} is a {kind}: {desc}",
            "seed_props": {"tld": "." + tld1, "tld_kind": kind, "tld_note": desc}}


@tf("whois_netblock", "Netblock WHOIS", "WHOIS & Registration",
    ["netblock", "ipv4address"],
    "WHOIS for an IP/netblock: owning org, netname, country, abuse contact.",
    level=3, source="WHOIS (IANA referral)")
def whois_netblock(value, ctx):
    ip = value.split("/")[0]
    key = net.cache_key("whoisip", ip)
    txt = db.cache_get(key)
    if txt is None:
        try:
            txt = net.whois(ip)
            db.cache_put(key, txt, 86400)
        except OSError as e:
            return {"results": [], "error": f"whois failed: {e}"}
    f = _fields(txt)
    out = []
    org = (f.get("org-name") or f.get("orgname") or f.get("organization") or f.get("org") or [""])[0][:100]
    netname = (f.get("netname") or [""])[0][:60]
    country = (f.get("country") or [""])[0]
    abuse = ""
    for k in ("abuse-mailbox", "orgabuseemail", "e-mail", "email"):
        if f.get(k):
            abuse = f[k][0]
            break
    if org:
        out.append(R("organization", org, role="netblock-owner", netblock=value))
    if country:
        out.append(R("location", country, kind="country", netblock=value))
    if abuse and "@" in abuse:
        out.append(R("emailaddress", abuse.lower(), role="abuse-contact", netblock=value))
    seed_props = {"netname": netname} if netname else {}
    summary = f"org={org or '?'}" + (f" netname={netname}" if netname else "") + \
              (f" country={country}" if country else "")
    return {"results": out, "summary": summary, "seed_props": seed_props}


def _domain_resolves(d: str) -> bool:
    try:
        r = dns.resolver.Resolver()
        r.timeout = 2.0
        r.lifetime = 3.0
        return bool(r.resolve(d, "A"))
    except Exception:
        return False


@tf("similar_domains", "Similar Domains", "WHOIS & Registration", ["domainname"],
    "Generate typo/variant/TLD-swap candidates and DNS-check the live ones.",
    level=3, source="generated + DNS check", slow=True)
def similar_domains(value, ctx):
    domain = value.lower().strip()
    stem, _, tld = domain.rpartition(".")
    if not stem:
        return {"results": [], "error": "not a domain"}
    cands = set()
    # TLD swaps
    for alt in ("com", "net", "org", "io", "co", "ai", "dev", "app", "info", "me", "xyz", tld):
        if alt and alt != tld:
            cands.add(f"{stem}.{alt}")
    # common typo patterns
    cands.add(stem.replace("-", "") + "." + tld)
    cands.add(stem.replace("-", "") + "-" + stem[-1] + "." + tld)  # doubled last char
    for pre in ("get", "try", "use", "my", "the", "go"):
        cands.add(f"{pre}{stem}.{tld}")
    for suf in ("app", "hq", "io", "now", "hub"):
        cands.add(f"{stem}-{suf}.{tld}")
    cands = sorted(c for c in cands if c != domain)[:28]

    def check(d):
        return d if _domain_resolves(d) else None

    found = []
    with cf.ThreadPoolExecutor(max_workers=12) as ex:
        for r in ex.map(check, cands):
            if r:
                found.append(r)
    return {"results": [R("domainname", d, guessed_from=value) for d in found],
            "summary": f"{len(found)} live candidates from {len(cands)} checked"}