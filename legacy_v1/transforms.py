"""mimic transform engine — key-free OSINT transforms + optional Shodan.

Each transform takes (entity_type, value) and returns:
    {"results": [{"node": {...}, "label": str, "from": seed_id}],
     "summary": str, "error": str|None}
Nodes are {type, value, id, meta}. The server fills "from" with the seed id.
"""
from __future__ import annotations

import concurrent.futures as cf
import hashlib
import os
import re
import subprocess
from urllib.parse import urlparse

import dns.resolver
import dns.reversename
import phonenumbers
import requests

UA = {"User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) mimic/1.0"}

# Bounded DNS resolver so no transform can hang the graph.
_RESOLVER = dns.resolver.Resolver()
_RESOLVER.timeout = 2.5
_RESOLVER.lifetime = 5


def nid(entity_type: str, value: str) -> str:
    return f"{entity_type.strip().lower()}:{str(value).strip().lower()}"


def node(entity_type: str, value, **meta) -> dict:
    value = str(value)
    return {"type": entity_type, "value": value, "id": nid(entity_type, value), "meta": meta}


def result(nd: dict, label: str) -> dict:
    return {"node": nd, "label": label}


def _query(name: str, rdtype: str) -> list[str]:
    try:
        return [str(r) for r in _RESOLVER.resolve(name, rdtype)]
    except Exception:
        return []


# ---------------------------------------------------------------- profiles
PROBE_SITES = [
    ("github", "https://github.com/{u}"),
    ("gitlab", "https://gitlab.com/{u}"),
    ("npm", "https://www.npmjs.com/~{u}"),
    ("dockerhub", "https://hub.docker.com/v2/users/{u}/"),
    ("reddit", "https://www.reddit.com/user/{u}/about.json"),
    ("hackernews", "https://hacker-news.firebaseio.com/v0/user/{u}.json"),
    ("medium", "https://medium.com/@{u}"),
    ("twitch", "https://www.twitch.tv/{u}"),
    ("pastebin", "https://pastebin.com/u/{u}"),
    ("keybase", "https://keybase.io/{u}"),
    ("linktree", "https://linktr.ee/{u}"),
]


def _probe(site: str, tmpl: str, username: str):
    url = tmpl.format(u=username)
    try:
        r = requests.get(url, headers=UA, timeout=8, allow_redirects=True)
        if r.status_code == 200:
            return {"site": site, "url": url}
    except requests.RequestException:
        pass
    return None


def profiles_quick(entity_type: str, value: str) -> dict:
    username = value.strip().lstrip("@")
    results = []
    with cf.ThreadPoolExecutor(max_workers=8) as ex:
        futs = [ex.submit(_probe, s, t, username) for s, t in PROBE_SITES]
        for f in cf.as_completed(futs):
            hit = f.result()
            if hit:
                results.append(result(
                    node("profile", hit["url"], site=hit["site"], source="quick-probe"),
                    f"profile on {hit['site']}"))
    return {"results": results, "summary": f"probed {len(PROBE_SITES)} key-free sites"}


def sherlock_full(entity_type: str, value: str) -> dict:
    """Full sweep using the installed sherlock binary (~300+ sites)."""
    username = value.strip().lstrip("@")
    try:
        p = subprocess.run(["sherlock", username, "--timeout", "10"],
                           capture_output=True, text=True, timeout=300)
        out = p.stdout + p.stderr
    except subprocess.TimeoutExpired:
        return {"results": [], "error": "sherlock timed out after 300s"}
    except FileNotFoundError:
        return {"results": [], "error": "sherlock binary not found on PATH"}
    urls = set()
    for u in re.findall(r"https?://[^\s\[\]()\"']+", out):
        u = u.rstrip(".,;:")
        if "twitter.com" in u:  # sherlock prints X/Twitter lines unreliably
            continue
        urls.add(u)
    results = []
    for u in sorted(urls):
        site = urlparse(u).netloc or "unknown"
        results.append(result(node("profile", u, site=site, source="sherlock"),
                              f"profile on {site}"))
    return {"results": results, "summary": f"{len(results)} profiles via sherlock"}


# -------------------------------------------------------------------- email
def gravatar_lookup(entity_type: str, value: str) -> dict:
    email = value.strip().lower()
    results = []
    md5 = hashlib.md5(email.encode()).hexdigest()
    try:
        r = requests.get(f"https://www.gravatar.com/avatar/{md5}?d=404",
                         headers=UA, timeout=8)
        if r.status_code == 200:
            results.append(result(
                node("profile", f"https://www.gravatar.com/avatar/{md5}",
                     source="gravatar", email=email),
                "gravatar account exists"))
    except requests.RequestException:
        pass
    local = email.split("@")[0]
    parts = [p for p in re.split(r"[._\-]+", local) if p]
    cands = {local, re.sub(r"[^a-z0-9]", "", local)}
    if len(parts) >= 2:
        cands.add(parts[0] + parts[-1])
        cands.add(parts[0][0] + parts[-1])
    for c in sorted(cands):
        if c:
            results.append(result(node("username", c, suggested=True, from_email=email),
                                  "suggested username (unverified)"))
    return {"results": results}


# ------------------------------------------------------------------- domain
def dns_records(entity_type: str, value: str) -> dict:
    domain = value.strip().lower().rstrip(".")
    results = []
    for rd in ("A", "AAAA"):
        for r in _query(domain, rd):
            t = "ipv4" if rd == "A" else "ipv6"
            results.append(result(node(t, r, via=domain), f"{rd} record"))
    for rd, role in (("MX", "mail"), ("NS", "nameserver"), ("CNAME", "cname")):
        for r in _query(domain, rd):
            target = r.split()[-1].rstrip(".")
            results.append(result(node("hostname", target, role=role, domain=domain),
                                  f"{rd} → {role}"))
    txt = [t.strip('"') for t in _query(domain, "TXT")]
    summary = f"TXT: {' | '.join(txt)}" if txt else ""
    return {"results": results, "summary": summary}


def crtsh_subdomains(entity_type: str, value: str) -> dict:
    domain = value.strip().lower()
    params = {"q": f"%.{domain}", "output": "json"}
    rows, last_err = None, "unknown error"
    for _attempt in range(2):  # crt.sh is slow and intermittently busy
        try:
            r = requests.get("https://crt.sh/", params=params, timeout=60, headers=UA)
            if r.status_code != 200:
                last_err = f"HTTP {r.status_code} (service busy?)"
                continue
            rows = r.json()
            break
        except Exception as e:
            last_err = f"{type(e).__name__}: {e}"
    if rows is None:
        return {"results": [], "error": f"crt.sh lookup failed after retries: {last_err}"}
    subs = set()
    for row in rows if isinstance(rows, list) else []:
        for name in str(row.get("name_value", "")).splitlines():
            name = name.strip().lower().lstrip("*.")
            if name.endswith("." + domain) and "*" not in name:
                subs.add(name)
    results = [result(node("domain", s, source="crt.sh", parent=domain),
                      "subdomain (certificate transparency)")
               for s in sorted(subs)[:100]]
    return {"results": results,
            "summary": f"{len(subs)} unique subdomains in CT logs (showing up to 100)"}


# ---------------------------------------------------------------------- ip
def ip_info(entity_type: str, value: str) -> dict:
    ip = value.strip()
    results = []
    try:
        rev = str(dns.reversename.from_address(ip))
        for h in _query(rev, "PTR"):
            results.append(result(node("hostname", h.rstrip("."), role="ptr", ip=ip),
                                  "reverse DNS (PTR)"))
    except Exception:
        pass
    try:
        r = requests.get(f"http://ip-api.com/json/{ip}",
                         params={"fields": "status,country,countryCode,city,isp,org,as,timezone"},
                         timeout=10, headers=UA)
        d = r.json()
        if d.get("status") == "success":
            if d.get("countryCode"):
                results.append(result(node("region", d["country"], code=d["countryCode"], ip=ip),
                                      "geolocation"))
            if d.get("city"):
                results.append(result(node("region", d["city"], kind="city", ip=ip), "city"))
            seen = set()
            for k in ("org", "isp", "as"):
                v = d.get(k)
                if v and str(v).lower() not in seen:
                    seen.add(str(v).lower())
                    results.append(result(node("org", str(v), ip=ip), "network info"))
            return {"results": results, "summary": f"timezone: {d.get('timezone', '?')}"}
        return {"results": results, "error": f"ip-api: {d.get('message', 'failed')}"}
    except Exception as e:
        return {"results": results, "error": f"ip-api lookup failed: {e}"}


def shodan_enabled() -> bool:
    return bool(os.environ.get("SHODAN_API_KEY"))


def shodan_host(entity_type: str, value: str) -> dict:
    key = os.environ.get("SHODAN_API_KEY")
    if not key:
        return {"results": [], "error": "SHODAN_API_KEY not set"}
    ip = value.strip()
    try:
        r = requests.get(f"https://api.shodan.io/shodan/host/{ip}",
                         params={"key": key}, timeout=20, headers=UA)
        d = r.json()
        if "error" in d:
            return {"results": [], "error": f"shodan: {d['error']}"}
    except Exception as e:
        return {"results": [], "error": f"shodan lookup failed: {e}"}
    results = []
    for field in ("org", "isp"):
        if d.get(field):
            results.append(result(node("org", str(d[field]), ip=ip, source="shodan"),
                                  "shodan host info"))
    if d.get("country_name"):
        results.append(result(node("region", str(d["country_name"]), ip=ip, source="shodan"),
                              "shodan geolocation"))
    for h in (d.get("hostnames") or [])[:10]:
        results.append(result(node("hostname", h, ip=ip, source="shodan"), "shodan hostname"))
    for p in sorted(d.get("ports") or [])[:20]:
        results.append(result(node("port", str(p), ip=ip, source="shodan"), "open port"))
    return {"results": results, "summary": f"shodan host record for {ip}"}


# ------------------------------------------------------------------- phone
_NT_NAMES = {v: k.replace("_", " ").lower()
             for k, v in vars(phonenumbers.PhoneNumberType).items() if isinstance(v, int)}


def phone_info(entity_type: str, value: str) -> dict:
    num = value.strip()
    try:
        p = phonenumbers.parse(num, None)
    except phonenumbers.NumberParseException as e:
        return {"results": [], "error": f"unparseable phone number: {e}"}
    valid = phonenumbers.is_valid_number(p)
    region = phonenumbers.region_code_for_number(p) or "?"
    ntype = _NT_NAMES.get(int(phonenumbers.number_type(p)), "unknown")
    fmt = phonenumbers.format_number(p, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
    e164 = phonenumbers.format_number(p, phonenumbers.PhoneNumberFormat.E164)
    summary = f"valid={valid}; type={ntype}; region={region}; intl={fmt}; e164={e164}"
    results = [result(node("region", region, kind="phone-region", phone=num), "number region")]
    return {"results": results, "summary": summary}


# ------------------------------------------------------------------- person
def domain_guess(entity_type: str, value: str) -> dict:
    name = value.strip().lower()
    parts = [p for p in re.split(r"[\s._\-]+", name) if p]
    if not parts:
        return {"results": [], "error": "empty name"}
    stems = set()
    if len(parts) >= 2:
        first, last = parts[0], parts[-1]
        stems |= {first + last, first + "." + last, first[0] + last, last + first[0]}
    stems |= {name.replace(" ", ""), name.replace(" ", ".")}
    tlds = ("com", "net", "org", "io", "dev", "co", "info", "me")
    results, tried = [], 0
    for s in sorted(stems)[:6]:
        for tld in tlds:
            if tried >= 24:
                break
            d = f"{s}.{tld}"
            tried += 1
            if _query(d, "A"):
                results.append(result(node("domain", d, guessed_from=name),
                                      "DNS resolves (guess)"))
    return {"results": results, "summary": f"DNS-checked {tried} candidate domains"}


# ---------------------------------------------------------------- registry
REGISTRY = [
    {"id": "profiles_quick", "name": "Quick profile probe", "type_in": "username",
     "desc": f"probe {len(PROBE_SITES)} well-known sites (key-free, fast)"},
    {"id": "sherlock_full", "name": "Full sherlock sweep", "type_in": "username",
     "desc": "run installed sherlock across 300+ sites (slow)"},
    {"id": "gravatar_lookup", "name": "Gravatar + username ideas", "type_in": "email",
     "desc": "gravatar account check and unverified username suggestions"},
    {"id": "dns_records", "name": "DNS records", "type_in": "domain",
     "desc": "A/AAAA/MX/NS/CNAME lookups, TXT summary"},
    {"id": "crtsh_subdomains", "name": "CT-log subdomains", "type_in": "domain",
     "desc": "subdomains from crt.sh certificate transparency"},
    {"id": "ip_info", "name": "IP geo + reverse DNS", "type_in": "ipv4",
     "desc": "geolocation, ISP/AS via ip-api and PTR record"},
    {"id": "shodan_host", "name": "Shodan host record", "type_in": "ipv4",
     "desc": "open ports, hostnames, org for an IP", "needs_key": True},
    {"id": "phone_info", "name": "Phone validation", "type_in": "phone",
     "desc": "offline validity, region, type, formats (libphonenumber)"},
    {"id": "domain_guess", "name": "Guess domains from name", "type_in": "person",
     "desc": "generate candidate domains from a person name and DNS-check them"},
]

TRANSFORMS = {r["id"]: f for r, f in zip(REGISTRY, [
    profiles_quick, sherlock_full, gravatar_lookup, dns_records, crtsh_subdomains,
    ip_info, shodan_host, phone_info, domain_guess,
])}
