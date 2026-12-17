"""Passive DNS / Certificate Transparency / Website-HTTP transforms.

Sources are all key-free public APIs: crt.sh, CertSpotter, AlienVault OTX,
Hackertarget, Wayback CDX, plus direct TLS and HTTP probes.
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

from .. import net
from . import R, tf


def _host_of(value: str) -> str:
    v = value.strip()
    if re.match(r"^https?://", v):
        v = urlparse(v).netloc or v
    return v.lower().strip(".")


# ------------------------------------------------------- passive DNS / CT

@tf("ct_crtsh", "Certificate Transparency (crt.sh)", "Passive DNS & Certificates",
    ["domainname"],
    "Enumerate subdomains seen in Certificate Transparency logs via crt.sh.",
    level=2, source="crt.sh")
def ct_crtsh(value, ctx):
    domain = _host_of(value)
    txt = net.get_cached("crtsh", "https://crt.sh/", ttl=3600 * 6,
                         params={"q": f"%.{domain}", "output": "json"}, timeout=60)
    if txt is None:
        return {"results": [], "error": "crt.sh unreachable or busy — retry later"}
    import json
    try:
        rows = json.loads(txt)
    except json.JSONDecodeError:
        return {"results": [], "error": "crt.sh returned non-JSON (rate limited?)"}
    subs = set()
    for row in rows if isinstance(rows, list) else []:
        for name in str(row.get("name_value", "")).splitlines():
            name = name.strip().lower().lstrip("*.")
            if name.endswith("." + domain) and "*" not in name:
                subs.add(name)
    subs = sorted(subs)
    return {"results": [R("hostname", s, source="crt.sh", parent=domain) for s in subs[:100]],
            "summary": f"{len(subs)} unique subdomains in CT logs (showing ≤100)"}


@tf("ct_certspotter", "Certificate Transparency (CertSpotter)",
    "Passive DNS & Certificates", ["domainname"],
    "Subdomain issuances from the CertSpotter CT log API.", level=2,
    source="api.certspotter.com")
def ct_certspotter(value, ctx):
    domain = _host_of(value)
    data, err = net.get_json_cached(
        "certspotter", "https://api.certspotter.com/v1/issuances", ttl=3600 * 6,
        params={"domain": domain, "include_subdomains": "true", "expand": "dns_names"},
        timeout=30)
    if err:
        return {"results": [], "error": f"certspotter: {err}"}
    subs = set()
    for row in data if isinstance(data, list) else []:
        for name in row.get("dns_names") or []:
            name = str(name).lower().lstrip("*.")
            if name.endswith("." + domain) and name != domain:
                subs.add(name)
    subs = sorted(subs)
    return {"results": [R("hostname", s, source="certspotter", parent=domain) for s in subs[:100]],
            "summary": f"{len(subs)} subdomains via CertSpotter"}


@tf("passive_otx", "Passive DNS (AlienVault OTX)", "Passive DNS & Certificates",
    ["domainname"],
    "Historical DNS resolutions (hostname↔IP pairs with first/last seen) from OTX.",
    level=2, source="otx.alienvault.com", needs_key="otx_api_key (optional — key-free tier now returns 403)")
def passive_otx(value, ctx):
    domain = _host_of(value)
    url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns"
    hdrs = {}
    otx_key = (ctx.get("settings") or {}).get("otx_api_key", "")
    if otx_key:
        hdrs["X-OTX-API-Key"] = otx_key
    data, err = net.get_json_cached("otx", url, ttl=3600 * 6, timeout=30, headers=hdrs or None)
    if err:
        return {"results": [], "error": f"otx: {err}"}
    hosts, ips = {}, {}
    for row in (data.get("passive_dns") or []) if isinstance(data, dict) else []:
        h = str(row.get("hostname", "")).lower().rstrip(".")
        a = str(row.get("address", "")).strip()
        last = str(row.get("last", ""))[:10]
        if h and h.endswith("." + domain) and h != domain:
            hosts[h] = last or hosts.get(h, "")
        if a:
            ips[a] = last or ips.get(a, "")
    out = [R("hostname", h, source="otx", last_seen=ls) for h, ls in sorted(hosts.items())][:60]
    out += [R("ipv4address", ip, source="otx", last_seen=ls) for ip, ls in sorted(ips.items())][:40]
    return {"results": out, "summary": f"OTX passive DNS: {len(hosts)} hostnames, {len(ips)} IPs"}


@tf("passive_hackertarget", "Subdomains (Hackertarget)", "Passive DNS & Certificates",
    ["domainname"],
    "hostsearch API — hostname/IP pairs from Hackertarget (rate-limited free tier).",
    level=2, source="api.hackertarget.com")
def passive_hackertarget(value, ctx):
    domain = _host_of(value)
    txt = net.get_cached("hackertarget", f"https://api.hackertarget.com/hostsearch/?q={domain}",
                         ttl=3600 * 6, timeout=20)
    if txt is None:
        return {"results": [], "error": "hackertarget unreachable"}
    if "error" in txt.lower() or "limit" in txt.lower():
        return {"results": [], "error": f"hackertarget: {txt.strip()[:120]}"}
    out = []
    for line in txt.strip().splitlines():
        if "," not in line:
            continue
        host, ip = [x.strip() for x in line.split(",", 1)]
        if host:
            out.append(R("hostname", host.lower(), source="hackertarget"))
        if ip:
            out.append(R("ipv4address", ip, source="hackertarget"))
    return {"results": out[:120], "summary": f"{len(out)} records from Hackertarget"}


@tf("wayback_cdx", "Wayback CDX (History)", "Passive DNS & Certificates",
    ["domainname", "website"],
    "Historical URLs from the Wayback Machine CDX API — old hostnames and paths.",
    level=3, source="web.archive.org", slow=True)
def wayback_cdx(value, ctx):
    domain = _host_of(value)
    url = ("http://web.archive.org/cdx/search/cdx",
           {"url": f"*.{domain}" if domain.startswith("www.") else f"*{domain}",
            "output": "json", "fl": "original,timestamp", "collapse": "urlkey",
            "limit": "300"})
    txt = net.get_cached("wayback", url[0], ttl=3600 * 12, params=url[1], timeout=45)
    if txt is None:
        return {"results": [], "error": "wayback CDX unreachable or slow — retry"}
    import json
    try:
        rows = json.loads(txt)
    except json.JSONDecodeError:
        return {"results": [], "error": "wayback returned non-JSON"}
    hosts = {}
    for row in rows[1:] if isinstance(rows, list) and len(rows) > 1 else []:
        try:
            original, ts = row[0], str(row[1])
        except (IndexError, TypeError):
            continue
        h = urlparse("http://" + original if "://" not in original else original).netloc
        h = h.lower().strip()
        if h and h not in hosts:
            hosts[h] = ts[:4]
    out = [R("hostname", h, source="wayback", first_seen=y) for h, y in sorted(hosts.items())][:80]
    return {"results": out, "summary": f"{len(out)} historical hostnames via Wayback CDX"}


@tf("cert_details", "TLS Certificate", "Passive DNS & Certificates",
    ["website", "hostname", "ipv4address", "domainname"],
    "Fetch and parse the live TLS certificate (issuer, validity, SANs, fingerprint).",
    level=2, source="openssl s_client")
def cert_details(value, ctx):
    host = _host_of(value)
    cert = net.tls_cert(host)
    if not cert:
        return {"results": [], "error": f"no TLS certificate retrievable from {host}:443"}
    fp = cert["sha256_fingerprint"].replace(":", "").lower()
    props = {"host": host, "subject": cert["subject"][:200], "issuer": cert["issuer"][:200],
             "not_before": cert["not_before"], "not_after": cert["not_after"],
             "sans": ", ".join(cert["sans"][:20])[:400], "sha256": fp}
    return {"results": [R("certificate", fp or f"cert:{host}", **props)],
            "summary": f"issuer={cert['issuer'][:80]} valid→{cert['not_after'][:24]} "
                       f"SANs={len(cert['sans'])}"}


# ---------------------------------------------------------- website / HTTP

@tf("http_fetch", "HTTP Fetch (title/headers)", "Website & HTTP", ["website"],
    "Fetch the page: title, server header, status, size — stored as page props.",
    level=1, source="direct HTTP")
def http_fetch(value, ctx):
    info = net.http_head_info(value)
    if not info:
        return {"results": [], "error": "fetch failed or HTTP error status"}
    return {"results": [],
            "summary": f"HTTP {info['status']} — title: {info['title'] or '(none)'} | "
                       f"server: {info['server'] or '?'} | {info['length']} bytes",
            "seed_props": {"http_title": info["title"], "http_server": info["server"],
                           "http_status": str(info["status"]),
                           "http_final_url": info["final_url"]}}


@tf("http_meta", "Meta Keywords & Description", "Website & HTTP", ["website"],
    "Extract <meta> keywords/description/og tags and the generator into keyword nodes.",
    level=2, source="direct HTTP")
def http_meta(value, ctx):
    info = net.http_head_info(value)
    if not info:
        return {"results": [], "error": "fetch failed"}
    html = info["html"]
    out = []
    for m in re.finditer(r"<meta[^>]+>", html, re.I):
        tag = m.group(0)
        name_m = re.search(r"(?:name|property)=[\"']([^\"']+)[\"']", tag, re.I)
        content_m = re.search(r"content=[\"']([^\"']*)[\"']", tag, re.I)
        if not (name_m and content_m):
            continue
        name, content = name_m.group(1).lower(), content_m.group(1).strip()
        if name in ("keywords",) and content:
            for kw in re.split(r"[,;]", content):
                kw = kw.strip()[:60]
                if kw and kw.lower() not in {o["value"].lower() for o in out}:
                    out.append(R("keyword", kw, kind="meta-keyword", page=value))
        elif name in ("description", "og:title", "og:site_name", "generator"):
            if content:
                out.append(R("keyword", content[:120], kind=f"meta-{name}", page=value))
    return {"results": out[:20], "summary": f"{len(out)} meta elements extracted"}


_TECH_MARKERS = [
    (r"x-powered-by[^>]*?nginx|server[^>]*?nginx", "nginx"),
    (r"server[^>]*?apache", "Apache"),
    (r"server[^>]*?cloudflare|cf-ray", "Cloudflare"),
    (r"x-powered-by[^>]*?php|php-version", "PHP"),
    (r"x-aspnet-version|x-aspnetmvc-version", "ASP.NET"),
    (r"x-generator[^>]*?wordpress|wp-content/|wp-includes/", "WordPress"),
    (r"drupal", "Drupal"), (r"joomla", "Joomla"),
    (r"__next|next/dist", "Next.js"), (r"nuxt", "Nuxt"),
    (r"react(\.prod|\.development)?\.js|data-reactroot", "React"),
    (r"vue(\.min)?\.js|data-v-", "Vue.js"), (r"angular(\.min)?\.js", "Angular"),
    (r"jquery", "jQuery"), (r"bootstrap", "Bootstrap"),
    (r"tailwind", "Tailwind CSS"), (r"shopify", "Shopify"),
    (r"hubspot|hs-scripts", "HubSpot"), (r"google-analytics|gtag\(", "Google Analytics"),
    (r"googletagmanager|gtm\.js", "Google Tag Manager"),
    (r"express|x-powered-by: express", "Express"),
    (r"django", "Django"), (r"rails asset", "Ruby on Rails"), (r"laravel", "Laravel"),
    (r"fonts.googleapis", "Google Fonts"), (r"cloudfront|awsa", "AWS"),
]


@tf("http_tech", "Technology Detection", "Website & HTTP", ["website"],
    "Fingerprint web stack from headers and HTML markers (CMS, frameworks, CDNs, analytics).",
    level=3, source="header/HTML fingerprinting")
def http_tech(value, ctx):
    info = net.http_head_info(value)
    if not info:
        return {"results": [], "error": "fetch failed"}
    blob = (info["server"] + " " + str(info.get("redirects", "")) + " " + info["html"][:100000])
    found = []
    for pattern, tech in _TECH_MARKERS:
        try:
            if re.search(pattern, blob, re.I) and tech not in found:
                found.append(tech)
        except re.error:
            continue
    return {"results": [R("keyword", t, kind="technology", page=value) for t in found[:15]],
            "summary": f"detected: {', '.join(found[:15]) if found else 'nothing distinctive'}"}


@tf("http_redirects", "Redirect Chain", "Website & HTTP", ["website"],
    "Follow redirects hop-by-hop and emit each intermediate URL.", level=2,
    source="direct HTTP")
def http_redirects(value, ctx):
    try:
        r = net.get(value, timeout=12, allow_redirects=True)
    except Exception as e:
        return {"results": [], "error": f"fetch failed: {e}"}
    hops = [f"{h.status_code} {h.url}" for h in r.history]
    if not hops:
        return {"results": [], "summary": "no redirects — direct 200"}
    out = [R("website", h.url if hasattr(h, "url") else str(h), via=value)
           for h in r.history]
    if r.url != value:
        out.append(R("website", r.url, kind="final"))
    return {"results": out[:10], "summary": f"{len(r.history)} redirect hop(s) → {r.url}"}


@tf("http_links", "Outbound Links (Domains)", "Website & HTTP", ["website"],
    "Extract external linked domains from the page HTML (cap 30).", level=2,
    source="direct HTTP")
def http_links(value, ctx):
    info = net.http_head_info(value)
    if not info:
        return {"results": [], "error": "fetch failed"}
    seed_host = urlparse(value).netloc.lower()
    ext = set()
    for m in re.finditer(r"href=[\"'](https?://[^\"'<> ]+)", info["html"], re.I):
        h = urlparse(m.group(1)).netloc.lower().removeprefix("www.")
        if h and h != seed_host.removeprefix("www.") and h.count(".") >= 1:
            ext.add(h)
    out = sorted(ext)[:30]
    return {"results": [R("domainname", d, linked_from=value) for d in out],
            "summary": f"{len(out)} external domains linked from page"}