"""IP & Network transforms — geolocation, ASN, netblock, open ports,
combined IP profile, Shodan (optional key), DNSBL listings, AS info."""
from __future__ import annotations

import concurrent.futures as cf
import ipaddress
import re

from .. import net
from . import R, tf

_IPAPI = "http://ip-api.com/json/"
_AS_RE = re.compile(r"^(AS\d+)\s*(.*)$", re.I)


def _ipapi(ip: str) -> dict | None:
    fields = ("status,message,country,countryCode,city,isp,org,as,asname,timezone,"
              "reverse,mobile,proxy,hosting,query")
    data, err = net.get_json_cached("ipapi", f"{_IPAPI}{ip}", ttl=3600,
                                    params={"fields": fields}, timeout=12,
                                    valid=lambda d: d.get("status") == "success")
    if err or not data or data.get("status") != "success":
        return None, err or f"ip-api status: {str(data)[:80]}"
    return data, None


def _asn_nodes(as_field: str, ip: str) -> list[dict]:
    m = _AS_RE.match(as_field or "")
    if not m:
        return []
    return [R("asnumber", m.group(1).upper(), description=m.group(2)[:80], via=ip)]


@tf("ip_geo", "IP Geolocation", "IP & Network", ["ipv4address", "ipv6address"],
    "Country/city/ISP via ip-api.com — emits location + organization nodes.",
    level=1, source="ip-api.com")
def ip_geo(value, ctx):
    ip = value.strip()
    d, err = _ipapi(ip)
    if not d:
        return {"results": [], "error": f"ip-api lookup failed: {err}"}
    out = []
    if d.get("country"):
        out.append(R("location", d["country"], kind="country",
                     country_code=d.get("countryCode", ""), ip=ip))
    if d.get("city") and d["city"] != d.get("country"):
        out.append(R("location", d["city"], kind="city", ip=ip))
    if d.get("isp"):
        out.append(R("organization", str(d["isp"])[:80], kind="isp", ip=ip))
    out += _asn_nodes(str(d.get("as", "")), ip)
    return {"results": out,
            "summary": f"{d.get('city', '?')}, {d.get('country', '?')} — ISP {d.get('isp', '?')} "
                       f"({d.get('asname', '')}) tz={d.get('timezone', '?')}",
            "seed_props": {"ip_country": d.get("countryCode", ""),
                           "ip_city": d.get("city", ""), "ip_isp": str(d.get("isp", ""))[:60],
                           "ip_as": str(d.get("as", "")), "ip_timezone": d.get("timezone", ""),
                           "ip_hosting": "yes" if d.get("hosting") else "no"}}


@tf("ip_asn", "IP → AS Number", "IP & Network", ["ipv4address", "ipv6address"],
    "Resolve the announcing autonomous system for an IP.", level=1,
    source="ip-api.com")
def ip_asn(value, ctx):
    ip = value.strip()
    d, err = _ipapi(ip)
    if not d:
        return {"results": [], "error": f"ip-api lookup failed: {err}"}
    out = _asn_nodes(str(d.get("as", "")), ip)
    if not out:
        return {"results": [], "error": "no AS in ip-api response"}
    return {"results": out, "summary": f"announced by {d.get('as', '')}"}


@tf("ip_netblock", "IP → Netblock + WHOIS", "IP & Network", ["ipv4address"],
    "Compute the /24 netblock and enrich with WHOIS owner info.", level=2,
    source="computed + WHOIS")
def ip_netblock(value, ctx):
    try:
        netw = ipaddress.ip_network(f"{value.strip()}/24", strict=False)
    except ValueError:
        return {"results": [], "error": "invalid IPv4 address"}
    nb = str(netw)
    out = [R("netblock", nb, contains=value.strip())]
    # WHOIS enrichment for the owning org (best effort)
    try:
        from .whois_tf import _fields
        txt = net.whois(value.strip())
        f = _fields(txt)
        org = (f.get("org-name") or f.get("org") or [""])[0][:80]
        country = (f.get("country") or [""])[0]
        if org:
            out.append(R("organization", org, role="netblock-owner", netblock=nb))
        if country:
            out.append(R("location", country, kind="country", netblock=nb))
    except OSError:
        pass
    return {"results": out, "summary": f"netblock {nb} (WHOIS enrichment applied)"}


@tf("ip_open_ports", "Open Ports (common)", "IP & Network", ["ipv4address"],
    "TCP-connect probe of ~24 common service ports.", level=2,
    source="direct TCP probe", slow=True)
def ip_open_ports(value, ctx):
    ip = value.strip()
    open_ports = []
    with cf.ThreadPoolExecutor(max_workers=24) as ex:
        futs = {ex.submit(net.port_open, ip, p): p for p in net.COMMON_PORTS}
        for f in cf.as_completed(futs):
            if f.result():
                open_ports.append(futs[f])
    open_ports.sort()
    return {"results": [R("port", str(p), ip=ip, state="open") for p in open_ports],
            "summary": f"{len(open_ports)} open of {len(net.COMMON_PORTS)} probed"
                       + (f": {open_ports}" if open_ports else "")}


@tf("ip_all", "Full IP Profile", "IP & Network", ["ipv4address", "ipv6address"],
    "PTR + geolocation + ASN + netblock in one pass.", level=3,
    source="ip-api + PTR + WHOIS")
def ip_all(value, ctx):
    ip = value.strip()
    results, parts = [], []
    # PTR
    from .dns_tf import _vals
    import dns.reversename
    try:
        rev = str(dns.reversename.from_address(ip))
        ptrs = _vals(rev, "PTR")
        results += [R("hostname", h, role="ptr", ip=ip) for h in ptrs]
        if ptrs:
            parts.append(f"PTR={ptrs[0]}")
    except Exception:
        pass
    # geo + asn
    d, _err = _ipapi(ip)
    if d:
        results += _asn_nodes(str(d.get("as", "")), ip)
        if d.get("country"):
            results.append(R("location", d["country"], kind="country", ip=ip))
        if d.get("isp"):
            results.append(R("organization", str(d["isp"])[:80], kind="isp", ip=ip))
        parts.append(f"geo={d.get('city', '?')},{d.get('countryCode', '?')}")
    # netblock
    if "." in ip:
        try:
            nb = str(ipaddress.ip_network(f"{ip}/24", strict=False))
            results.append(R("netblock", nb, contains=ip))
            parts.append(f"netblock={nb}")
        except ValueError:
            pass
    seen = set()
    uniq = []
    for r in results:
        k = (r["type"], r["value"])
        if k not in seen:
            seen.add(k)
            uniq.append(r)
    return {"results": uniq[:30], "summary": " | ".join(parts) or "no data returned"}


@tf("shodan_host", "Shodan Host Record", "IP & Network", ["ipv4address"],
    "Shodan internet-cache record: ports, hostnames, org, vulns hints.",
    level=3, source="api.shodan.io", needs_key="shodan_api_key")
def shodan_host(value, ctx):
    key = (ctx.get("settings") or {}).get("shodan_api_key", "")
    if not key:
        return {"results": [], "error": "no Shodan API key — set it in Settings (gear icon)"}
    ip = value.strip()
    try:
        r = net.get(f"https://api.shodan.io/shodan/host/{ip}", params={"key": key}, timeout=20)
        d = r.json()
    except Exception as e:
        return {"results": [], "error": f"shodan: {e}"}
    if "error" in d:
        return {"results": [], "error": f"shodan: {d['error']}"}
    out = []
    for field in ("org", "isp"):
        if d.get(field):
            out.append(R("organization", str(d[field])[:80], ip=ip, source="shodan"))
    if d.get("country_name"):
        out.append(R("location", str(d["country_name"]), ip=ip, source="shodan"))
    for h in (d.get("hostnames") or [])[:10]:
        out.append(R("hostname", h, ip=ip, source="shodan"))
    for p in sorted(d.get("ports") or [])[:20]:
        out.append(R("port", str(p), ip=ip, source="shodan"))
    return {"results": out,
            "summary": f"shodan record: {len(d.get('ports') or [])} ports, "
                       f"last seen {str(d.get('last_seen', '?'))[:10]}"}


_DNSBL_ZONES = ["bl.spamcop.net", "dnsbl.sorbs.net", "b.barracudacentral.org",
                "zen.spamhaus.org"]


@tf("dnsbl", "DNSBL Listings", "IP & Network", ["ipv4address"],
    "Check whether the IP is listed on major DNS blocklists (spam/abuse reputation).",
    level=3, source="DNSBL zone queries")
def dnsbl(value, ctx):
    from .dns_tf import _q
    try:
        octets = value.strip().split(".")
        if len(octets) != 4:
            raise ValueError
        rev = ".".join(reversed(octets))
    except ValueError:
        return {"results": [], "error": "IPv4 only"}
    listed = []
    for zone in _DNSBL_ZONES:
        answers = _q(f"{rev}.{zone}", "A")
        if answers:
            listed.append(f"{zone} ({answers[0]})")
    out = [R("keyword", z.split(" ")[0], kind="dnsbl-listing", ip=value.strip())
           for z in listed]
    return {"results": out,
            "summary": f"listed on {len(listed)}/{len(_DNSBL_ZONES)} DNSBLs"
                       + (f": {', '.join(listed)}" if listed else " — clean")}


@tf("asn_info", "AS Info (PeeringDB)", "IP & Network", ["asnumber"],
    "Autonomous-system profile from PeeringDB: name, country, website.",
    level=2, source="www.peeringdb.com")
def asn_info(value, ctx):
    m = _AS_RE.match(value.strip())
    if not m:
        return {"results": [], "error": "expected AS00000 format"}
    asn = m.group(1)
    data, err = net.get_json_cached("peeringdb", "https://www.peeringdb.com/api/net",
                                    ttl=3600 * 24, params={"asn": int(asn[2:])}, timeout=20,
                                    valid=lambda d: bool(d.get("data")))
    if err:
        return {"results": [], "error": f"peeringdb: {err}"}
    rows = data.get("data") if isinstance(data, dict) else data
    if not rows:
        return {"results": [], "error": f"AS{asn[2:]} not found in PeeringDB"}
    r = rows[0]
    name = str(r.get("name", ""))[:80]
    country = str(r.get("country_code", "") or "")
    website = str(r.get("website", "") or "")
    out = []
    if name:
        out.append(R("organization", name, role="asn-holder", asn=asn))
    if country:
        out.append(R("location", country, kind="country", asn=asn))
    if website:
        out.append(R("website", website, asn=asn))
    return {"results": out, "summary": f"AS{asn[2:]} = {name or '?'} ({country or '?'})",
            "seed_props": {"asn_name": name, "asn_country": country, "asn_website": website}}