"""DNS transforms — A/AAAA/CNAME/MX/NS/TXT/SOA, PTR, DNSSEC, SPF/DMARC,
MX→IP, subdomain brute force. Uses dnspython with a bounded resolver."""
from __future__ import annotations

import concurrent.futures as cf

import dns.reversename
import dns.resolver

from . import R, tf

_RES = dns.resolver.Resolver()
_RES.timeout = 2.5
_RES.lifetime = 5.0


def _q(name: str, rdtype: str) -> list:
    try:
        return list(_RES.resolve(name, rdtype))
    except Exception:
        return []


def _vals(name: str, rdtype: str) -> list[str]:
    return [str(r).strip().rstrip(".") for r in _q(name, rdtype)]

def _txt_str(r) -> str:
    """TXT rdata → clean string (dnspython yields bytes chunks)."""
    if hasattr(r, "strings"):
        parts = []
        for t in r.strings:
            parts.append(t.decode("utf-8", "replace")
                         if isinstance(t, (bytes, bytearray)) else str(t))
        return "".join(parts)
    v = str(r)
    if v.startswith("b'") and v.endswith("'"):
        return v[2:-1]
    return v


def _mx_target(r) -> str:
    ex = str(r.exchange).strip().rstrip(".")
    return "" if ex == "." else ex



BRUTE_LIST = """www mail ftp webmail localhost smtp pop pop3 imap ssh telnet
gateway router admin login dev development staging stage test qa uat demo api
app apps cdn static assets img images media video live blog portal intranet
mobile m shop store checkout pay billing db database mysql postgres redis
cache search git gitlab github jenkins ci build monitor monitoring grafana
prometheus kibana elastic log logs stats analytics vpn remote rd srv sftp
backup backups vault auth sso oauth id identity accounts account users user
members member community forum wiki docs doc documentation help support
status uptime health ping relay mx mx1 mx2 email mail1 mail2 spam filter
proxy lb nginx apache tomcat node worker jobs queue kafka rabbit mqtt iot
edge origin upstream backend frontend internal private public external
partner sandbox playground beta alpha canary""".split()


# ------------------------------------------------------------------ records

@tf("dns_a", "A Records", "DNS", ["domainname"],
    "Resolve IPv4 addresses (A records) for a domain.", source="dnspython")
def dns_a(value, ctx):
    ips = _vals(value, "A")
    return {"results": [R("ipv4address", ip, via=value) for ip in ips],
            "summary": f"{len(ips)} A record(s)"}


@tf("dns_aaaa", "AAAA Records", "DNS", ["domainname"],
    "Resolve IPv6 addresses (AAAA records).", source="dnspython")
def dns_aaaa(value, ctx):
    ips = _vals(value, "AAAA")
    return {"results": [R("ipv6address", ip, via=value) for ip in ips],
            "summary": f"{len(ips)} AAAA record(s)"}


@tf("dns_cname", "CNAME Records", "DNS", ["domainname"],
    "Resolve canonical name (CNAME) aliases.", source="dnspython")
def dns_cname(value, ctx):
    out = []
    for c in _vals(value, "CNAME"):
        out.append(R("hostname", c, via=value))
    return {"results": out, "summary": f"{len(out)} CNAME(s)"}


@tf("dns_mx", "MX Records", "DNS", ["domainname"],
    "Resolve mail exchangers (MX records).", source="dnspython")
def dns_mx(value, ctx):
    out = []
    for r in _q(value, "MX"):
        ex = _mx_target(r)
        if ex:
            out.append(R("mailserver", ex, domain=value, preference=str(r.preference)))
    return {"results": out, "summary": f"{len(out)} MX record(s)"}


@tf("dns_ns", "NS Records", "DNS", ["domainname"],
    "Resolve authoritative name servers (NS records).", source="dnspython")
def dns_ns(value, ctx):
    out = [R("nameserver", ns, domain=value) for ns in _vals(value, "NS")]
    return {"results": out, "summary": f"{len(out)} NS record(s)"}


@tf("dns_txt", "TXT Records", "DNS", ["domainname"],
    "Resolve text records (SPF, verification tokens, DKIM hints).",
    source="dnspython")
def dns_txt(value, ctx):
    out = []
    for r in _q(value, "TXT"):
        txt = _txt_str(r)
        out.append(R("txtrecord", txt[:400], domain=value))
    return {"results": out, "summary": f"{len(out)} TXT record(s)"}


@tf("dns_soa", "SOA Record", "DNS", ["domainname"],
    "Resolve the start-of-authority record (primary NS, serial, TTLs).",
    source="dnspython")
def dns_soa(value, ctx):
    rows = _q(value, "SOA")
    if not rows:
        return {"results": [], "error": "no SOA record found"}
    r = rows[0]
    mname = str(r.mname).rstrip(".")
    return {"results": [R("nameserver", mname, domain=value, role="soa-primary")],
            "summary": (f"primary={mname} hostmaster={str(r.rname).rstrip('.')} "
                        f"serial={r.serial} refresh={r.refresh} retry={r.retry} "
                        f"expire={r.expire} minimum={r.minimum}"),
            "seed_props": {"soa_serial": str(r.serial), "soa_primary": mname}}


@tf("dns_all", "to DNS Name (all records)", "DNS", ["domainname"],
    "Run A + AAAA + CNAME + MX + NS + TXT lookups in one pass.",
    level=2, source="dnspython")
def dns_all(value, ctx):
    out, counts = [], {}
    for rdtype, mk in (("A", lambda v: R("ipv4address", v, via=value)),
                       ("AAAA", lambda v: R("ipv6address", v, via=value)),
                       ("CNAME", lambda v: R("hostname", v, via=value)),
                       ("NS", lambda v: R("nameserver", v, domain=value))):
        vals = _vals(value, rdtype)
        counts[rdtype] = len(vals)
        out += [mk(v) for v in vals]
    for r in _q(value, "MX"):
        ex = _mx_target(r)
        if not ex:
            continue  # RFC 7505 null MX — "no mail"
        counts["MX"] = counts.get("MX", 0) + 1
        out.append(R("mailserver", ex, domain=value, preference=str(r.preference)))
    n_txt = 0
    for r in _q(value, "TXT"):
        n_txt += 1
        txt = _txt_str(r)
        out.append(R("txtrecord", txt[:400], domain=value))
    counts["TXT"] = n_txt
    total = len(out)
    return {"results": out[:120],
            "summary": (f"{total} records: " +
                        ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))}


@tf("ptr_lookup", "Reverse DNS (PTR)", "DNS", ["ipv4address", "ipv6address"],
    "Look up the pointer (PTR) record for an IP address.", source="dnspython")
def ptr_lookup(value, ctx):
    try:
        rev = str(dns.reversename.from_address(value))
    except Exception:
        return {"results": [], "error": "invalid IP address"}
    hosts = _vals(rev, "PTR")
    return {"results": [R("hostname", h, role="ptr", ip=value) for h in hosts],
            "summary": f"{len(hosts)} PTR record(s)" if hosts else "no PTR record"}


@tf("dnssec_check", "DNSSEC Status", "DNS", ["domainname"],
    "Check whether the zone serves DNSKEY/DS records (DNSSEC signed).",
    level=2, source="dnspython")
def dnssec_check(value, ctx):
    dnskeys = _q(value, "DNSKEY")
    ds = _q(value, "DS")
    signed = bool(dnskeys or ds)
    return {"results": [],
            "summary": ("zone is DNSSEC-signed "
                        f"({len(dnskeys)} DNSKEY, {len(ds)} DS record(s))"
                        if signed else "no DNSKEY/DS records — zone unsigned"),
            "seed_props": {"dnssec": "signed" if signed else "unsigned"}}


@tf("spf_dmarc", "SPF & DMARC", "DNS", ["domainname"],
    "Fetch SPF (TXT) and DMARC (_dmarc) policy records.", level=2,
    source="dnspython")
def spf_dmarc(value, ctx):
    out = []
    for r in _q(value, "TXT"):
        txt = _txt_str(r)
        if txt.lower().startswith(("v=spf1", "v=spf")):
            out.append(R("txtrecord", txt[:400], kind="spf", domain=value))
    dm = []
    for r in _q(f"_dmarc.{value}", "TXT"):
        txt = _txt_str(r)
        dm.append(txt[:400])
        out.append(R("txtrecord", txt[:400], kind="dmarc", domain=value))
    summary = []
    summary.append("SPF: " + (out[0]["value"][:120] if out else "none"))
    summary.append("DMARC: " + (dm[0][:120] if dm else "none"))
    return {"results": out, "summary": " | ".join(summary)}


@tf("mx_to_ips", "MX → Mail Server IPs", "DNS", ["domainname"],
    "Two-hop: resolve MX hosts, then their A/AAAA addresses.",
    level=2, source="dnspython")
def mx_to_ips(value, ctx):
    out = []
    exchangers = [e for e in (_mx_target(r) for r in _q(value, "MX")) if e]
    if not exchangers:
        a = _vals(value, "A")
        if a:  # no MX — fall back to A record per RFC 5321
            return {"results": [R("mailserver", value, role="fallback-A")] +
                                [R("ipv4address", ip, via=value) for ip in a],
                    "summary": "no MX records — using A record as mail target"}
        return {"results": [], "error": "no MX or A records"}
    for ex in exchangers[:6]:
        out.append(R("mailserver", ex, domain=value))
        for ip in _vals(ex, "A")[:2]:
            out.append(R("ipv4address", ip, via=ex))
    return {"results": out, "summary": f"{len(exchangers)} mail exchanger(s) resolved"}


@tf("subdomain_brute", "Subdomain Brute Force", "DNS", ["domainname"],
    f"DNS-resolve a curated list of ~{len(BRUTE_LIST)} common subdomain labels.",
    level=3, source="dnspython + curated list", slow=True)
def subdomain_brute(value, ctx):
    def probe(label):
        full = f"{label}.{value}"
        if _vals(full, "A") or _vals(full, "AAAA") or _vals(full, "CNAME"):
            return full
        return None

    found = []
    with cf.ThreadPoolExecutor(max_workers=24) as ex:
        for r in ex.map(probe, BRUTE_LIST):
            if r:
                found.append(r)
    found = sorted(set(found))
    return {"results": [R("hostname", h, source="brute", parent=value) for h in found[:80]],
            "summary": f"{len(found)} live subdomains of {len(BRUTE_LIST)} probed"}