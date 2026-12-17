"""Shared network layer for transforms.

- cached HTTP(S) GET with per-host throttle (respects free-API rate limits)
- TTL cache backed by SQLite (survives restarts; keys are namespaced per
  transform + normalized input)
- raw WHOIS client (port 43) with IANA referral bootstrap
- TLS certificate fetch via openssl(1)
- TCP port probe
"""
from __future__ import annotations

import hashlib
import json
import re
import socket
import subprocess
import threading
import time
from urllib.parse import urlparse

import requests

from . import db

UA = {"User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) linkatlas/2.0"}

# minimum seconds between requests to a host (free-tier courtesy limits)
HOST_MIN_INTERVAL = {
    "ip-api.com": 1.4,
    "api.hackertarget.com": 1.2,
    "otx.alienvault.com": 0.6,
    "api.certspotter.com": 0.3,
    "crt.sh": 0.3,
    "web.archive.org": 0.5,
    "nominatim.openstreetmap.org": 1.1,
    "api.github.com": 0.4,
    "www.peeringdb.com": 0.3,
    "blockstream.info": 0.3,
    "www.gravatar.com": 0.3,
    "stat.ripe.net": 0.3,
    "api.shodan.io": 0.3,
}

_session = threading.local()
_host_lock = threading.Lock()
_host_last: dict[str, float] = {}


def _sess() -> requests.Session:
    s = getattr(_session, "s", None)
    if s is None:
        s = requests.Session()
        s.headers.update(UA)
        _session.s = s
    return s


def _throttle(host: str) -> None:
    limit = HOST_MIN_INTERVAL.get(host)
    if not limit:
        return
    with _host_lock:
        now = time.time()
        wait = _host_last.get(host, 0.0) + limit - now
        if wait > 0:
            time.sleep(wait)
            now = time.time()
        _host_last[host] = now


def get(url: str, timeout: float = 15.0, headers: dict | None = None,
        params: dict | None = None, allow_redirects: bool = True) -> requests.Response:
    host = urlparse(url).netloc
    _throttle(host)
    return _sess().get(url, timeout=timeout, headers=headers, params=params,
                       allow_redirects=allow_redirects)


def cache_key(ns: str, url: str, params: dict | None = None) -> str:
    p = json.dumps(params or {}, sort_keys=True)
    return hashlib.sha256(f"{ns}|{url}|{p}".encode()).hexdigest()[:32]


def get_cached(ns: str, url: str, ttl: float, params: dict | None = None,
               timeout: float = 20.0, headers: dict | None = None,
               use_cache: bool = True) -> str | None:
    """GET with SQLite TTL cache. Returns text or None on failure."""
    key = cache_key(ns, url, params)
    if use_cache:
        hit = db.cache_get(key)
        if hit is not None:
            return hit
    try:
        r = get(url, timeout=timeout, headers=headers, params=params)
        if r.status_code == 200:
            db.cache_put(key, r.text, ttl)
            return r.text
        return None
    except requests.RequestException:
        return None


def get_json_cached(ns: str, url: str, ttl: float, params: dict | None = None,
                    timeout: float = 20.0, headers: dict | None = None,
                    use_cache: bool = True, valid=None):
    """JSON GET with TTL cache. Returns (data, error) — error is None on
    success. `valid` is an optional callable(data)->bool: responses that fail
    it are returned but NOT cached (guards against 200-OK error bodies, e.g.
    ip-api rate limits, poisoning the cache)."""
    key = cache_key(ns, url, params)
    if use_cache:
        hit = db.cache_get(key)
        if hit is not None:
            try:
                return json.loads(hit), None
            except json.JSONDecodeError:
                pass
    try:
        r = get(url, timeout=timeout, headers=headers, params=params)
    except requests.RequestException as e:
        return None, f"{type(e).__name__}: {e}"
    if r.status_code != 200:
        return None, f"HTTP {r.status_code}"
    try:
        data = json.loads(r.text)
    except json.JSONDecodeError as e:
        return None, f"bad JSON: {e}"
    if valid is None or valid(data):
        db.cache_put(key, r.text, ttl)
    return data, None


# -------------------------------------------------------------------- whois

_WHOIS_REF_RE = re.compile(r"^\s*(?:whois|Refer(?:ral)?)\s*:\s*(\S+)", re.I | re.M)

# Fallback whois servers for TLDs whose IANA `whois:` field is blank/absent.
_WHOIS_FALLBACK = {
    "uk": "whois.nic.uk", "co": "whois.nic.uk", "de": "whois.denic.de",
    "fr": "whois.nic.fr", "nl": "whois.domainregistry.nl", "be": "whois.dns.be",
    "ru": "whois.tcinet.ru", "eu": "whois.eu", "au": "whois.auda.org.au",
    "ca": "whois.cira.ca", "io": "whois.identitydigital.services",
    "ai": "whois.nic.ai", "sh": "whois.nic.sh", "ly": "whois.nic.ly",
    "tv": "whois.nic.tv", "me": "whois.nic.me", "cc": "whois.cctld.cc",
    "gg": "whois.gg", "to": "whois.tonic.to", "so": "whois.nic.so",
    "in": "whois.registry.in", "bz": "whois.justdom.biz", "li": "whois.nic.li",
}


def _whois_socket(query: str, server: str, timeout: float = 12.0) -> str:
    s = socket.create_connection((server, 43), timeout=timeout)
    try:
        s.sendall((query + "\r\n").encode())
        chunks = []
        while True:
            b = s.recv(4096)
            if not b:
                break
            chunks.append(b)
        return b"".join(chunks).decode("utf-8", "replace")
    finally:
        s.close()


def _iana_referral(query: str) -> str | None:
    try:
        txt = _whois_socket(query, "whois.iana.org")
    except OSError:
        return None
    m = _WHOIS_REF_RE.search(txt)
    return m.group(1) if m else None


def whois_referral(q: str) -> str | None:
    """Resolve the authoritative whois server for a domain/TLD/IP.

    IANA exposes referrals per-TLD (querying `example.com` returns only the
    placeholder object, no referral), so we look up the TLD, then fall back to
    a static map for TLDs with a blank IANA `whois:` field. Results cached in
    kv under the TLD/IP key.
    """
    q = q.strip().lower()
    # IP → ask IANA directly (returns RIR referral)
    if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}(?:/\d+)?$", q):
        ck = f"whoisref:{q}"
        hit = db.kv_get(ck)
        if hit:
            return hit
        ref = _iana_referral(q)
        if ref:
            db.kv_set(ck, ref)
        return ref
    parts = q.split(".")
    tld = parts[-1] if parts else q
    ck = f"whoisref:{tld}"
    hit = db.kv_get(ck)
    if hit:
        return hit
    ref = _iana_referral(tld) or _WHOIS_FALLBACK.get(tld)
    if ref:
        db.kv_set(ck, ref)
    return ref


def whois(query: str, server: str | None = None, timeout: float = 12.0) -> str:
    """Raw WHOIS text for query, auto-referring via IANA when server unknown."""
    srv = server or whois_referral(query)
    if not srv:
        raise OSError(f"no whois server for {query!r}")
    return _whois_socket(query, srv, timeout=timeout)


def parse_whois_fields(txt: str) -> dict:
    """Pull common structured fields out of whois output (best effort)."""
    out: dict[str, list[str]] = {}
    for line in txt.splitlines():
        m = re.match(r"^([A-Za-z][\w \-]*):\s*(.+)$", line.strip())
        if not m:
            continue
        k, v = m.group(1).strip().lower(), m.group(2).strip()
        if not v:
            continue
        out.setdefault(k, [])
        if v not in out[k]:
            out[k].append(v)
    return out


_EMAIL_IN_WHOIS = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")


# ------------------------------------------------------------- tls / ports

def tls_cert(host: str, port: int = 443, timeout: float = 10.0) -> dict | None:
    """Fetch + parse the peer certificate via openssl(1). None on failure."""
    try:
        p1 = subprocess.run(
            ["openssl", "s_client", "-connect", f"{host}:{port}",
             "-servername", host],
            input=b"", capture_output=True, timeout=timeout)
        txt = p1.stdout.decode("utf-8", "replace")
        m = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
                      txt, re.S)
        if not m:
            return None
        pem = m.group(0).encode()
        p2 = subprocess.run(["openssl", "x509", "-noout", "-text"],
                            input=pem, capture_output=True, timeout=timeout)
        body = p2.stdout.decode("utf-8", "replace")
        p3 = subprocess.run(["openssl", "x509", "-noout", "-fingerprint", "-sha256"],
                            input=pem, capture_output=True, timeout=timeout)
        fp_txt = p3.stdout.decode("utf-8", "replace") + p3.stderr.decode("utf-8", "replace")
    except (subprocess.SubprocessError, OSError):
        return None

    def _fld(name: str) -> str:
        m = re.search(rf"^\s*{name}\s*:\s*(.+)$", body, re.M | re.I)
        return m.group(1).strip() if m else ""

    cert = {
        "subject": _fld("Subject"),
        "issuer": _fld("Issuer"),
        "not_before": _fld("Not Before"),
        "not_after": _fld("Not After"),
        "sha256_fingerprint": "",
        "sans": [],
    }
    m = re.search(r"sha256 Fingerprint\s*=?\s*([0-9A-Fa-f:]+)", fp_txt)
    if m:
        cert["sha256_fingerprint"] = m.group(1).strip()
    # SANs: "DNS:a, DNS:b" possibly on the line after "Subject Alternative Name"
    san_m = re.search(r"Subject Alternative Name:?\s*\n?\s*((?:DNS:[^\n]+(?:\n\s+DNS:[^\n]+)*))",
                      body)
    san_blob = san_m.group(1) if san_m else body
    cert["sans"] = [s.strip().lstrip("*") for s in
                    re.findall(r"DNS:([^,\n]+)", san_blob) if s.strip()]
    return cert if cert["subject"] else None


def port_open(ip: str, port: int, timeout: float = 1.2) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


# ------------------------------------------------------------------ misc

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
                465, 587, 993, 995, 1433, 3306, 3389, 5432, 8080, 8443, 27017]


def http_head_info(url: str, timeout: float = 12.0) -> dict | None:
    """GET a URL; return title/headers/final-url/redirect chain or None."""
    try:
        r = get(url, timeout=timeout, allow_redirects=True)
    except requests.RequestException:
        return None
    if r.status_code >= 400:
        return None
    title = ""
    m = re.search(r"<title[^>]*>(.*?)</title>", r.text[:20000], re.I | re.S)
    if m:
        title = re.sub(r"\s+", " ", m.group(1)).strip()[:200]
    return {
        "status": r.status_code,
        "title": title,
        "server": r.headers.get("Server", ""),
        "content_type": r.headers.get("Content-Type", ""),
        "final_url": r.url,
        "redirects": [h.status_code for h in r.history],
        "length": len(r.text),
        "html": r.text[:200000],
    }