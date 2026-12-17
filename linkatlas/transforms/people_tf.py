"""People & Social, Email, and Phone transforms."""
from __future__ import annotations

import concurrent.futures as cf
import hashlib
import re
import shutil
import subprocess
from urllib.parse import urlparse

import dns.resolver
import phonenumbers
import requests

from .. import db, net
from . import R, tf

UA = {"User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) linkatlas/2.0"}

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
    ("pinterest", "https://www.pinterest.com/{u}/"),
    ("tumblr", "https://{u}.tumblr.com"),
    ("about.me", "https://about.me/{u}"),
    ("stackoverflow", "https://stackoverflow.com/users/?q={u}"),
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


def _sherlock_bin() -> str | None:
    p = shutil.which("sherlock")
    if p:
        return p
    import os
    alt = os.path.expanduser("~/.local/bin/sherlock")
    return alt if os.access(alt, 1) else None


@tf("profiles_quick", "Profile Probe (Quick)", "People & Social", ["username"],
    "Probe ~15 well-known sites for a username account (fast, key-free).",
    level=1, source="direct HTTP probe")
def profiles_quick(value, ctx):
    username = value.strip().lstrip("@")
    results = []
    with cf.ThreadPoolExecutor(max_workers=8) as ex:
        futs = [ex.submit(_probe, s, t, username) for s, t in PROBE_SITES]
        for f in cf.as_completed(futs):
            hit = f.result()
            if hit:
                results.append(R("socialprofile", hit["url"], site=hit["site"],
                                 username=username))
    return {"results": results, "summary": f"{len(results)} hits on {len(PROBE_SITES)} probed sites"}


@tf("sherlock_sweep", "Full Profile Sweep (sherlock)", "People & Social", ["username"],
    "Run the installed sherlock across 300+ sites (cached 7 days, slow).",
    level=5, source="sherlock", slow=True)
def sherlock_sweep(value, ctx):
    username = value.strip().lstrip("@")
    ck = net.cache_key("sherlock", username)
    cached = db.cache_get(ck)
    if cached is not None:
        urls = sorted(set(re.findall(r"https?://[^\s\[\]()\"']+", cached)))
        urls = [u.rstrip(".,;:") for u in urls if "twitter.com" not in u]
        return {"results": _profile_nodes(urls, username),
                "summary": f"{len(urls)} profiles via sherlock (cached)"}
    binp = _sherlock_bin()
    if not binp:
        return {"results": [], "error": "sherlock binary not found on PATH"}
    try:
        p = subprocess.run([binp, username, "--timeout", "10"],
                           capture_output=True, text=True, timeout=320)
        out = p.stdout + p.stderr
    except subprocess.TimeoutExpired:
        return {"results": [], "error": "sherlock timed out after 320s"}
    db.cache_put(ck, out, 7 * 86400)
    urls = sorted(set(re.findall(r"https?://[^\s\[\]()\"']+", out)))
    urls = [u.rstrip(".,;:") for u in urls if "twitter.com" not in u]
    return {"results": _profile_nodes(urls, username),
            "summary": f"{len(urls)} profiles via sherlock"}


def _profile_nodes(urls: list[str], username: str) -> list[dict]:
    out = []
    for u in urls:
        site = urlparse(u).netloc or "unknown"
        out.append(R("socialprofile", u, site=site, source="sherlock", username=username))
    return out


@tf("github_profile", "GitHub Profile", "People & Social", ["username"],
    "GitHub REST API profile: name, bio, company, location, stats.", level=2,
    source="api.github.com")
def github_profile(value, ctx):
    username = value.strip().lstrip("@")
    data, err = net.get_json_cached("github", f"https://api.github.com/users/{username}",
                                    ttl=7 * 86400, timeout=12)
    if err or not data:
        return {"results": [], "error": f"github: {err or 'user not found'}"}
    if data.get("message") == "Not Found":
        return {"results": [], "error": f"no GitHub user {username!r}"}
    out = [R("socialprofile", data.get("html_url", f"https://github.com/{username}"),
             site="github", username=username)]
    if data.get("location"):
        out.append(R("location", str(data["location"])[:60], kind="profile-location",
                     username=username))
    if data.get("company"):
        org = str(data["company"]).lstrip("@")[:60]
        if org:
            out.append(R("organization", org, role="employer", username=username))
    seed_props = {"gh_name": str(data.get("name") or "")[:60],
                  "gh_bio": str(data.get("bio") or "")[:200],
                  "gh_followers": str(data.get("followers", "")),
                  "gh_repos": str(data.get("public_repos", "")),
                  "gh_created": str(data.get("created_at", ""))[:10]}
    return {"results": out,
            "summary": f"{data.get('name') or username} — {data.get('followers', 0)} followers, "
                       f"{data.get('public_repos', 0)} repos",
            "seed_props": seed_props}


@tf("person_to_domains", "Person → Domains", "People & Social", ["person"],
    "Generate candidate domains from a person's name and DNS-check them.",
    level=2, source="generated + DNS check", slow=True)
def person_to_domains(value, ctx):
    from .dns_tf import _vals
    name = value.strip().lower()
    parts = [p for p in re.split(r"[\s._\-]+", name) if p]
    if not parts:
        return {"results": [], "error": "empty name"}
    stems = set()
    if len(parts) >= 2:
        first, last = parts[0], parts[-1]
        stems |= {first + last, first + "." + last, first[0] + last, last + first[0],
                  first + "-" + last}
    stems |= {name.replace(" ", ""), name.replace(" ", ".")}
    tlds = ("com", "net", "org", "io", "dev", "co", "info", "me")
    results, tried = [], 0

    def check(d):
        return d if _vals(d, "A") else None

    cands = []
    for s in sorted(stems)[:6]:
        for t in tlds:
            if len(cands) >= 24:
                break
            cands.append(f"{s}.{t}")
            tried += 1
    with cf.ThreadPoolExecutor(max_workers=10) as ex:
        for r in ex.map(check, cands):
            if r:
                results.append(R("domainname", r, guessed_from=name))
    return {"results": results, "summary": f"{len(results)} live domains from {tried} checked"}


@tf("username_variants", "Username Variations", "People & Social", ["username"],
    "Generate naming-pattern variants (dots, underscores, initials, numbers).",
    level=1, source="offline generation")
def username_variants(value, ctx):
    u = value.strip().lstrip("@").lower()
    base = re.sub(r"[^a-z0-9]", "", u)
    variants = {u, base, f"{u.replace('.', '_')}", f"{u.replace('_', '.')}",
                f"{base}1", f"{base}123", f"{base}!", u.replace(".", "")}
    parts = [p for p in re.split(r"[._\-]+", u) if p]
    if len(parts) >= 2:
        variants.add(f"{parts[0]}.{parts[1]}")
        variants.add(f"{parts[0]}_{parts[1]}")
        variants.add(f"{parts[0][0]}{parts[1]}")
        variants.add(f"{parts[0]}{parts[1][0]}")
    variants = sorted(v for v in variants if v and v != u)[:20]
    return {"results": [R("username", v, suggested=True, from_username=u) for v in variants],
            "summary": f"{len(variants)} naming variants (unverified)"}


# -------------------------------------------------------------------- email

@tf("email_gravatar", "Gravatar", "Email", ["emailaddress"],
    "Check for a Gravatar account and suggest username patterns from the local part.",
    level=1, source="gravatar.com")
def email_gravatar(value, ctx):
    email = value.strip().lower()
    md5 = hashlib.md5(email.encode()).hexdigest()
    out = []
    try:
        r = net.get(f"https://www.gravatar.com/avatar/{md5}?d=404", timeout=8)
        if r.status_code == 200:
            out.append(R("socialprofile", f"https://www.gravatar.com/avatar/{md5}",
                         site="gravatar", email=email))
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
            out.append(R("username", c, suggested=True, from_email=email))
    return {"results": out,
            "summary": "gravatar account exists" if out and out[0]["type"] == "socialprofile"
                       else "no gravatar; username ideas generated"}


@tf("email_domain", "Email → Domain", "Email", ["emailaddress"],
    "Emit the email's domain and DNS-check it.", level=1, source="parsed")
def email_domain(value, ctx):
    from .dns_tf import _vals
    email = value.strip().lower()
    if "@" not in email:
        return {"results": [], "error": "not an email address"}
    domain = email.split("@", 1)[1]
    live = bool(_vals(domain, "A") or _vals(domain, "MX"))
    return {"results": [R("domainname", domain, role="email-domain", email=email,
                          dns_live="yes" if live else "no")],
            "summary": f"domain {domain} {'resolves' if live else 'does not resolve'}"}


@tf("email_smtp_verify", "SMTP Verify (RCPT probe)", "Email", ["emailaddress"],
    "Probe the receiving mail server with RCPT TO — accepted/rejected/unknown.",
    level=3, source="direct SMTP handshake", slow=True)
def email_smtp_verify(value, ctx):
    import smtplib
    from .dns_tf import _q
    email = value.strip().lower()
    if "@" not in email:
        return {"results": [], "error": "not an email address"}
    domain = email.split("@", 1)[1]
    mxs = []
    try:
        for r in dns.resolver.Resolver().resolve(domain, "MX"):
            mxs.append((int(r.preference), str(r.exchange).rstrip(".")))
    except Exception:
        pass
    if not mxs:
        try:
            for a in dns.resolver.Resolver().resolve(domain, "A"):
                mxs.append((0, domain))
                break
        except Exception:
            pass
    if not mxs:
        return {"results": [], "error": "no MX/A records for domain"}
    mxs.sort()
    out = [R("mailserver", mxs[0][1], domain=domain, role="smtp-target")]
    verdict, note = "unknown", ""
    for _, mx in mxs[:2]:
        try:
            s = smtplib.SMTP(mx, 25, timeout=10)
            s.ehlo("linkatlas.probe")
            code, _ = s.docmd("MAIL", "FROM:<probe@linkatlas.local>")
            if code == 250:
                code, resp = s.docmd("RCPT", f"TO:<{email}>")
                verdict = "accepted" if code in (250, 251) else \
                          ("rejected" if code in (550, 551, 553) else f"softfail({code})")
                note = str(resp)[:80]
            s.quit()
            break
        except (smtplib.SMTPException, OSError) as e:
            note = f"{type(e).__name__}: {e}"[:80]
            continue
    return {"results": out,
            "summary": f"verdict={verdict}" + (f" ({note})" if note else ""),
            "seed_props": {"smtp_verdict": verdict}}


@tf("email_variants", "Email Username Ideas", "Email", ["emailaddress"],
    "Derive likely usernames from the email local part (pattern expansion).",
    level=1, source="offline generation")
def email_variants(value, ctx):
    email = value.strip().lower()
    local = email.split("@")[0]
    parts = [p for p in re.split(r"[._\-+]+", local) if p and not p.isdigit()]
    cands = {local}
    if len(parts) >= 2:
        cands.add("".join(parts))
        cands.add(".".join(parts))
        cands.add("_".join(parts))
        cands.add(parts[0] + parts[-1])
        cands.add(parts[0][0] + parts[-1])
        cands.add(parts[-1] + parts[0][0])
    cands = sorted(c for c in cands if c and c != local)[:12]
    return {"results": [R("username", c, suggested=True, from_email=email) for c in cands],
            "summary": f"{len(cands)} username ideas (unverified)"}


# -------------------------------------------------------------------- phone

_NT_NAMES = {v: k.replace("_", " ").lower()
             for k, v in vars(phonenumbers.PhoneNumberType).items() if isinstance(v, int)}


@tf("phone_info", "Phone Validation", "Phone", ["phonenumber"],
    "Offline libphonenumber: validity, region, type, E.164 formatting.",
    level=1, source="libphonenumber")
def phone_info(value, ctx):
    num = value.strip()
    # national-format numbers (no +) need a default region; configurable in
    # Settings, US out of the box. International (+…) parses region-free.
    dregion = ((ctx.get("settings") or {}).get("default_region") or "US").strip().upper() or "US"
    try:
        p = phonenumbers.parse(num, None if num.startswith("+") else dregion)
    except phonenumbers.NumberParseException as e:
        return {"results": [], "error": f"unparseable phone number {num!r}: {e} — "
                                        "use +international format, or change the default region in Settings (⚙)"}
    valid = phonenumbers.is_valid_number(p)
    region = phonenumbers.region_code_for_number(p) or "?"
    ntype = _NT_NAMES.get(int(phonenumbers.number_type(p)), "unknown")
    fmt = phonenumbers.format_number(p, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
    e164 = phonenumbers.format_number(p, phonenumbers.PhoneNumberFormat.E164)
    out = [R("location", region, kind="phone-region", phone=num)] if region != "?" else []
    return {"results": out,
            "summary": f"valid={valid}; type={ntype}; region={region}; intl={fmt}; e164={e164}",
            "seed_props": {"phone_valid": str(valid), "phone_type": ntype,
                           "phone_region": region, "phone_e164": e164}}