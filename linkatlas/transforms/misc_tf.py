"""Location, Crypto, and Data transforms."""
from __future__ import annotations

from .. import net
from . import R, tf


@tf("geo_search", "Geocode Place", "Location & Places", ["location"],
    "Resolve a place name to coordinates via Nominatim (OpenStreetMap).",
    level=2, source="nominatim.openstreetmap.org")
def geo_search(value, ctx):
    q = value.strip()
    data, err = net.get_json_cached(
        "nominatim", "https://nominatim.openstreetmap.org/search", ttl=7 * 86400,
        params={"q": q, "format": "json", "limit": "1"}, timeout=15,
        headers={"User-Agent": "linkatlas/2.0 (local OSINT graph tool)"},
        valid=lambda d: bool(d))
    if err:
        return {"results": [], "error": f"nominatim: {err}"}
    if not data:
        return {"results": [], "error": f"no geocoding result for {q!r}"}
    r = data[0]
    lat, lon = r.get("lat", ""), r.get("lon", "")
    return {"results": [R("location", f"{lat},{lon}", kind="coordinates",
                          label_of=q, place_type=r.get("type", ""))],
            "summary": f"{r.get('display_name', q)[:100]} → {lat},{lon}",
            "seed_props": {"lat": lat, "lon": lon,
                           "geocoded": r.get("display_name", "")[:120]}}


@tf("geo_reverse", "Reverse Geocode (from coords)", "Location & Places", ["location"],
    "Reverse-geocode a location entity that carries lat/lon props.",
    level=2, source="nominatim.openstreetmap.org")
def geo_reverse(value, ctx):
    # Only useful when invoked from a coordinates node; value is "lat,lon"
    parts = [p.strip() for p in value.split(",")]
    if len(parts) != 2:
        return {"results": [], "error": "expected 'lat,lon' coordinates as the value"}
    try:
        lat, lon = float(parts[0]), float(parts[1])
    except ValueError:
        return {"results": [], "error": "non-numeric coordinates"}
    data, err = net.get_json_cached(
        "nominatim-rev", "https://nominatim.openstreetmap.org/reverse", ttl=7 * 86400,
        params={"lat": lat, "lon": lon, "format": "json"}, timeout=15,
        headers={"User-Agent": "linkatlas/2.0 (local OSINT graph tool)"},
        valid=lambda d: bool(d) and not d.get("error"))
    if err:
        return {"results": [], "error": f"nominatim: {err}"}
    if not data or data.get("error"):
        return {"results": [], "error": "no reverse-geocode result"}
    addr = data.get("address", {})
    place = (addr.get("city") or addr.get("town") or addr.get("village") or
             addr.get("county") or data.get("name", ""))
    out = []
    if place:
        out.append(R("location", str(place)[:80], kind="reverse-geocoded"))
    if addr.get("country"):
        out.append(R("location", str(addr["country"])[:60], kind="country"))
    return {"results": out, "summary": str(data.get("display_name", ""))[:120]}


@tf("btc_balance", "Bitcoin Balance", "Crypto & Data", ["bitcoinaddress"],
    "Address balance and transaction count from the blockstream.info API.",
    level=2, source="blockstream.info")
def btc_balance(value, ctx):
    addr = value.strip()
    data, err = net.get_json_cached("blockstream",
                                    f"https://blockstream.info/api/address/{addr}",
                                    ttl=600, timeout=15,
                                    valid=lambda d: "address" in d)
    if err:
        return {"results": [], "error": f"blockstream: {err}"}
    if not data or "address" not in data:
        return {"results": [], "error": f"address {addr[:20]}… not found"}
    cs = data.get("chain_stats", {})
    funded = cs.get("funded_satoshis", 0)
    spent = cs.get("spent_satoshis", 0)
    txs = cs.get("tx_count", 0) + data.get("mempool_stats", {}).get("tx_count", 0)
    bal = (funded - spent) / 1e8
    return {"results": [],
            "summary": f"balance={bal:.8f} BTC, {txs} tx(s), "
                       f"funded={funded / 1e8:.8f} spent={spent / 1e8:.8f}",
            "seed_props": {"btc_balance": f"{bal:.8f}", "btc_txs": str(txs),
                           "btc_funded": f"{funded / 1e8:.8f}"}}


@tf("hash_detect", "Hash Analysis", "Crypto & Data", ["hash"],
    "Identify the hash algorithm by length/charset and check common encodings.",
    level=1, source="offline analysis")
def hash_detect(value, ctx):
    h = value.strip().lower()
    hex_ok = all(c in "0123456789abcdef" for c in h)
    table = {32: "MD5", 40: "SHA-1", 64: "SHA-256", 96: "SHA-384",
             128: "SHA-512", 224: "SHA-512/224", 256: "SHA-512/256"}
    algo = table.get(len(h)) if hex_ok else None
    if not hex_ok:
        # maybe base64 or not a hash at all
        import base64
        try:
            raw = base64.b64decode(h, validate=True)
            return {"results": [], "summary": f"not hex — decodes as base64 ({len(raw)} bytes)",
                    "seed_props": {"hash_algorithm": "base64?", "hash_length": str(len(h))}}
        except Exception:
            return {"results": [], "error": f"not a hex hash (length {len(h)})",
                    "seed_props": {}}
    seed_props = {"hash_algorithm": algo or "unknown", "hash_length": str(len(h))}
    summary = (f"{algo} digest ({len(h)} hex chars)" if algo
               else f"unrecognized length {len(h)} for a standard hash")
    return {"results": [], "summary": summary, "seed_props": seed_props}