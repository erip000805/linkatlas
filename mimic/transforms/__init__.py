"""Transform registry.

A transform is a pure function ``fn(value, ctx) -> result`` where result is::

    {"results": [{"type": str, "value": str, "props": dict}, ...],
     "summary": str,            # human-readable outcome, shown in UI
     "error": str | None,       # set when the transform failed
     "seed_props": dict}        # merged into the seed entity's props

``ctx`` carries server settings (API keys). Registration via the ``tf``
decorator carries all UI metadata: category, applicable input types, level
badge, source attribution, key/slow flags.
"""
from __future__ import annotations

REGISTRY: list[dict] = []


def tf(id: str, name: str, category: str, types_in: list[str], desc: str,
       level: int = 1, source: str = "", needs_key: str | None = None,
       slow: bool = False):
    def deco(fn):
        REGISTRY.append({"id": id, "name": name, "category": category,
                         "types_in": types_in, "desc": desc, "level": level,
                         "source": source, "needs_key": needs_key,
                         "slow": slow, "fn": fn})
        return fn
    return deco


def R(type_: str, value: str, **props) -> dict:
    """Result-node helper."""
    return {"type": type_, "value": str(value), "props": props}


def registry() -> list[dict]:
    return [{k: v for k, v in t.items() if k != "fn"} for t in REGISTRY]


def by_id() -> dict[str, dict]:
    return {t["id"]: t for t in REGISTRY}


CATEGORIES = ["DNS", "WHOIS & Registration", "Passive DNS & Certificates",
              "Website & HTTP", "IP & Network", "Email", "People & Social",
              "Phone", "Location & Places", "Crypto & Data"]

from . import dns_tf, whois_tf, web_tf, net_tf, people_tf, misc_tf  # noqa: E402,F401