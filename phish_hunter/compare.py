"""What changed between two scans of the same brand. Works on the JSON form of a report."""
from __future__ import annotations

from datetime import date

CHANGES = {
    "new": "Newly discovered",
    "reactivated": "Active again",
    "inactive": "No longer active",
    "score": "Risk score changed",
    "dns": "DNS records changed",
    "certificate": "Certificate changed",
    "website": "Website changed",
    "registration": "Registration changed",
}


def _days_between(a: str, b: str) -> int:
    """Sources round and shift the same date differently, so a day either way is not a change."""
    return abs((date.fromisoformat(a[:10]) - date.fromisoformat(b[:10])).days)


def _dns(f: dict) -> dict:
    # Address and mail changes matter. TXT records rotate too often to be useful here.
    dns = f.get("dns") or {}
    if not dns:
        return {"A": sorted(f.get("ips") or [])} if f.get("ips") else {}
    return {k: sorted(dns[k]) for k in ("A", "AAAA", "MX", "NS") if dns.get(k)}


def _site(f: dict) -> dict | None:
    site = f.get("website")
    if not site:
        return None
    return {"title": site.get("title", ""), "final_url": site.get("url", ""),
            "asks_for_password": site.get("password_fields", 0) > 0, "parked": site.get("parked", False)}


def _cert(f: dict) -> str:
    certs = f.get("certificates") or []
    return certs[0].get("serial", "") if certs else ""


def compare_finding(old: dict, new: dict) -> list[dict]:
    """Changes to one name that was live both times. Missing evidence is never read as a change."""
    out = []

    def changed(kind: str, before, after) -> None:
        out.append({"domain": new["domain"], "change": kind, "before": before, "after": after})

    if old.get("score") != new.get("score"):
        changed("score", *({k: x.get(k) for k in ("score", "level", "confidence")} for x in (old, new)))
    before, after = _dns(old), _dns(new)
    if before and after and before != after:
        keys = [k for k in ("A", "AAAA", "MX", "NS") if before.get(k) != after.get(k)]
        changed("dns", {k: before.get(k, []) for k in keys}, {k: after.get(k, []) for k in keys})
    if _cert(old) and _cert(new) and _cert(old) != _cert(new):
        changed("certificate", {"serial": _cert(old), "issuer": old["certificates"][0].get("issuer", "")},
                {"serial": _cert(new), "issuer": new["certificates"][0].get("issuer", "")})
    a, b = _site(old), _site(new)
    if new.get("page_checked") and old.get("page_checked", a is not None) and a != b:
        changed("website", a, b)
    x, y = old.get("registration") or {}, new.get("registration") or {}
    if x.get("registered") and y.get("registered") and _days_between(x["registered"], y["registered"]) > 2:
        changed("registration", {"registered": x["registered"]}, {"registered": y["registered"]})
    return out


def compare_reports(old: dict, new: dict) -> dict:
    before = {f["domain"]: f for f in old.get("findings", [])}
    after = {f["domain"]: f for f in new.get("findings", [])}
    unknown = set(new.get("unchecked") or [])
    not_searched = set()
    changes = []
    for name, f in after.items():
        if name not in before:
            changes.append({"domain": name, "change": "new", "before": None,
                            "after": {"score": f.get("score"), "level": f.get("level")}})
        else:
            changes += compare_finding(before[name], f)
    for name, f in before.items():
        if name in after:
            continue
        # A name is only gone if the newer scan looked for it and got an answer.
        if name in unknown or name not in set(new.get("names") or [name]):
            not_searched.add(name)
            continue
        changes.append({"domain": name, "change": "inactive",
                        "before": {"score": f.get("score"), "level": f.get("level")}, "after": None})
    counts = {k: sum(c["change"] == k for c in changes) for k in CHANGES}
    return {"changes": changes, "counts": counts, "unknown": sorted(not_searched),
            "unchanged": sum(1 for n in after if n in before and not any(
                c["domain"] == n for c in changes))}
