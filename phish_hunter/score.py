"""Turn evidence into a 0-100 score. Every point has a reason a person can read."""
from __future__ import annotations

from dataclasses import dataclass, field

from .domains import registrable, split_domain
from .page import Page, similarity, uses_host

NAME_POINTS = {
    "foreign alphabet": 25, "lookalike characters": 25, "added lure word": 20,
    "missing dot": 15, "typo": 15, "added hyphen": 15, "different ending": 10,
    "contains brand name": 10, "bit flip": 10,
}


@dataclass
class Finding:
    domain: str
    technique: str
    source: str = "generated"
    ips: list[str] = field(default_factory=list)
    mail: bool = False
    age_days: int | None = None
    cert_age_days: int | None = None
    page: Page | None = None
    page_error: str = ""
    match: float = 0.0
    score: int = 0
    level: str = "low"
    reasons: list[str] = field(default_factory=list)
    new: bool = False


def assess(f: Finding, brand_domain: str, official: Page | None,
           owned: frozenset[str] = frozenset()) -> Finding:
    total = 0
    f.reasons = []

    def add(points: int, reason: str) -> None:
        nonlocal total
        total += points
        f.reasons.append(f"+{points} {reason}")

    def cap(limit: int, reason: str) -> None:
        nonlocal total
        if total > limit:
            f.reasons.append(f"capped at {limit}: {reason}")
            total = limit

    add(NAME_POINTS.get(f.technique, 10), f"name trick: {f.technique}")
    if f.age_days is not None and f.age_days < 90:
        add(25 if f.age_days < 30 else 15, f"registered {f.age_days} days ago")
    if f.cert_age_days is not None and f.cert_age_days < 30:
        add(10, f"certificate issued {f.cert_age_days} days ago")
    if f.mail:
        add(5, "can receive email")

    page = f.page
    if page is None:
        cap(39, "no page could be read")
    else:
        brand = split_domain(brand_domain)[0]
        mine = {brand_domain, *owned}
        if registrable(page.host) in mine:
            cap(5, "sends visitors to the official site, so probably owned by the brand")
        else:
            f.match = similarity(page, official) if official else 0.0
            if f.match >= 0.8:
                add(30, f"page is {f.match:.0%} the same as the official one")
            elif f.match >= 0.4:
                add(15, f"page is {f.match:.0%} the same as the official one")
            if brand in page.title.lower().replace(" ", ""):
                add(10, "brand name in the page title")
            if page.has_password:
                add(20, "asks for a password")
                here = registrable(page.host)
                if any("." in h and registrable(h) not in mine | {here}
                       for h in page.form_hosts):
                    add(15, "form sends data to a different domain")
            if uses_host(page.asset_hosts, brand_domain):
                add(10, "loads images or styles from the official site")
            if official and page.icon_hash and page.icon_hash == official.icon_hash:
                add(15, "same site icon as the official one")
            if page.parked:
                cap(30, "parked or for-sale page")

    f.score = min(total, 100)
    f.level = "high" if f.score >= 70 else "medium" if f.score >= 40 else "low"
    return f
