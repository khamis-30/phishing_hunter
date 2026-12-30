"""Turn evidence into a 0-100 score. Every point has a reason a person can read.

The rules are fixed and hand-weighted, so the same evidence always gives the same score.
Related signals share a category with a ceiling, so one fact seen in several ways is not
counted several times. Evidence that could not be collected never changes the score. It
lowers the confidence instead, and is listed as missing.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path

from .domains import LURE_WORDS, TECHNIQUES, registrable, skeleton, split_domain
from .net import CertRecord, Registration
from .page import Page, compare, similarity, uses_host

SCORING_VERSION = "2.0"

NAME_POINTS = {
    "foreign alphabet": 25, "lookalike characters": 25, "added lure word": 20,
    "subdomain impersonation": 20, "missing dot": 15, "typo": 15, "added hyphen": 15,
    "different ending": 10, "contains brand name": 10, "bit flip": 10,
}

CATEGORIES = {
    "identity": "Name resemblance",
    "registration": "Registration and certificates",
    "imitation": "Imitation of the official site",
    "collection": "Data collection",
    "behaviour": "Page behaviour",
    "infrastructure": "Infrastructure",
    "reputation": "Third-party reputation",
    "adjustment": "Adjustments",
}


@dataclass(frozen=True)
class ScoringConfig:
    name_points: dict[str, int] = field(default_factory=lambda: dict(NAME_POINTS))
    category_limits: dict[str, int] = field(default_factory=lambda: {
        "identity": 30, "registration": 25, "imitation": 45, "collection": 40,
        "behaviour": 15, "infrastructure": 10, "reputation": 30})
    high: int = 70
    medium: int = 40
    homograph_with_lure: int = 5
    new_domain: int = 25
    recent_domain: int = 15
    new_certificate: int = 10
    page_match_strong: int = 30
    page_match_partial: int = 15
    brand_in_title: int = 10
    brand_in_text: int = 5
    official_assets: int = 10
    same_icon: int = 15
    password: int = 20
    external_form: int = 15
    insecure_form: int = 5
    card_or_code: int = 10
    obfuscated: int = 8
    hidden_frame: int = 4
    offsite_redirect: int = 6
    noindex: int = 2
    mail: int = 5
    bad_certificate: int = 5
    vendor_each: int = 6
    cap_no_page: int = 39
    cap_official: int = 5
    cap_parked: int = 30

    def __post_init__(self):
        if not 0 < self.medium < self.high <= 100:
            raise ValueError("scoring needs 0 < medium < high <= 100")

    @classmethod
    def load(cls, path: str | Path) -> ScoringConfig:
        """Read overrides from a JSON file. Unknown keys are an error, so typos cannot pass silently."""
        data = json.loads(Path(path).read_text("utf-8"))
        unknown = set(data) - {f.name for f in fields(cls)}
        if unknown:
            raise ValueError(f"unknown scoring settings: {', '.join(sorted(unknown))}")
        base = cls()
        for key in ("name_points", "category_limits"):
            if key in data:
                data[key] = {**getattr(base, key), **data[key]}
        return cls(**data)


@dataclass
class Contribution:
    """One line of the score. 'observed' was measured; 'inferred' is our reading of it."""

    key: str
    category: str
    points: int
    label: str
    explanation: str
    kind: str = "observed"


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
    technique_id: str = ""
    technique_detail: str = ""
    dns_status: str = "resolves"
    dns: dict[str, list[str]] = field(default_factory=dict)
    registration: Registration | None = None
    registration_error: str = ""
    certificates: list[CertRecord] = field(default_factory=list)
    ct_hosts: list[str] = field(default_factory=list)
    reputation: dict | None = None
    page_checked: bool = False
    text_match: float = 0.0
    layout_match: float = 0.0
    contributions: list[Contribution] = field(default_factory=list)
    confidence: str = "low"
    confidence_value: int = 0
    checks: list[dict] = field(default_factory=list)


def _confidence(f: Finding, official: Page | None, ct_ok: bool) -> None:
    """How much of the evidence could be collected, weighted by how much each part can say."""
    f.checks = [
        {"name": "Name analysis", "weight": 15, "done": True, "note": ""},
        {"name": "DNS records", "weight": 10, "done": bool(f.dns or f.ips), "note": ""},
        {"name": "Registration date", "weight": 20, "done": f.age_days is not None,
         "note": f.registration_error or "the registry does not publish it"},
        {"name": "Certificate history", "weight": 10, "done": ct_ok or bool(f.certificates),
         "note": "certificate logs were not available"},
        {"name": "Website content", "weight": 30, "done": f.page is not None,
         "note": f.page_error or "page visits were turned off"},
        {"name": "Comparison with the official site", "weight": 15,
         "done": f.page is not None and official is not None,
         "note": "needs both this page and the official page"},
    ]
    for check in f.checks:
        if check["done"]:
            check["note"] = ""
    f.confidence_value = sum(c["weight"] for c in f.checks if c["done"])
    f.confidence = "high" if f.confidence_value >= 80 else "medium" if f.confidence_value >= 50 else "low"


def assess(f: Finding, brand_domain: str, official: Page | None,
           owned: frozenset[str] = frozenset(), config: ScoringConfig = ScoringConfig(),
           ct_ok: bool = True) -> Finding:
    lines: list[Contribution] = []
    used: dict[str, int] = {}

    def add(key: str, category: str, points: int, label: str, explanation: str,
            kind: str = "observed") -> None:
        """Record a signal, trimmed so its category stays within its ceiling."""
        room = config.category_limits.get(category, 100) - used.get(category, 0)
        given = max(min(points, room), 0)
        used[category] = used.get(category, 0) + given
        if given < points:
            explanation += (f" Worth {points} alone, trimmed because related signals in "
                            f"'{CATEGORIES[category].lower()}' already count.")
        lines.append(Contribution(key, category, given, label, explanation, kind))

    brand = split_domain(brand_domain)[0]
    mine = {brand_domain, *owned}

    detail = f" ({f.technique_detail})" if f.technique_detail else ""
    add("name", "identity", config.name_points.get(f.technique, 10), f"name trick: {f.technique}",
        f"The name resembles {brand_domain}{detail}. Resemblance alone does not show intent.", "inferred")
    if f.technique in ("foreign alphabet", "lookalike characters", "subdomain impersonation"):
        rest = skeleton(f.domain.split(".")[0]).replace(skeleton(brand), "", 1)
        if rest and any(skeleton(w) in rest for w in LURE_WORDS):
            add("name-lure", "identity", config.homograph_with_lure, "disguised name with a lure word",
                "A disguised spelling is combined with a word such as login.", "inferred")

    fresh = f.age_days is not None and f.age_days < 90
    if fresh:
        add("domain-age", "registration", config.new_domain if f.age_days < 30 else config.recent_domain,
            f"registered {f.age_days} days ago",
            "Phishing domains are usually used within weeks of registration.")
    if f.cert_age_days is not None and f.cert_age_days < 30 and not fresh:
        # A new domain always has a new certificate, so this only counts when the domain is older.
        add("certificate-age", "registration", config.new_certificate,
            f"certificate issued {f.cert_age_days} days ago",
            "A fresh certificate can mean the site was set up recently. Routine renewals look the same.",
            "inferred")
    if f.mail:
        add("mail", "infrastructure", config.mail, "can receive email",
            "The domain has mail servers, so it could be used to exchange email in the brand's name.")

    cap: tuple[int, str, str] | None = None
    page = f.page
    if page is None:
        cap = (config.cap_no_page, "no page could be read",
               "Without a page there is no evidence of imitation, so the score stays below medium.")
    elif registrable(page.host) in mine:
        cap = (config.cap_official, "sends visitors to the official site, so probably owned by the brand",
               "Defensive registrations usually redirect like this. Check it is really yours: some "
               "attackers redirect scanners to the real site.")
    else:
        if official:
            f.match = similarity(page, official)
            f.text_match, f.layout_match = compare(page, official)
        measured = f"Wording {f.text_match:.0%} shared, HTML structure {f.layout_match:.0%} shared."
        if f.match >= 0.8:
            add("page-match", "imitation", config.page_match_strong,
                f"page is {f.match:.0%} the same as the official one", measured)
        elif f.match >= 0.4:
            add("page-match", "imitation", config.page_match_partial,
                f"page is {f.match:.0%} the same as the official one", measured)
        wanted = brand.replace("-", "")
        if wanted in page.title.lower().replace(" ", "").replace("-", ""):
            add("title", "imitation", config.brand_in_title, "brand name in the page title",
                f"The title is '{page.title[:120]}'.")
        elif len(wanted) >= 5 and wanted in page.text.lower():
            add("text", "imitation", config.brand_in_text, "brand name in the page text",
                "The page mentions the brand. Reviews, news and resellers do too.")
        if official and page.icon_hash and page.icon_hash == official.icon_hash:
            add("icon", "imitation", config.same_icon, "same site icon as the official one",
                "The icon files are byte for byte identical.")
        if uses_host(page.asset_hosts, brand_domain):
            add("assets", "imitation", config.official_assets,
                "loads images or styles from the official site",
                "Copied pages often keep links to the original's files.")
        if page.has_password:
            add("password", "collection", config.password, "asks for a password",
                "The front page has " + ("a password field." if page.password_fields < 2 else
                                             f"{page.password_fields} password fields."))
            here = registrable(page.host)
            away = sorted(h for h in page.form_hosts if "." in h and registrable(h) not in mine | {here})
            if away:
                add("form-target", "collection", config.external_form,
                    "form sends data to a different domain", f"Form destination: {', '.join(away[:5])}.")
            if any(form.has_password and form.insecure for form in page.forms):
                add("form-insecure", "collection", config.insecure_form,
                    "sends the password without encryption", "The form posts to a plain http address.")
        if page.card_fields or page.code_fields:
            what = " and ".join(n for n, on in (("card details", page.card_fields),
                                                ("one-time codes or PINs", page.code_fields)) if on)
            add("sensitive-fields", "collection", config.card_or_code, f"asks for {what}",
                "Read from the names of the input fields.", "inferred")
        if page.obfuscated:
            add("obfuscation", "behaviour", config.obfuscated, "hides code in its scripts",
                "A script unpacks hidden text and runs it. The script was read, never run.")
        if page.hidden_frames:
            add("hidden-frame", "behaviour", config.hidden_frame, "contains an invisible frame",
                f"Hidden frames on the page: {page.hidden_frames}.")
        if registrable(page.host) != registrable(f.domain):
            add("offsite", "behaviour", config.offsite_redirect, "redirects to another domain",
                f"Visitors end up at {page.host}.")
        if page.noindex:
            add("noindex", "behaviour", config.noindex, "asks search engines not to list it",
                "Common on private pages, and on pages that want to stay unnoticed.", "inferred")
        if page.tls_error:
            add("certificate-invalid", "infrastructure", config.bad_certificate, "invalid HTTPS certificate",
                f"The certificate was rejected: {page.tls_error}.")
        if page.parked:
            cap = (config.cap_parked, "parked or for-sale page",
                   "The page is a placeholder. It could be put to use later.")
    if f.reputation:
        hits = f.reputation.get("malicious", 0) + f.reputation.get("suspicious", 0)
        if hits:
            add("vendors", "reputation", config.vendor_each * hits,
                f"flagged by {hits} security vendor{'' if hits == 1 else 's'} on VirusTotal",
                "Vendors can be wrong or copy each other, so this is capped.")

    total = sum(c.points for c in lines)
    if cap and total > cap[0]:
        lines.append(Contribution("cap", "adjustment", cap[0] - total, f"capped at {cap[0]}: {cap[1]}",
                                  cap[2], "inferred"))
        total = cap[0]
    if total > 100:
        lines.append(Contribution("ceiling", "adjustment", 100 - total, "limited to 100",
                                  "The scale stops at 100.", "inferred"))
        total = 100

    f.contributions = lines
    f.reasons = [c.label if c.key in ("cap", "ceiling") else f"+{c.points} {c.label}" for c in lines if c.points]
    f.score = total
    f.level = "high" if total >= config.high else "medium" if total >= config.medium else "low"
    _confidence(f, official, ct_ok)
    return f


def describe_method(config: ScoringConfig = ScoringConfig()) -> dict:
    """The rules in force, for reports and the API."""
    return {"version": SCORING_VERSION, "categories": CATEGORIES, "config": asdict(config),
            "techniques": {k: {"family": fam, "description": text} for k, (fam, text) in TECHNIQUES.items()}}
