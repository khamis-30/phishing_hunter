"""Save the result of a scan: observations, scores, evidence, and what changed since last time."""
from __future__ import annotations

import json
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from phish_hunter.compare import compare_finding
from phish_hunter.domains import registrable
from phish_hunter.net import parse_time

from .models import (
    CertificateObservation,
    DnsObservation,
    Domain,
    DomainEvent,
    Evidence,
    Investigation,
    Observation,
    RiskAssessment,
    Scan,
    ScanReport,
    utcnow,
)

_RANK = {"low": 0, "medium": 1, "high": 2}


def _clean(value):
    """Postgres text cannot hold NUL, which a hostile page may well send."""
    if isinstance(value, str):
        return value.replace("\x00", "")
    if isinstance(value, dict):
        return {_clean(k): _clean(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_clean(v) for v in value]
    return value


def load_report(db: Session, scan_id) -> dict | None:
    report = db.get(ScanReport, (scan_id, "json"))
    return json.loads(report.content) if report else None


def _previous(db: Session, domains: list[Domain]) -> dict[str, dict]:
    """The last finding for each domain, read from the scan that last saw it."""
    found: dict[str, dict] = {}
    for scan_id in {d.last_scan_id for d in domains if d.last_scan_id}:
        names = {d.name for d in domains if d.last_scan_id == scan_id}
        report = load_report(db, scan_id)
        found.update({f["domain"]: f for f in (report or {}).get("findings", []) if f["domain"] in names})
    return found


def _certificate_start(f: dict) -> datetime | None:
    if f["certificates"]:
        return parse_time(f["certificates"][0]["not_before"])
    tls = (f["website"] or {}).get("tls") or {}
    return parse_time(tls.get("not_before", ""))


def _observe(scan: Scan, f: dict, version: str, now: datetime) -> Observation:
    certs = [CertificateObservation(
        source="log", issuer=c["issuer"], subject=c["subject"], serial=c["serial"][:80], names=c["names"],
        not_before=parse_time(c["not_before"]), not_after=parse_time(c["not_after"])) for c in f["certificates"]]
    tls = (f["website"] or {}).get("tls")
    if tls:
        certs.append(CertificateObservation(
            source="site", issuer=tls["issuer"], subject=tls["subject"], serial=tls["serial"][:80],
            names=tls["names"], not_before=parse_time(tls["not_before"]), not_after=parse_time(tls["not_after"]),
            valid=tls["valid"], error=tls["error"]))
    return Observation(
        scan_id=scan.id, observed_at=now, dns_status=f["dns_status"], page_checked=f["page_checked"],
        page_error=f["page_error"] or "", website=f["website"], registration=f["registration"],
        registration_error=f["registration_error"] or "", reputation=f["reputation"],
        dns=[DnsObservation(record_type=kind, value=v) for kind, values in f["dns"].items() for v in values],
        certificates=certs,
        assessment=RiskAssessment(
            score=f["score"], level=f["level"], confidence=f["confidence"], confidence_value=f["confidence_value"],
            checks=f["checks"], scoring_version=version,
            evidence=[Evidence(position=i, **{k: c[k] for k in (
                "key", "category", "kind", "points", "label", "explanation")})
                for i, c in enumerate(f["contributions"])]))


def save_findings(db: Session, scan: Scan, data: dict) -> dict:
    """Store every finding and return the scan's counts. Marks findings in `data` as new."""
    data.update(_clean(data))
    now = utcnow()
    known = {d.name: d for d in db.scalars(select(Domain).where(Domain.brand_id == scan.brand_id))}
    before = _previous(db, list(known.values()))
    counts = {"names_checked": data["names_checked"], "live": len(data["findings"]),
              "high": 0, "medium": 0, "low": 0, "new": 0, "changed": 0, "inactive": 0}

    def event(domain: Domain, kind: str, old=None, new=None) -> None:
        db.add(DomainEvent(org_id=scan.org_id, domain_id=domain.id, scan_id=scan.id, kind=kind,
                           before=old, after=new, at=now))

    seen = set()
    for f in data["findings"]:
        seen.add(f["domain"])
        counts[f["level"]] += 1
        domain = known.get(f["domain"])
        state = {"score": f["score"], "level": f["level"], "confidence": f["confidence"]}
        f["new"] = domain is None
        old_level, was_active = (domain.level, domain.active) if domain else ("low", False)
        if domain is None:
            counts["new"] += 1
            domain = Domain(org_id=scan.org_id, brand_id=scan.brand_id, name=f["domain"],
                            unicode_name=f["displayed_as"], registrable=registrable(f["domain"]),
                            technique=f["technique"], technique_detail=f["technique_detail"][:200],
                            source=f["source"], first_seen=now, case=Investigation(status="new"))
            db.add(domain)
        domain.active, domain.dns_status = True, f["dns_status"]
        domain.score, domain.level, domain.confidence = f["score"], f["level"], f["confidence"]
        # Keep an older date when this scan could not get one.
        domain.registered_at = parse_time((f["registration"] or {}).get("registered", "")) or domain.registered_at
        domain.certificate_at = _certificate_start(f) or domain.certificate_at
        domain.last_seen, domain.last_scan_id = now, scan.id
        observation = _observe(scan, f, data["scoring_version"], now)
        db.flush()
        observation.domain_id = domain.id
        db.add(observation)
        if f["new"]:
            event(domain, "new", None, state)
            continue
        if not was_active:
            event(domain, "reactivated", None, state)
            counts["changed"] += 1
        elif f["domain"] in before:
            changes = compare_finding(before[f["domain"]], f)
            for c in changes:
                event(domain, c["change"], c["before"], c["after"])
            counts["changed"] += bool(changes)
        if _RANK[f["level"]] > _RANK[old_level] and domain.case.status in (
                "dismissed", "resolved", "monitoring"):
            event(domain, "reopened", {"status": domain.case.status}, {"status": "new"})
            domain.case.status = "new"

    answered = set(data["names"]) - set(data["unchecked"])
    for name, domain in known.items():
        if name not in seen and domain.active and name in answered:
            domain.active, domain.dns_status = False, "inactive"
            counts["inactive"] += 1
            event(domain, "inactive", {"score": domain.score, "level": domain.level})
    return counts
