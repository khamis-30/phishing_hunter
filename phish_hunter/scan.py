"""The hunt: gather candidates, keep the live ones, inspect and score them."""
from __future__ import annotations

import secrets
import threading
from collections.abc import Callable, Iterable
from concurrent.futures import Future, ThreadPoolExecutor, as_completed, wait
from dataclasses import dataclass, field

from .domains import (
    TECHNIQUES,
    GeneratorConfig,
    brand_domain,
    classify,
    classify_host,
    generate_candidates,
    normalise,
    registrable,
    split_domain,
)
from .net import Blocked, days_since, now_iso
from .page import Page
from .score import Finding, ScoringConfig, assess

STAGES = {
    "generation": "Domain generation",
    "certificates-log": "Certificate Transparency discovery",
    "dns": "DNS resolution",
    "registration": "Registration intelligence",
    "certificates": "Certificate analysis",
    "website": "Website inspection",
    "scoring": "Risk scoring",
    "report": "Report generation",
}


class Cancelled(Exception):
    """The person who started the scan asked it to stop."""


@dataclass
class Result:
    domain: str
    checked: int = 0
    findings: list[Finding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    names: list[str] = field(default_factory=list)  # Everything looked up, live or not.
    unchecked: list[str] = field(default_factory=list)  # DNS failed, so their state is unknown.
    sources: list[dict] = field(default_factory=list)
    options: dict = field(default_factory=dict)
    owned: list[str] = field(default_factory=list)
    official: Page | None = None
    started_at: str = ""
    finished_at: str = ""
    demo: bool = False


class _Progress:
    """Counts finished work and passes it on. Nothing is estimated."""

    def __init__(self, report: Callable[[str, int, int], None], cancelled: Callable[[], bool]):
        self._report, self._cancelled = report, cancelled
        self._lock = threading.Lock()

    def check(self) -> None:
        if self._cancelled():
            raise Cancelled

    def start(self, stage: str, total: int) -> None:
        self.check()
        self._report(stage, 0, total)

    def waiting(self, work):
        """Do one slow request, but stop waiting for it as soon as the scan is cancelled."""
        job: Future = Future()

        def run():
            try:
                job.set_result(work())
            except BaseException as exc:
                job.set_exception(exc)
        threading.Thread(target=run, daemon=True).start()
        while not wait([job], timeout=0.5).done:
            self.check()
        return job.result()

    def each(self, pool: ThreadPoolExecutor, stage: str, work, items: list) -> list:
        """Run work on every item, reporting after each. Results keep the order of the items."""
        self.start(stage, len(items))
        jobs = {pool.submit(self._guard, work, item): i for i, item in enumerate(items)}
        out: list = [None] * len(items)
        try:
            for done, job in enumerate(as_completed(jobs), 1):
                out[jobs[job]] = job.result()
                self._report(stage, done, len(items))
        except BaseException:
            for job in jobs:
                job.cancel()
            raise
        return out

    def _guard(self, work, item):
        self.check()
        return work(item)


def hunt(target: str, net, *, use_ct: bool = True, fetch: bool = True, limit: int = 0,
         owned: tuple[str, ...] = (), workers: int = 20, log=lambda message: None,
         generator: GeneratorConfig | None = None, scoring: ScoringConfig = ScoringConfig(),
         known: Iterable[str] = (), reputation_limit: int = 20,
         progress: Callable[[str, int, int], None] = lambda stage, done, total: None,
         cancelled: Callable[[], bool] = lambda: False) -> Result:
    """Run a scan. `known` names from earlier scans are always checked again."""
    domain = brand_domain(target)
    mine = frozenset(registrable(normalise(o)) for o in owned)
    config = generator or GeneratorConfig(limit=limit)
    result = Result(domain, started_at=now_iso(), owned=sorted(mine), demo=getattr(net, "demo", False),
                    options={"certificate_logs": use_ct, "page_visits": fetch, "limit": config.limit,
                             "techniques": sorted(config.techniques), "tlds": list(config.tlds),
                             "words": list(config.words)})
    steps = _Progress(progress, cancelled)

    steps.start("generation", 1)
    candidates = {c.domain: Finding(c.domain, c.family, technique_id=c.technique, technique_detail=c.detail)
                  for c in generate_candidates(domain, config)}
    progress("generation", 1, 1)
    log(f"{len(candidates)} lookalike names generated for {domain}")

    steps.start("certificates-log", 1)
    ct_ok = False
    logged = {}
    if use_ct:
        try:
            logged = steps.waiting(lambda: net.ct_records(split_domain(domain)[0]))
            ct_ok = True
        except (OSError, ValueError) as exc:
            result.warnings.append(f"Certificate logs were not searched: {exc}")
        extra = 0
        for name, entry in logged.items():
            if name == domain or name in mine:
                continue
            trick = classify(name, domain)
            matches = [name] if trick else [
                h for h in sorted(entry.hosts, key=len) if classify_host(h, domain)][:3]
            for host in matches:
                if host not in candidates:
                    candidates[host] = Finding(host, trick or "subdomain impersonation",
                                               source="certificate log",
                                               technique_detail="seen in a public certificate")
                    extra += 1
        log(f"{extra} more found in certificate logs")
    for name in known:
        if name not in candidates and name != domain:
            trick = classify(name, domain) or classify_host(name, domain) or "contains brand name"
            candidates[name] = Finding(name, trick, source="earlier scan",
                                       technique_detail="found by an earlier scan")
    progress("certificates-log", 1, 1)

    todo = [f for f in candidates.values() if registrable(f.domain) not in mine | {domain}]
    result.checked = len(todo)
    result.names = [f.domain for f in todo]

    with ThreadPoolExecutor(workers) as pool:
        errors: list[Exception] = []

        def lookup(f: Finding) -> None:
            try:
                answer = net.probe(f.domain)
                f.dns_status, f.ips = answer.status, answer.a + answer.aaaa
                if answer.a:
                    f.dns["A"] = sorted(answer.a)
                if answer.status == "no-address":
                    # No website, but such a name can still send and receive mail.
                    f.mail = net.has_mail(f.domain)
                elif answer.status == "resolves":
                    f.dns.update({k: v for k, v in net.dns_records(f.domain).items() if v or k != "AAAA"})
                    f.mail = bool(f.dns.get("MX"))
            except (OSError, ValueError) as exc:
                f.dns_status = "unknown"
                errors.append(exc)

        steps.each(pool, "dns", lookup, todo)
        if errors:
            result.unchecked = sorted(f.domain for f in todo if f.dns_status == "unknown")
            result.warnings.append(
                f"{len(errors)} of {len(todo)} DNS lookups failed, so some names were "
                f"not checked: {errors[0]}")
        live = [f for f in todo if f.ips or (f.dns_status == "no-address" and f.mail)]
        live = _drop_wildcards(live, net, pool, result)
        log(f"{len(live)} are live")

        age_errors: list[Exception] = []

        def register(f: Finding) -> None:
            try:
                f.registration = net.registration(f.domain)
                f.age_days = f.registration.age_days
            except (OSError, ValueError) as exc:
                f.registration_error = str(exc)[:200] or type(exc).__name__
                age_errors.append(exc)

        steps.each(pool, "registration", register, live)
        if age_errors:
            result.warnings.append(
                f"Domain age is unknown for {len(age_errors)} of {len(live)} live names, "
                f"so new registrations may be scored too low: {age_errors[0]}")

        def certify(f: Finding) -> None:
            entry = logged.get(f.domain) or logged.get(registrable(f.domain))
            if entry:
                # A certificate for one host of a shared platform says nothing about the others.
                own = [c for c in entry.certificates if f.domain in c.names]
                f.certificates = own or entry.certificates
                f.cert_age_days = days_since(f.certificates[0].not_before) if f.certificates else None
                f.ct_hosts = sorted(entry.hosts)[:50]

        steps.each(pool, "certificates", certify, live)

        steps.start("website", len(live) + 1 if fetch else 0)
        if fetch:
            try:
                result.official = net.fetch(domain)
            except (OSError, Blocked, ValueError) as exc:
                result.warnings.append(
                    f"Official page could not be read, so pages were not compared: {exc}")

            def visit(f: Finding) -> None:
                f.page_checked = True
                if not f.ips:
                    f.page_error = "the name has no web address"
                    return
                try:
                    f.page = net.fetch(f.domain)
                    if f.cert_age_days is None and f.page.tls and f.page.tls.valid:
                        f.cert_age_days = days_since(f.page.tls.not_before)
                except (OSError, Blocked, ValueError) as exc:
                    f.page_error = str(exc)[:300] or type(exc).__name__

            steps.each(pool, "website", visit, live)

        steps.start("scoring", len(live))
        for f in live:
            assess(f, domain, result.official, mine, scoring, ct_ok)
        reputation = getattr(net, "reputation", None)
        if reputation and getattr(net, "virustotal_key", ""):
            # The free plan is slow, so only the most suspicious names are looked up.
            for f in sorted(live, key=lambda f: -f.score)[:reputation_limit]:
                steps.check()
                try:
                    f.reputation = reputation(f.domain)
                except (OSError, ValueError) as exc:
                    result.warnings.append(f"VirusTotal lookups stopped: {exc}")
                    break
                assess(f, domain, result.official, mine, scoring, ct_ok)
        progress("scoring", len(live), len(live))

    result.findings = sorted(live, key=lambda f: (-f.score, f.domain))
    result.sources = [s.as_dict() for s in getattr(net, "sources", {}).values()]
    result.finished_at = now_iso()
    return result


def _drop_wildcards(live: list[Finding], net, pool, result: Result) -> list[Finding]:
    """Some parents answer for every name under them. A hit there says nothing about the name."""
    def parent(f: Finding) -> str:
        if f.technique == TECHNIQUES["subdomain"][0] and f.source == "generated":
            return registrable(f.domain)
        return split_domain(f.domain)[1]

    parents = sorted({parent(f) for f in live if f.source == "generated"})

    def answers_all(name: str) -> bool:
        try:
            return net.probe(f"ph-{secrets.token_hex(8)}.{name}").status == "resolves"
        except (OSError, ValueError):
            return False

    wild = {p for p, yes in zip(parents, pool.map(answers_all, parents), strict=True) if yes}
    kept = [f for f in live if f.source != "generated" or parent(f) not in wild]
    if len(kept) < len(live):
        result.warnings.append(
            f"{len(live) - len(kept)} names were left out because their parent domain answers for "
            f"every name: {', '.join(sorted(wild)[:5])}")
    return kept
