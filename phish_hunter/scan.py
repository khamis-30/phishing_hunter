"""The hunt: gather candidates, keep the live ones, inspect and score them."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from .domains import classify, generate, normalise, registrable, split_domain
from .net import Blocked
from .score import Finding, assess


@dataclass
class Result:
    domain: str
    checked: int = 0
    findings: list[Finding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def hunt(target: str, net, *, use_ct: bool = True, fetch: bool = True, limit: int = 0,
         owned: tuple[str, ...] = (), workers: int = 20, log=lambda message: None) -> Result:
    domain = registrable(normalise(target))
    mine = frozenset(registrable(normalise(o)) for o in owned)
    result = Result(domain)
    candidates = {d: Finding(d, t) for d, t in generate(domain).items()}
    if limit:
        candidates = dict(list(candidates.items())[:limit])
    log(f"{len(candidates)} lookalike names generated for {domain}")

    if use_ct:
        try:
            logged = net.certificates(split_domain(domain)[0])
        except (OSError, ValueError) as exc:
            logged = {}
            result.warnings.append(f"Certificate logs were not searched: {exc}")
        extra = 0
        for name, age in logged.items():
            trick = classify(name, domain)
            if trick is None:
                continue
            if name not in candidates:
                candidates[name] = Finding(name, trick, source="certificate log")
                extra += 1
            candidates[name].cert_age_days = age
        log(f"{extra} more found in certificate logs")

    todo = [f for f in candidates.values() if f.domain not in mine]
    result.checked = len(todo)

    def lookup(f: Finding):
        try:
            f.ips = net.resolve(f.domain)
        except (OSError, ValueError) as exc:
            return exc
        return None

    with ThreadPoolExecutor(workers) as pool:
        errors = [e for e in pool.map(lookup, todo) if e]
        if errors:
            result.warnings.append(
                f"{len(errors)} of {len(todo)} DNS lookups failed, so some names were "
                f"not checked: {errors[0]}")
        live = [f for f in todo if f.ips]
        log(f"{len(live)} are live")

        official = None
        if fetch:
            try:
                official = net.fetch(domain)
            except (OSError, Blocked) as exc:
                result.warnings.append(
                    f"Official page could not be read, so pages were not compared: {exc}")

        age_errors: list[Exception] = []

        def inspect(f: Finding) -> Finding:
            try:
                f.mail = net.has_mail(f.domain)
            except (OSError, ValueError):
                pass
            try:
                f.age_days = net.domain_age(f.domain)
            except (OSError, ValueError) as exc:
                age_errors.append(exc)
            if fetch:
                try:
                    f.page = net.fetch(f.domain)
                except (OSError, Blocked) as exc:
                    f.page_error = str(exc)
            return assess(f, domain, official, mine)

        result.findings = sorted(pool.map(inspect, live), key=lambda f: (-f.score, f.domain))
        if age_errors:
            result.warnings.append(
                f"Domain age is unknown for {len(age_errors)} of {len(live)} live names, "
                f"so new registrations may be scored too low: {age_errors[0]}")
    return result
