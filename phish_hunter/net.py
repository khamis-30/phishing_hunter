"""Intelligence sources: DNS, certificate logs, registration data, VirusTotal and page visits.

Each source has its own pace, retries and circuit breaker, and records whether it answered.
"""
from __future__ import annotations

import http.client
import json
import re
import threading
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import ClassVar, Protocol
from urllib.parse import quote, urljoin

from . import __version__
from .domains import normalise, registrable, registry_domain
from .page import Page, icon_digest, parse
from .safe_http import Blocked, SafeClient, Tls, WrongType

__all__ = ["Blocked", "Cache", "CertRecord", "CtEntry", "DnsAnswer", "Network", "Registration",
           "SourceStatus", "days_since"]

USER_AGENT = f"phish-hunter/{__version__}"
MAX_JSON = 40_000_000
RDAP_BOOTSTRAP = "https://data.iana.org/rdap/dns.json"
SOURCES = {
    "dns": "DNS over HTTPS (dns.google, then cloudflare-dns.com)",
    "ct": "Certificate Transparency (crt.sh)",
    "rdap": "Registration data (RDAP)",
    "web": "Direct page visits",
    "virustotal": "VirusTotal",
}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def parse_time(stamp: str) -> datetime | None:
    try:
        when = datetime.fromisoformat((stamp or "").replace("Z", "+00:00"))
    except ValueError:
        return None
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


def days_since(stamp: str) -> int | None:
    when = parse_time(stamp)
    return None if when is None else max((datetime.now(timezone.utc) - when).days, 0)


@dataclass
class DnsAnswer:
    """status: 'resolves', 'no-address' (registered, but no web address) or 'nxdomain'."""

    status: str
    a: list[str] = field(default_factory=list)
    aaaa: list[str] = field(default_factory=list)


@dataclass
class CertRecord:
    issuer: str = ""
    subject: str = ""
    not_before: str = ""
    not_after: str = ""
    serial: str = ""
    names: list[str] = field(default_factory=list)


@dataclass
class CtEntry:
    """Certificates logged for one registrable domain, newest first."""

    hosts: set[str] = field(default_factory=set)
    certificates: list[CertRecord] = field(default_factory=list)

    @property
    def age_days(self) -> int | None:
        return days_since(self.certificates[0].not_before) if self.certificates else None


@dataclass
class Registration:
    found: bool = False
    registered: str = ""
    updated: str = ""
    expires: str = ""
    registrar: str = ""
    statuses: list[str] = field(default_factory=list)
    nameservers: list[str] = field(default_factory=list)
    source: str = ""

    @property
    def age_days(self) -> int | None:
        return days_since(self.registered)


@dataclass
class SourceStatus:
    """What happened when a source was asked. 'status' is worked out from the counts."""

    name: str
    label: str
    requests: int = 0
    failures: int = 0
    cached: int = 0
    last_error: str = ""
    first_used: str = ""
    last_used: str = ""
    skipped: str = ""

    @property
    def status(self) -> str:
        if not self.requests and not self.cached:
            return "not used"
        if self.requests and self.failures >= self.requests and not self.cached:
            return "unavailable"
        return "partial" if self.failures else "available"

    def as_dict(self) -> dict:
        return {**asdict(self), "status": self.status}


class Cache(Protocol):
    def get(self, key: str) -> object | None: ...
    def set(self, key: str, value: object, seconds: int) -> None: ...


class _Pacer:
    """Spaces out calls to one service. Shared by every scan in the process."""

    _all: ClassVar[dict[str, _Pacer]] = {}
    _guard = threading.Lock()

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.next = 0.0

    @classmethod
    def wait(cls, service: str, gap: float) -> None:
        with cls._guard:
            pacer = cls._all.setdefault(service, cls())
        with pacer.lock:
            now = time.monotonic()
            slot = max(now, pacer.next)
            pacer.next = slot + gap
        if slot > now:
            time.sleep(slot - now)


class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith("https://"):
            raise urllib.error.HTTPError(req.full_url, code, "redirect to an insecure link", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_HttpsOnly)


class CircuitOpen(OSError):
    pass


def _txt(value: str) -> str:
    """Join the quoted chunks of a TXT record."""
    return "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', value)) or value


class Network:
    BREAK_AFTER = 5  # Failures in a row before a source is left alone for this scan.

    def __init__(self, timeout: float = 8.0, allow_private: bool = False, *,
                 virustotal_key: str = "", cache: Cache | None = None):
        self.timeout = timeout
        self.web = SafeClient(timeout, USER_AGENT, allow_private=allow_private)
        self.virustotal_key = virustotal_key
        self.cache = cache
        self.pause = lambda seconds: time.sleep(seconds)  # A worker replaces this to stop early.
        self.sources = {k: SourceStatus(k, v) for k, v in SOURCES.items()}
        if not virustotal_key:
            self.sources["virustotal"].skipped = "no API key configured"
        self._lock = threading.Lock()
        self._streak: dict[str, int] = {}
        self._bootstrap: dict[str, str] | None = None
        self._bootstrap_lock = threading.Lock()

    # --- shared plumbing ---------------------------------------------------
    def _json(self, url: str, timeout: float | None = None, headers: dict | None = None):
        request = urllib.request.Request(url, headers={  # noqa: S310 - callers pass fixed https links
            "User-Agent": USER_AGENT, "Accept": "application/dns-json, application/rdap+json, "
            "application/json;q=0.9", **(headers or {})})
        with _OPENER.open(request, timeout=timeout or self.timeout) as reply:
            body = reply.read(MAX_JSON + 1)
            if len(body) > MAX_JSON:
                raise OSError("the answer is too large")
            return json.loads(body)

    def _note(self, source: str, error: Exception | None = None, *, cached: bool = False) -> None:
        with self._lock:
            status = self.sources[source]
            stamp = now_iso()
            status.first_used = status.first_used or stamp
            status.last_used = stamp
            if cached:
                status.cached += 1
                return
            status.requests += 1
            if error is None:
                self._streak[source] = 0
            else:
                status.failures += 1
                status.last_error = str(error)[:200] or type(error).__name__
                self._streak[source] = self._streak.get(source, 0) + 1

    def _check(self, source: str) -> None:
        if self._streak.get(source, 0) >= self.BREAK_AFTER:
            raise CircuitOpen("skipped after repeated failures")

    def _cached(self, source: str, key: str, seconds: int, load):
        """Return a stored answer, or load and store it. Failures are never stored."""
        if self.cache is None:
            return load()
        full = f"{source}:{key}"
        hit = self.cache.get(full)
        if hit is not None:
            self._note(source, cached=True)
            return hit
        value = load()
        self.cache.set(full, value, seconds)
        return value

    # --- DNS ---------------------------------------------------------------
    def _dns_raw(self, host: str, kind: str) -> dict:
        """Ask Google, then Cloudflare, so one outage does not stop a scan."""
        error: Exception = OSError("no DNS server answered")
        for attempt, server in enumerate(("https://dns.google/resolve",
                                          "https://cloudflare-dns.com/dns-query",
                                          "https://dns.google/resolve")):
            if attempt == 2:
                self.pause(0.5)
            try:
                data = self._json(f"{server}?name={quote(host)}&type={kind}")
                if data.get("Status") not in (0, 3):
                    raise OSError(f"DNS error {data.get('Status')} for {host}")
            except (OSError, ValueError) as exc:
                error = exc
                continue
            self._note("dns")
            return data
        self._note("dns", error)
        raise OSError(str(error))

    def _dns(self, host: str, kind: str, code: int) -> list[str]:
        return [a["data"] for a in self._dns_raw(host, kind).get("Answer", []) if a.get("type") == code]

    def probe(self, host: str) -> DnsAnswer:
        """Does this name exist, and where does it point? Raises OSError on failure."""
        data = self._dns_raw(host, "A")
        if data.get("Status") == 3:
            return DnsAnswer("nxdomain")
        a = [x["data"] for x in data.get("Answer", []) if x.get("type") == 1]
        aaaa = [] if a else self._dns(host, "AAAA", 28)
        return DnsAnswer("resolves" if a or aaaa else "no-address", a, aaaa)

    def resolve(self, host: str) -> list[str]:
        """Addresses; [] means there are none. Raises OSError on failure."""
        answer = self.probe(host)
        return answer.a + answer.aaaa

    def mail_servers(self, host: str) -> list[str]:
        # "0 ." is a null MX: the domain says it accepts no mail.
        return sorted(mx.rstrip(".") for mx in self._dns(host, "MX", 15) if not mx.endswith(" ."))

    def has_mail(self, host: str) -> bool:
        return bool(self.mail_servers(host))

    def dns_records(self, host: str) -> dict[str, list[str]]:
        """The records an analyst wants for a live name. A type that failed is left out."""
        found: dict[str, list[str]] = {}
        for kind, code in (("AAAA", 28), ("NS", 2), ("TXT", 16)):
            try:
                rows = self._dns(host, kind, code)
            except OSError:
                continue
            clean = _txt if kind == "TXT" else (lambda v: v.rstrip(".").lower())
            found[kind] = sorted({clean(r)[:500] for r in rows})[:30]
        try:
            found["MX"] = self.mail_servers(host)
        except OSError:
            pass
        return found

    # --- certificate logs --------------------------------------------------
    def ct_records(self, brand: str, attempts: int = 3) -> dict[str, CtEntry]:
        """{registrable domain: its certificates} for logged names starting with the brand.

        A leading wildcard ('%brand%') would find more, but crt.sh cannot use its index
        for that and answers with an empty list for popular names.
        """
        rows = self._cached("ct", brand, 6 * 3600, lambda: self._ct_rows(brand, attempts))
        found: dict[str, CtEntry] = {}
        for row in rows:
            record = CertRecord(row.get("issuer_name") or "", row.get("common_name") or "",
                                row.get("not_before") or "", row.get("not_after") or "",
                                row.get("serial_number") or "")
            for name in sorted(set((row.get("name_value") or "").splitlines())):
                try:
                    host = normalise(name)
                except ValueError:
                    continue
                entry = found.setdefault(registrable(host), CtEntry())
                if len(entry.hosts) < 200:
                    entry.hosts.add(host)
                if record not in entry.certificates:
                    entry.certificates.append(record)
                if len(record.names) < 20 and host not in record.names:
                    record.names.append(host)
        for entry in found.values():
            entry.certificates.sort(key=lambda c: c.not_before, reverse=True)
            del entry.certificates[20:]
        return found

    def _ct_rows(self, brand: str, attempts: int) -> list[dict]:
        url = f"https://crt.sh/?q={quote(f'{brand}%')}&output=json&exclude=expired&deduplicate=Y"
        for attempt in range(attempts):
            _Pacer.wait("crt.sh", 2.0)
            try:
                rows = self._json(url, timeout=60)
                if not rows:  # An overloaded crt.sh also answers like this.
                    raise OSError("crt.sh returned no certificates")
                self._note("ct")
                keep = ("issuer_name", "common_name", "not_before", "not_after", "serial_number", "name_value")
                return [{k: row.get(k) for k in keep} for row in rows]
            except (OSError, ValueError) as exc:
                self._note("ct", exc)
                if attempt == attempts - 1:
                    raise
                self.pause(12 * (attempt + 1))  # crt.sh is slow and often overloaded.
        return []

    def certificates(self, brand: str, attempts: int = 3) -> dict[str, int | None]:
        """{registrable domain: days since its newest certificate}."""
        return {d: e.age_days for d, e in self.ct_records(brand, attempts).items()}

    # --- registration ------------------------------------------------------
    def _rdap_server(self, domain: str) -> str:
        """The registry's own server from IANA's list, or the public rdap.org redirector."""
        with self._bootstrap_lock:
            if self._bootstrap is None:
                try:
                    data = self._cached("rdap", "bootstrap", 7 * 86400, lambda: self._json(RDAP_BOOTSTRAP))
                    self._bootstrap = {
                        tld: next(u for u in urls if u.startswith("https://"))
                        for tlds, urls in data["services"] for tld in tlds
                        if any(u.startswith("https://") for u in urls)}
                except (OSError, ValueError, KeyError, TypeError):
                    self._bootstrap = {}
        return self._bootstrap.get(domain.rsplit(".", 1)[-1], "https://rdap.org/")

    def registration(self, domain: str) -> Registration:
        """Who registered it and when. Raises OSError on failure."""
        domain = registry_domain(domain)
        self._check("rdap")
        data = self._cached("rdap", domain, 86400, lambda: self._rdap_load(domain))
        return Registration(**data)

    def _rdap_load(self, domain: str) -> dict:
        server = self._rdap_server(domain)
        self._check("rdap")
        # rdap.org allows 10 requests in 10 seconds. Registries publish no figure, so stay modest.
        gap = 1.1 if "rdap.org" in server else 0.4
        data = None
        for attempt in range(2):
            _Pacer.wait(server, gap)
            try:
                data = self._json(f"{server.rstrip('/')}/domain/{quote(domain)}")
                break
            except urllib.error.HTTPError as exc:
                if exc.code == 404:  # This registry has no public record.
                    self._note("rdap")
                    return asdict(Registration(source=server))
                if exc.code == 429 and attempt == 0:
                    wait = exc.headers.get("Retry-After", "") if exc.headers else ""
                    self.pause(min(int(wait), 30) if wait.isdigit() else 5)
                    continue
                self._note("rdap", exc)
                raise
            except (OSError, ValueError) as exc:
                self._note("rdap", exc)
                raise OSError(str(exc)) from exc
        self._note("rdap")
        return asdict(self._read_rdap(data or {}, server))

    @staticmethod
    def _read_rdap(data: dict, server: str) -> Registration:
        events = {e.get("eventAction"): e.get("eventDate") or "" for e in data.get("events") or []}
        registrar = ""
        for entity in data.get("entities") or []:
            if "registrar" in (entity.get("roles") or []):
                card = entity.get("vcardArray") or [None, []]
                registrar = next((str(f[3]) for f in card[1] if f and f[0] == "fn"), "") \
                    or entity.get("handle") or ""
                break
        return Registration(
            True, events.get("registration", ""), events.get("last changed", ""),
            events.get("expiration", ""), registrar[:200],
            [str(s) for s in (data.get("status") or [])][:20],
            sorted(str(n.get("ldhName") or "").lower().rstrip(".") for n in data.get("nameservers") or [])[:20],
            server)

    def domain_age(self, domain: str) -> int | None:
        """Days since registration, or None if not published. Raises OSError on failure."""
        return self.registration(domain).age_days

    # --- reputation --------------------------------------------------------
    def reputation(self, domain: str) -> dict | None:
        """VirusTotal's verdict counts, or None when no key is set. Raises OSError on failure."""
        if not self.virustotal_key:
            return None
        self._check("virustotal")
        return self._cached("virustotal", domain, 86400, lambda: self._virustotal(domain))

    def _virustotal(self, domain: str) -> dict:
        _Pacer.wait("virustotal", 15.5)  # The free plan allows 4 lookups a minute.
        try:
            data = self._json(f"https://www.virustotal.com/api/v3/domains/{quote(domain)}", None,
                              {"x-apikey": self.virustotal_key, "Accept": "application/json"})
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                self._note("virustotal")
                return {"known": False, "checked_at": now_iso()}
            self._note("virustotal", exc)
            raise
        except (OSError, ValueError) as exc:
            self._note("virustotal", exc)
            raise OSError(str(exc)) from exc
        self._note("virustotal")
        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        return {"known": True, "checked_at": now_iso(),
                **{k: int(stats.get(k, 0)) for k in ("malicious", "suspicious", "harmless", "undetected")}}

    # --- pages -------------------------------------------------------------
    def get(self, url: str) -> tuple[str, str, bytes]:
        """GET with a size limit, re-checking the address on every redirect."""
        reply = self.web.get(url)
        return reply.url, reply.content_type, reply.body

    def fetch(self, domain: str) -> Page:
        """Read a site's front page. Tries HTTPS, then plain HTTP."""
        error: Exception | None = None
        tls_error = ""
        kinds = ("text/html", "application/xhtml", "text/plain")
        for scheme in ("https", "http"):
            try:
                reply = self.web.get(f"{scheme}://{domain}/", accept=kinds)
                break
            except Blocked as exc:
                self._note("web")
                raise exc
            except (OSError, http.client.HTTPException, ValueError) as exc:
                if "CERTIFICATE_VERIFY_FAILED" in str(exc):
                    tls_error = str(getattr(exc, "verify_message", "")) or "certificate not trusted"
                error = error or exc
                if isinstance(exc, WrongType):
                    self._note("web")
                    raise
        else:
            # A site that is down says nothing about our own connection, so it is not a source failure.
            self._note("web")
            raise OSError(str(error))
        self._note("web")
        charset = "utf-8"
        if "charset=" in reply.content_type.lower():
            charset = reply.content_type.lower().split("charset=", 1)[1].split(";")[0].strip(" \"'")
        try:
            html = reply.body.decode(charset, "replace")
        except (LookupError, UnicodeError):
            html = reply.body.decode("utf-8", "replace")
        page = parse(reply.url, html)
        page.status, page.server, page.content_type = reply.status, reply.server, reply.content_type
        page.truncated, page.redirects = reply.truncated, reply.redirects
        page.tls = reply.tls or (Tls(False, tls_error) if tls_error else None)
        page.tls_error = tls_error
        try:
            icon = self.web.get(page.icon_url or urljoin(reply.url, "/favicon.ico"), max_bytes=300_000,
                                accept=("image/", "application/octet-stream", "text/html"))
            if not icon.body.lstrip().lower().startswith((b"<!doctype html", b"<html")):  # An error page.
                page.icon_hash = icon_digest(icon.body)
        except (OSError, Blocked, http.client.HTTPException, ValueError):
            pass
        return page
