"""All network access: DNS, certificate logs, registration data and page fetches."""
from __future__ import annotations

import http.client
import ipaddress
import json
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from urllib.parse import quote, urljoin, urlsplit

from .domains import normalise, registrable
from .page import Page, icon_digest, parse

USER_AGENT = "phish-hunter/0.1"
MAX_BYTES = 1_000_000
MAX_REDIRECTS = 5


class Blocked(Exception):
    """The address is not on the public internet, so it must not be fetched."""


def days_since(stamp: str) -> int | None:
    try:
        when = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    except ValueError:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return max((datetime.now(timezone.utc) - when).days, 0)


class _PinnedHTTP(http.client.HTTPConnection):
    """Connects to an address that was already checked, not a fresh DNS answer."""

    def __init__(self, host, port, ip, timeout):
        super().__init__(host, port, timeout=timeout)
        self.ip = ip

    def connect(self):
        self.sock = socket.create_connection((self.ip, self.port), self.timeout)


class _PinnedHTTPS(_PinnedHTTP):
    def connect(self):
        super().connect()
        self.sock = ssl.create_default_context().wrap_socket(
            self.sock, server_hostname=self.host)


class Network:
    def __init__(self, timeout: float = 8.0, allow_private: bool = False):
        self.timeout = timeout
        self.allow_private = allow_private  # Only the tests set this.
        self._rdap_lock = threading.Lock()
        self._rdap_next = 0.0
        self._rdap_failures = 0

    # --- lookups -----------------------------------------------------------
    def _json(self, url: str, timeout: float | None = None):
        request = urllib.request.Request(url, headers={
            "User-Agent": USER_AGENT, "Accept": "application/json, application/rdap+json"})
        with urllib.request.urlopen(request, timeout=timeout or self.timeout) as reply:
            return json.load(reply)

    def _dns(self, host: str, kind: str, code: int) -> list[str]:
        data = self._json(f"https://dns.google/resolve?name={quote(host)}&type={kind}")
        if data.get("Status") not in (0, 3):
            raise OSError(f"DNS error {data.get('Status')} for {host}")
        return [a["data"] for a in data.get("Answer", []) if a.get("type") == code]

    def resolve(self, host: str) -> list[str]:
        """IPv4 addresses; [] means the name does not exist. Raises OSError on failure."""
        return self._dns(host, "A", 1)

    def has_mail(self, host: str) -> bool:
        # "0 ." is a null MX: the domain says it accepts no mail.
        return any(not mx.endswith(" .") for mx in self._dns(host, "MX", 15))

    def certificates(self, brand: str, attempts: int = 3) -> dict[str, int | None]:
        """{registrable domain: days since newest certificate} for names starting with the brand.

        A leading wildcard ('%brand%') would find more, but crt.sh cannot use its index
        for that and answers with an empty list for popular names.
        """
        url = f"https://crt.sh/?q={quote(f'{brand}%')}&output=json&exclude=expired"
        for attempt in range(attempts):
            try:
                rows = self._json(url, timeout=60)
                if not rows:  # An overloaded crt.sh also answers like this.
                    raise OSError("crt.sh returned no certificates")
                break
            except (OSError, ValueError):
                if attempt == attempts - 1:
                    raise
                time.sleep(12 * (attempt + 1))  # crt.sh is slow and often overloaded.
        found: dict[str, int | None] = {}
        for row in rows:
            age = days_since(row.get("not_before", ""))
            for name in row.get("name_value", "").splitlines():
                try:
                    domain = registrable(normalise(name))
                except ValueError:
                    continue
                known = found.get(domain)
                if domain not in found or (age is not None and (known is None or age < known)):
                    found[domain] = age
        return found

    def domain_age(self, domain: str) -> int | None:
        """Days since registration, or None if not published. Raises OSError on failure."""
        with self._rdap_lock:  # rdap.org allows 10 requests in 10 seconds.
            wait = self._rdap_next - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            if self._rdap_failures >= 5:
                raise OSError("skipped after repeated failures")
            self._rdap_next = time.monotonic() + 1.1
        try:
            data = self._json(f"https://rdap.org/domain/{quote(domain)}")
            self._rdap_failures = 0
        except urllib.error.HTTPError as exc:
            if exc.code == 404:  # This registry has no public record.
                return None
            self._rdap_failures += 1
            raise
        except (OSError, ValueError):
            self._rdap_failures += 1
            raise
        for event in data.get("events", []):
            if event.get("eventAction") == "registration":
                return days_since(event.get("eventDate", ""))
        return None

    # --- pages -------------------------------------------------------------
    def _addresses(self, host: str) -> list[str]:
        return [info[4][0] for info in
                socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)]

    def _safe_ip(self, host: str) -> str:
        ips = self._addresses(host)
        if not ips:
            raise OSError(f"no address for {host}")
        if not self.allow_private and not all(ipaddress.ip_address(ip).is_global for ip in ips):
            raise Blocked(f"{host} points to a private address")
        return ips[0]

    def get(self, url: str) -> tuple[str, str, bytes]:
        """GET with a size limit, re-checking the address on every redirect."""
        for _ in range(MAX_REDIRECTS + 1):
            parts = urlsplit(url)
            if parts.scheme not in ("http", "https") or not parts.hostname:
                raise Blocked(f"unsupported link: {parts.scheme}")
            kind = _PinnedHTTPS if parts.scheme == "https" else _PinnedHTTP
            port = parts.port or (443 if parts.scheme == "https" else 80)
            conn = kind(parts.hostname, port, self._safe_ip(parts.hostname), self.timeout)
            try:
                path = quote(parts.path or "/", safe="/%:@!$&'()*+,;=~-._")
                if parts.query:
                    path += "?" + quote(parts.query, safe="/%:@!$&'()*+,;=~-._?")
                conn.request("GET", path, headers={"User-Agent": USER_AGENT,
                                                   "Accept-Encoding": "identity"})
                reply = conn.getresponse()
                target = reply.getheader("Location")
                if reply.status in (301, 302, 303, 307, 308) and target:
                    url = urljoin(url, target)
                    continue
                if reply.status >= 400:
                    raise OSError(f"HTTP {reply.status}")
                return url, reply.getheader("Content-Type") or "", reply.read(MAX_BYTES)
            finally:
                conn.close()
        raise OSError("too many redirects")

    def fetch(self, domain: str) -> Page:
        """Read a site's front page. Tries HTTPS, then plain HTTP."""
        error: Exception | None = None
        for scheme in ("https", "http"):
            try:
                url, kind, body = self.get(f"{scheme}://{domain}/")
                break
            except Blocked:
                raise
            except (OSError, http.client.HTTPException, ValueError) as exc:
                error = error or exc
        else:
            raise OSError(str(error))
        charset = "utf-8"
        if "charset=" in kind.lower():
            charset = kind.lower().split("charset=", 1)[1].split(";")[0].strip(" \"'")
        try:
            html = body.decode(charset, "replace")
        except LookupError:
            html = body.decode("utf-8", "replace")
        page = parse(url, html)
        try:
            page.icon_hash = icon_digest(self.get(page.icon_url or urljoin(url, "/favicon.ico"))[2])
        except (OSError, Blocked, http.client.HTTPException, ValueError):
            pass
        return page
