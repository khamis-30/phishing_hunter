"""The only code that connects to suspicious sites. Everything they send is hostile.

A request is GET only, to a public address on a web port. The address is checked and then
connected to directly, so a second DNS answer (DNS rebinding) cannot change the destination.
Every redirect goes through the same checks again.
"""
from __future__ import annotations

import http.client
import ipaddress
import re
import socket
import ssl
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import quote, urljoin, urlsplit

import idna

MAX_BYTES = 1_000_000
MAX_REDIRECTS = 5
MAX_SECONDS = 25.0
WEB_PORTS = frozenset({80, 443, 8080, 8443})
_HOST = re.compile(r"[a-z0-9_]([a-z0-9_.-]{0,251}[a-z0-9_])?\.?")

# These wrap an IPv4 address, so a private one can hide inside.
_NAT64 = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48"))


class Blocked(Exception):
    """The address is not on the public internet, so it must not be fetched."""


class WrongType(OSError):
    """The server offered a file that is not the kind being inspected."""


def is_public(address: str) -> bool:
    """True only for ordinary internet addresses."""
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped:
            return is_public(str(ip.ipv4_mapped))
        if ip.sixtofour or ip.teredo or any(ip in net for net in _NAT64):
            return False
        if int(ip) >> 32 == 0:  # Old IPv4-compatible form, ::a.b.c.d
            return False
    return ip.is_global and not (ip.is_multicast or ip.is_reserved or ip.is_loopback
                                 or ip.is_link_local or ip.is_private or ip.is_unspecified)


def _odd_number(host: str) -> bool:
    """Addresses such as 2130706433 or 0x7f.1, which some systems read as 127.0.0.1 and others do not."""
    try:
        ipaddress.ip_address(host.strip("[]"))
        return False
    except ValueError:
        return bool(re.fullmatch(r"[0-9]+|0[xX][0-9a-fA-F]*", host.rstrip(".").rsplit(".", 1)[-1]))


@dataclass
class Tls:
    """The certificate a site presented, or why it was rejected."""

    valid: bool
    error: str = ""
    issuer: str = ""
    subject: str = ""
    not_before: str = ""
    not_after: str = ""
    serial: str = ""
    names: list[str] = field(default_factory=list)


@dataclass
class Reply:
    url: str
    status: int
    content_type: str
    server: str
    body: bytes
    truncated: bool = False
    redirects: list[dict] = field(default_factory=list)
    tls: Tls | None = None


def _dn(parts) -> str:
    return ", ".join(f"{k}={v}" for rdn in parts or () for k, v in rdn)


def _cert_time(value: str) -> str:
    if not value:
        return ""
    return datetime.fromtimestamp(ssl.cert_time_to_seconds(value), timezone.utc).isoformat()


class _PinnedHTTP(http.client.HTTPConnection):
    """Connects to an address that was already checked, not a fresh DNS answer."""

    tls: Tls | None = None

    def __init__(self, host, port, ip, timeout):
        super().__init__(host, port, timeout=timeout)
        self.ip = ip
        self.expired = False
        self.wire = None  # http.client forgets its socket once the headers are in, so keep our own.

    def connect(self):
        self.sock = self.wire = socket.create_connection((self.ip, self.port), self.timeout)

    def abort(self):
        """Called by a timer. Ends a reply that drips in too slowly to hit the socket timeout."""
        self.expired = True
        try:
            if self.wire:
                self.wire.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


class _PinnedHTTPS(_PinnedHTTP):
    def connect(self):
        super().connect()
        # The handshake runs after the wrap so that abort() can interrupt it.
        self.sock = self.wire = ssl.create_default_context().wrap_socket(
            self.sock, server_hostname=self.host, do_handshake_on_connect=False)
        self.sock.do_handshake()
        cert = self.sock.getpeercert() or {}
        self.tls = Tls(True, issuer=_dn(cert.get("issuer")), subject=_dn(cert.get("subject")),
                       not_before=_cert_time(cert.get("notBefore", "")),
                       not_after=_cert_time(cert.get("notAfter", "")),
                       serial=cert.get("serialNumber", ""),
                       names=[v for k, v in cert.get("subjectAltName", ()) if k == "DNS"][:50])


def _parse(url: str, any_port: bool) -> tuple[str, str, int, str]:
    if any(ord(ch) < 33 for ch in url):
        raise Blocked("control characters in the link")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise Blocked(f"malformed link: {exc}") from exc
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise Blocked(f"unsupported link: {parts.scheme or 'no scheme'}")
    if parts.username is not None or parts.password is not None:
        raise Blocked("the link carries a user name or password")
    host = parts.hostname
    if not host.isascii():
        try:
            host = idna.encode(host, uts46=True).decode()
        except idna.IDNAError as exc:
            raise Blocked(f"malformed host name: {exc}") from exc
    if ":" not in host and not _HOST.fullmatch(host):
        raise Blocked("malformed host name")
    port = port or (443 if parts.scheme == "https" else 80)
    if not any_port and port not in WEB_PORTS:
        raise Blocked(f"port {port} is not a web port")
    path = quote(parts.path or "/", safe="/%:@!$&'()*+,;=~-._")
    if parts.query:
        path += "?" + quote(parts.query, safe="/%:@!$&'()*+,;=~-._?")
    return parts.scheme, host, port, path


class SafeClient:
    def __init__(self, timeout: float = 8.0, user_agent: str = "phish-hunter", *,
                 allow_private: bool = False, max_seconds: float = MAX_SECONDS):
        self.timeout = timeout
        self.user_agent = user_agent
        self.allow_private = allow_private  # Only the tests set this.
        self.max_seconds = max_seconds

    def addresses(self, host: str) -> list[str]:
        return [info[4][0] for info in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)]

    def safe_ip(self, host: str) -> str:
        if _odd_number(host):
            raise Blocked("numeric address in an unusual form")
        try:
            ips = self.addresses(host)
        except UnicodeError as exc:
            raise Blocked("malformed host name") from exc
        if not ips:
            raise OSError(f"no address for {host}")
        # One private answer among public ones is a rebinding attempt, so refuse them all.
        if not self.allow_private and not all(is_public(ip) for ip in ips):
            raise Blocked(f"{host} points to a private address")
        return next((ip for ip in ips if ":" not in ip), ips[0])

    def get(self, url: str, *, accept: tuple[str, ...] = (), max_bytes: int = MAX_BYTES) -> Reply:
        """GET a page. `accept` lists content-type prefixes; anything else is not downloaded."""
        deadline = time.monotonic() + self.max_seconds
        hops: list[dict] = []
        for _ in range(MAX_REDIRECTS + 1):
            scheme, host, port, path = _parse(url, self.allow_private)
            left = deadline - time.monotonic()
            if left <= 0:
                raise OSError("time limit reached")
            conn = (_PinnedHTTPS if scheme == "https" else _PinnedHTTP)(
                host, port, self.safe_ip(host), min(self.timeout, left))
            timer = threading.Timer(left, conn.abort)
            timer.daemon = True
            timer.start()
            try:
                conn.request("GET", path, headers={
                    "User-Agent": self.user_agent, "Accept-Encoding": "identity",
                    "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5"})
                reply = conn.getresponse()
                target = reply.getheader("Location")
                if reply.status in (301, 302, 303, 307, 308) and target:
                    hops.append({"url": url, "status": reply.status})
                    try:
                        url = urljoin(url, target.strip())
                    except ValueError as exc:
                        raise Blocked(f"malformed redirect: {exc}") from exc
                    continue
                if reply.status >= 400:
                    raise OSError(f"HTTP {reply.status}")
                kind = (reply.getheader("Content-Type") or "").strip()
                if accept and kind and not kind.lower().startswith(accept):
                    raise WrongType(f"not a page: {kind.split(';')[0][:80]}")
                body = reply.read(max_bytes + 1)
                if conn.expired:
                    raise OSError("time limit reached")
                return Reply(url, reply.status, kind[:200], (reply.getheader("Server") or "")[:200],
                             body[:max_bytes], len(body) > max_bytes, hops, conn.tls)
            except (OSError, http.client.HTTPException, ValueError) as exc:
                if conn.expired:
                    raise OSError("time limit reached") from exc
                raise
            finally:
                timer.cancel()
                conn.close()
        raise OSError("too many redirects")
