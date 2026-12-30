"""Read a page's HTML and measure how closely it copies the official one.

Pages are parsed as text only. No script on them ever runs.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from .domains import registrable

PARKED_PHRASES = ("domain is for sale", "buy this domain", "domain may be for sale",
                  "this domain is parked", "parked free", "domain parking")
MAX_TAGS = 20_000
MAX_TEXT = 200_000

# Code that builds a page from hidden text. Common in phishing kits, though not only there.
_OBFUSCATION = re.compile(
    r"eval\s*\(\s*(?:atob|unescape|function\s*\(p,a,c,k)|document\.write\s*\(\s*(?:atob|unescape|decodeURIComponent)"
    r"|(?:\\x[0-9a-f]{2}){20}", re.I)
_CARD = re.compile(r"card.?(?:number|num|no)|cc.?num|cvv|cvc|security.?code|expir|cc-number", re.I)
_CODE = re.compile(r"\botp\b|one.?time|passcode|2fa|mfa|verification.?code|\bpin\b|\bssn\b", re.I)


@dataclass
class Form:
    host: str
    method: str = "get"
    has_password: bool = False
    insecure: bool = False


@dataclass
class Page:
    url: str
    title: str = ""
    text: str = ""
    tags: list[str] = field(default_factory=list)
    has_password: bool = False
    form_hosts: set[str] = field(default_factory=set)
    asset_hosts: set[str] = field(default_factory=set)
    icon_url: str = ""
    icon_hash: str = ""
    forms: list[Form] = field(default_factory=list)
    password_fields: int = 0
    card_fields: bool = False
    code_fields: bool = False
    hidden_frames: int = 0
    refresh_url: str = ""
    obfuscated: bool = False
    noindex: bool = False
    status: int = 0
    server: str = ""
    content_type: str = ""
    truncated: bool = False
    redirects: list[dict] = field(default_factory=list)
    tls: object | None = None
    tls_error: str = ""
    body_hash: str = ""

    @property
    def host(self) -> str:
        return urlsplit(self.url).hostname or ""

    @property
    def parked(self) -> bool:
        text = f"{self.title} {self.text}".lower()
        return any(phrase in text for phrase in PARKED_PHRASES)


class _Parser(HTMLParser):
    def __init__(self, url: str):
        super().__init__(convert_charrefs=True)
        self.page = Page(url=url)
        self._words: list[str] = []
        self._size = 0
        self._skip = 0
        self._in_title = False
        self._in_script = False

    def _host(self, link: str) -> str:
        try:
            return (urlsplit(urljoin(self.page.url, link)).hostname or "").lower()
        except ValueError:
            return ""

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        page = self.page
        if len(page.tags) < MAX_TAGS:
            page.tags.append(tag)
        if tag in ("script", "style", "noscript"):
            self._skip += 1
            self._in_script = tag == "script"
        elif tag == "title":
            # Icons drawn in SVG have titles too. Only the first is the page's.
            self._in_title = not page.title
        elif tag == "form":
            action = a.get("action", "")
            page.form_hosts.add(self._host(action))
            if len(page.forms) < 50:
                try:
                    insecure = urlsplit(urljoin(page.url, action)).scheme == "http"
                except ValueError:
                    insecure = False
                method = "post" if a.get("method", "").lower() == "post" else "get"
                page.forms.append(Form(self._host(action), method, insecure=insecure))
        elif tag == "input":
            hint = " ".join(a.get(k, "") for k in ("name", "id", "placeholder", "autocomplete"))
            if a.get("type", "").lower() == "password":
                page.has_password = True
                page.password_fields += 1
                if page.forms:
                    page.forms[-1].has_password = True
            elif a.get("type", "").lower() != "hidden":
                page.card_fields |= bool(_CARD.search(hint))
                page.code_fields |= bool(_CODE.search(hint))
        elif tag == "iframe":
            style = a.get("style", "").replace(" ", "").lower()
            if "display:none" in style or "visibility:hidden" in style or "0" in (
                    a.get("width", "").strip("px"), a.get("height", "").strip("px")):
                page.hidden_frames += 1
            page.asset_hosts.add(self._host(a.get("src", "")))
        elif tag == "meta":
            if a.get("http-equiv", "").lower() == "refresh" and "url=" in a.get("content", "").lower():
                target = re.split(r"url=", a["content"], maxsplit=1, flags=re.I)[1].strip(" '\"")
                try:
                    page.refresh_url = urljoin(page.url, target)[:500]
                except ValueError:
                    pass
            elif a.get("name", "").lower() == "robots" and "noindex" in a.get("content", "").lower():
                page.noindex = True
        if tag in ("img", "script", "source") and a.get("src"):
            page.asset_hosts.add(self._host(a["src"]))
        if tag == "link" and a.get("href"):
            page.asset_hosts.add(self._host(a["href"]))
            if "icon" in a.get("rel", "").lower() and not page.icon_url:
                try:
                    page.icon_url = urljoin(page.url, a["href"])
                except ValueError:
                    pass

    def handle_endtag(self, tag):
        if tag in ("script", "style", "noscript") and self._skip:
            self._skip -= 1
            self._in_script = False
        elif tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self.page.title += data[:500]
        elif self._in_script:
            self.page.obfuscated |= bool(_OBFUSCATION.search(data[:300_000]))
        elif not self._skip and self._size < MAX_TEXT:
            self._size += len(data)
            self._words.append(data)


def parse(url: str, html: str) -> Page:
    parser = _Parser(url)
    try:
        parser.feed(html)
        parser.close()
    except (AssertionError, ValueError):
        pass  # Broken markup: keep what was read before the error.
    page = parser.page
    page.title = " ".join(page.title.split())[:500]
    page.text = " ".join(" ".join(parser._words).split())[:MAX_TEXT]
    page.asset_hosts.discard("")
    page.form_hosts.discard("")
    page.body_hash = hashlib.sha256(f"{page.title}\n{page.text}\n{' '.join(page.tags)}".encode(
        "utf-8", "replace")).hexdigest()
    return page


def icon_digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest() if data else ""


def _shingles(items: list[str], size: int) -> set[tuple[str, ...]]:
    if len(items) < size:
        return {tuple(items)} if items else set()
    return {tuple(items[i:i + size]) for i in range(len(items) - size + 1)}


def _overlap(a: set, b: set) -> float:
    return len(a & b) / len(a | b) if a and b else 0.0


def compare(a: Page, b: Page) -> tuple[float, float]:
    """(shared wording, shared HTML structure), each from 0 to 1."""
    words = [re.findall(r"\w+", p.text.lower()) for p in (a, b)]
    text = _overlap(_shingles(words[0], 3), _shingles(words[1], 3))
    layout = 0.0
    if min(len(a.tags), len(b.tags)) >= 15:  # Tiny pages all share a structure.
        layout = _overlap(_shingles(a.tags, 4), _shingles(b.tags, 4))
    return round(text, 2), round(layout, 2)


def similarity(a: Page, b: Page) -> float:
    """0 to 1. The higher of shared wording and (discounted) shared HTML structure."""
    text, layout = compare(a, b)
    return round(max(text, 0.8 * layout), 2)


def uses_host(hosts: set[str], domain: str) -> bool:
    return any("." in h and registrable(h) == domain for h in hosts)
