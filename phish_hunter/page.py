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
        self._skip = 0
        self._in_title = False

    def _host(self, link: str) -> str:
        try:
            return (urlsplit(urljoin(self.page.url, link)).hostname or "").lower()
        except ValueError:
            return ""

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        self.page.tags.append(tag)
        if tag in ("script", "style", "noscript"):
            self._skip += 1
        elif tag == "title":
            # Icons drawn in SVG have titles too. Only the first is the page's.
            self._in_title = not self.page.title
        elif tag == "input" and a.get("type", "").lower() == "password":
            self.page.has_password = True
        elif tag == "form":
            self.page.form_hosts.add(self._host(a.get("action", "")))
        if tag in ("img", "script", "source") and a.get("src"):
            self.page.asset_hosts.add(self._host(a["src"]))
        if tag == "link" and a.get("href"):
            self.page.asset_hosts.add(self._host(a["href"]))
            if "icon" in a.get("rel", "").lower() and not self.page.icon_url:
                self.page.icon_url = urljoin(self.page.url, a["href"])

    def handle_endtag(self, tag):
        if tag in ("script", "style", "noscript") and self._skip:
            self._skip -= 1
        elif tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self.page.title += data
        elif not self._skip:
            self._words.append(data)


def parse(url: str, html: str) -> Page:
    parser = _Parser(url)
    try:
        parser.feed(html)
        parser.close()
    except (AssertionError, ValueError):
        pass  # Broken markup: keep what was read before the error.
    page = parser.page
    page.title = " ".join(page.title.split())
    page.text = " ".join(" ".join(parser._words).split())
    page.asset_hosts.discard("")
    page.form_hosts.discard("")
    return page


def icon_digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest() if data else ""


def _shingles(items: list[str], size: int) -> set[tuple[str, ...]]:
    if len(items) < size:
        return {tuple(items)} if items else set()
    return {tuple(items[i:i + size]) for i in range(len(items) - size + 1)}


def _overlap(a: set, b: set) -> float:
    return len(a & b) / len(a | b) if a and b else 0.0


def similarity(a: Page, b: Page) -> float:
    """0 to 1. The higher of shared wording and (discounted) shared HTML structure."""
    words = [re.findall(r"\w+", p.text.lower()) for p in (a, b)]
    text = _overlap(_shingles(words[0], 3), _shingles(words[1], 3))
    layout = 0.0
    if min(len(a.tags), len(b.tags)) >= 15:  # Tiny pages all share a structure.
        layout = _overlap(_shingles(a.tags, 4), _shingles(b.tags, 4))
    return round(max(text, 0.8 * layout), 2)


def uses_host(hosts: set[str], domain: str) -> bool:
    return any("." in h and registrable(h) == domain for h in hosts)
