"""A made-up internet for trying the tool offline. Every site here is fictional."""
from __future__ import annotations

from .page import Page, icon_digest, parse

TARGET = "northbank.example"

_OFFICIAL = """<html><head><title>Northbank | Sign in</title>
<link rel="icon" href="/icon.png"><link rel="stylesheet" href="/main.css"></head><body>
<header><img src="/logo.png"><nav><a>Personal</a><a>Business</a><a>Help</a></nav></header>
<main><h1>Welcome to Northbank online banking</h1><p>Sign in to see your accounts,
move money and pay your bills safely.</p><form action="/session"><label>Customer
number</label><input name="id"><label>Password</label><input type="password">
<button>Sign in</button></form></main><footer><p>Northbank is a fictional bank.</p></footer>
</body></html>"""

_CLONE = (_OFFICIAL.replace('action="/session"', 'action="https://collector.invalid/x"')
          .replace('src="/logo.png"', 'src="https://www.northbank.example/logo.png"'))
_FAN = """<html><head><title>North Bank Climbing Club</title></head><body><h1>Climb with us</h1>
<p>We meet on the north bank of the river every Tuesday evening. New climbers are welcome.</p>
</body></html>"""
_PARKED = """<html><head><title>northbank-online</title></head><body>
<p>This domain is for sale. Contact the owner to make an offer.</p></body></html>"""

# domain: (html or None, final URL or None, registered days ago, mail, icon)
_SITES = {
    "northbank-login.example": (_CLONE, None, 3, True, b"nb"),
    "n0rthbank.example": (_CLONE, None, 45, False, b""),
    "northbank-online.example": (_PARKED, None, 900, False, b""),
    "northbanks-climbing.example": (_FAN, None, 2400, True, b"club"),
    "nothbank.example": (_OFFICIAL, "https://northbank.example/", 3000, False, b"nb"),
    "nortbank.example": (None, None, 12, True, b""),
}


class DemoNetwork:
    def resolve(self, host):
        return ["192.0.2.10"] if host in _SITES else []

    def has_mail(self, host):
        return _SITES[host][3]

    def domain_age(self, domain):
        return _SITES[domain][2]

    def certificates(self, brand):
        return {"northbank.example": 40, "northbank-login.example": 2,
                "northbanks-climbing.example": 60}

    def fetch(self, domain) -> Page:
        if domain == TARGET:
            html, final, icon = _OFFICIAL, None, b"nb"
        else:
            html, final, _, _, icon = _SITES[domain]
        if html is None:
            raise OSError("connection refused")
        page = parse(final or f"https://{domain}/", html)
        page.icon_hash = icon_digest(icon)
        return page
