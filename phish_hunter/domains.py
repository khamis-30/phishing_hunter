"""Domain parsing, lookalike generation and name comparison."""
from __future__ import annotations

import idna

# A full tool would use the Public Suffix List. This short list covers the
# common two-part suffixes so "shop.example.co.uk" reduces to "example.co.uk".
TWO_PART_SUFFIXES = {
    "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "com.au", "net.au", "org.au",
    "co.nz", "co.za", "com.br", "com.mx", "co.jp", "co.in", "co.ke", "co.tz",
    "co.ug", "com.ng", "com.gh", "com.tr", "com.sg", "com.my", "com.hk", "com.cn",
}

SWAP_TLDS = ["com", "net", "org", "co", "info", "biz", "io", "app", "online",
             "site", "shop", "xyz", "top", "live", "support", "click", "vip"]

LURE_WORDS = ["login", "signin", "secure", "security", "verify", "account",
              "support", "help", "update", "billing", "pay", "wallet", "online",
              "portal", "auth", "service"]

KEYBOARD = {
    "q": "wa", "w": "qes", "e": "wrd", "r": "etf", "t": "ryg", "y": "tuh",
    "u": "yij", "i": "uok", "o": "ipl", "p": "ol", "a": "qsz", "s": "awdx",
    "d": "sefc", "f": "drgv", "g": "fthb", "h": "gyjn", "j": "hukm", "k": "jil",
    "l": "kop", "z": "asx", "x": "zsdc", "c": "xdfv", "v": "cfgb", "b": "vghn",
    "n": "bhjm", "m": "njk",
}

ASCII_LOOKALIKES = {
    "o": ["0"], "l": ["1", "i"], "i": ["1", "l"], "e": ["3"], "a": ["4"],
    "s": ["5"], "m": ["rn"], "w": ["vv"], "d": ["cl"], "g": ["q", "9"], "b": ["8"],
}

# Letters from other alphabets that render almost the same as Latin ones.
UNICODE_LOOKALIKES = {
    "a": ["а", "à", "á"], "c": ["с", "ç"], "e": ["е", "é", "ė"], "i": ["і", "í"],
    "j": ["ј"], "o": ["о", "ο", "ö"], "p": ["р"], "s": ["ѕ", "ś"], "x": ["х"],
    "y": ["у", "ý"], "h": ["һ"], "d": ["ԁ"], "l": ["ӏ", "ł"], "n": ["ń", "ñ"],
    "u": ["ü", "ú"], "g": ["ġ"], "k": ["ķ"], "t": ["ţ"], "z": ["ż"], "r": ["ŕ"],
}

_FOLD = {u: latin for latin, us in UNICODE_LOOKALIKES.items() for u in us}
_FOLD.update({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "8": "b", "9": "g"})


def normalise(value: str) -> str:
    """Accept a URL or host and return a lowercase ASCII (punycode) host."""
    host = value.strip().lower()
    if "://" in host:
        host = host.split("://", 1)[1]
    host = host.split("/", 1)[0].split("?", 1)[0].rsplit("@", 1)[-1]
    host = host.split(":", 1)[0].strip(".")
    if host.startswith("*."):
        host = host[2:]
    try:
        host = idna.encode(host).decode() if host else ""
    except idna.IDNAError as exc:
        raise ValueError(f"not a valid domain: {value!r}") from exc
    if "." not in host:
        raise ValueError(f"not a valid domain: {value!r}")
    return host


def split_domain(host: str) -> tuple[str, str]:
    """'www.example.co.uk' -> ('example', 'co.uk')."""
    parts = host.split(".")
    size = 2 if len(parts) > 2 and ".".join(parts[-2:]) in TWO_PART_SUFFIXES else 1
    return parts[-size - 1], ".".join(parts[-size:])


def registrable(host: str) -> str:
    return ".".join(split_domain(host))


def to_unicode(host: str) -> str:
    try:
        return idna.decode(host)
    except idna.IDNAError:
        return host


def skeleton(label: str) -> str:
    """Fold lookalike characters together so 'pаypa1' and 'paypal' compare equal."""
    text = to_unicode(label) if label.startswith("xn--") else label
    text = "".join(_FOLD.get(ch, ch) for ch in text)
    return text.replace("rn", "m").replace("vv", "w").replace("cl", "d").replace("i", "l")


def edit_distance(a: str, b: str) -> int:
    """Edits between two strings, counting a swap of neighbours as one edit."""
    before, prev = [], list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        row = [i]
        for j, cb in enumerate(b, 1):
            best = min(prev[j] + 1, row[-1] + 1, prev[j - 1] + (ca != cb))
            if i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                best = min(best, before[j - 2] + 1)
            row.append(best)
        before, prev = prev, row
    return prev[-1]


def generate(domain: str) -> dict[str, str]:
    """Return {lookalike domain: technique} for a registrable domain."""
    name, suffix = split_domain(domain)
    found: dict[str, str] = {}

    def add(label: str, technique: str, tld: str = suffix) -> None:
        if not label or label.startswith("-") or label.endswith("-"):
            return
        if label[2:4] == "--" and not label.isascii():
            return
        try:
            host = idna.encode(f"{label}.{tld}").decode()
        except idna.IDNAError:
            return
        if host != domain:
            found.setdefault(host, technique)

    for i, ch in enumerate(name):
        for alt in ASCII_LOOKALIKES.get(ch, []):
            add(name[:i] + alt + name[i + 1:], "lookalike characters")
        for alt in UNICODE_LOOKALIKES.get(ch, []):
            add(name[:i] + alt + name[i + 1:], "foreign alphabet")
    for word in LURE_WORDS:
        for label in (f"{name}-{word}", f"{word}-{name}", f"{name}{word}", f"{word}{name}"):
            add(label, "added lure word")
    for tld in SWAP_TLDS:
        add(name, "different ending", tld)
    for label in (f"www{name}", f"www-{name}", f"{name}-{suffix.replace('.', '-')}",
                  f"{name}{suffix.replace('.', '')}"):
        add(label, "missing dot")
    for i, ch in enumerate(name):
        add(name[:i] + name[i + 1:], "typo")
        add(name[:i] + ch + name[i:], "typo")
        if i + 1 < len(name):
            add(name[:i] + name[i + 1] + ch + name[i + 2:], "typo")
            add(name[:i + 1] + "-" + name[i + 1:], "added hyphen")
        for near in KEYBOARD.get(ch, ""):
            add(name[:i] + near + name[i + 1:], "typo")
        if ch in "aeiou":
            for vowel in "aeiou":
                add(name[:i] + vowel + name[i + 1:], "typo")
    # One flipped memory bit can turn a letter into another valid character.
    for i, ch in enumerate(name):
        for bit in range(8):
            flipped = chr(ord(ch) ^ (1 << bit))
            if flipped.isascii() and (flipped.isdigit() or flipped.islower() or flipped == "-"):
                add(name[:i] + flipped + name[i + 1:], "bit flip")
    return found


def classify(candidate: str, brand_domain: str) -> str | None:
    """Name the trick an already-seen domain uses, or None if it is unrelated."""
    if candidate == brand_domain:
        return None
    label, _ = split_domain(candidate)
    brand, _ = split_domain(brand_domain)
    if label == brand:
        return "different ending"
    if skeleton(label) == skeleton(brand):
        return "foreign alphabet" if label.startswith("xn--") else "lookalike characters"
    folded, folded_brand = skeleton(label), skeleton(brand)
    if len(brand) >= 4 and folded_brand in folded:
        rest = folded.replace(folded_brand, "", 1)
        lure = any(skeleton(word) in rest for word in LURE_WORDS)
        return "added lure word" if lure else "contains brand name"
    if len(brand) >= 5 and edit_distance(label, brand) == 1:
        return "typo"
    return None
