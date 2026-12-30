"""Domain parsing, lookalike generation and name comparison."""
from __future__ import annotations

import ipaddress
import unicodedata
from dataclasses import dataclass, field

import idna
from publicsuffixlist import PublicSuffixList

# The package ships a dated copy of the Public Suffix List, so no download is needed.
_SUFFIXES = PublicSuffixList()
_REGISTRY_SUFFIXES = PublicSuffixList(only_icann=True)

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

# Recognised when seen, but not generated: rarer letters and other scripts.
_EXTRA_CONFUSABLES = {
    "к": "k", "м": "m", "т": "t", "п": "n", "г": "r", "ь": "b", "ԛ": "q", "ԝ": "w", "ѵ": "v",
    "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ρ": "p", "τ": "t", "υ": "u", "χ": "x",
    "օ": "o", "ս": "u", "հ": "h", "ո": "n", "ց": "g", "զ": "q",
    "ı": "i", "ɑ": "a", "ɡ": "g", "ø": "o", "đ": "d", "ħ": "h", "ŧ": "t", "ß": "b", "æ": "ae",
}

_FOLD = {u: latin for latin, us in UNICODE_LOOKALIKES.items() for u in us}
_FOLD.update(_EXTRA_CONFUSABLES)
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
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError(f"an IP address is not a domain: {value!r}")
    try:
        host = idna.encode(host).decode() if host else ""
    except idna.IDNAError as exc:
        raise ValueError(f"not a valid domain: {value!r}") from exc
    if "." not in host:
        raise ValueError(f"not a valid domain: {value!r}")
    return host


def split_domain(host: str) -> tuple[str, str]:
    """'www.example.co.uk' -> ('example', 'co.uk')."""
    name = _SUFFIXES.privatesuffix(host)
    if not name:  # A bare suffix, an address or a single label.
        head, _, tail = host.rpartition(".")
        return head.rpartition(".")[2], tail
    label, _, suffix = name.partition(".")
    return label, suffix


def registrable(host: str) -> str:
    """The part somebody registered. Hosting platforms count, so 'a.b.vercel.app' is 'b.vercel.app'."""
    return ".".join(split_domain(host))


def registry_domain(host: str) -> str:
    """The name held at a domain registry, which is what registration data covers."""
    return _REGISTRY_SUFFIXES.privatesuffix(host) or host


def brand_domain(value: str) -> str:
    """Validate a domain a user asks to protect and reduce it to its registrable form."""
    host = normalise(value)
    if not _SUFFIXES.privatesuffix(host):
        raise ValueError(f"{host!r} is a public suffix, not a registrable domain")
    return registrable(host)


def to_unicode(host: str) -> str:
    try:
        return idna.decode(host)
    except idna.IDNAError:
        return host


def skeleton(label: str) -> str:
    """Fold lookalike characters together so 'pаypa1' and 'paypal' compare equal."""
    text = to_unicode(label) if label.startswith("xn--") else label
    # Accents come off by decomposition, so any accented Latin letter is covered.
    text = "".join(_FOLD.get(ch, ch) for ch in text)
    text = "".join(ch for ch in unicodedata.normalize("NFKD", text) if not unicodedata.combining(ch))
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


# technique id: (family used for scoring and reports, plain description)
TECHNIQUES: dict[str, tuple[str, str]] = {
    "homoglyph": ("lookalike characters", "Swaps a letter for similar ASCII, such as 0 for o or rn for m"),
    "idn-homograph": ("foreign alphabet", "Swaps letters for near-identical ones from another alphabet"),
    "keyword": ("added lure word", "Adds a word such as login or billing"),
    "tld": ("different ending", "Keeps the name and changes the ending"),
    "missing-separator": ("missing dot", "Drops a dot or hyphen, as in wwwbrand.com"),
    "omission": ("typo", "Leaves out one character"),
    "repetition": ("typo", "Types one character twice"),
    "transposition": ("typo", "Swaps two neighbouring characters"),
    "added-hyphen": ("added hyphen", "Splits the name with a hyphen"),
    "substitution": ("typo", "Replaces a character with a neighbouring key"),
    "insertion": ("typo", "Adds a neighbouring key next to a character"),
    "vowel-swap": ("typo", "Replaces a vowel with another vowel"),
    "plural": ("typo", "Adds or drops a final s"),
    "bitflip": ("bit flip", "Flips one memory bit in a character"),
    "subdomain": ("subdomain impersonation", "Puts a dot inside the name, or the brand in a subdomain"),
}


@dataclass(frozen=True)
class Candidate:
    domain: str
    technique: str  # A key of TECHNIQUES.
    detail: str

    @property
    def family(self) -> str:
        return TECHNIQUES[self.technique][0]


@dataclass(frozen=True)
class GeneratorConfig:
    techniques: frozenset[str] = frozenset(TECHNIQUES)
    tlds: tuple[str, ...] = tuple(SWAP_TLDS)
    words: tuple[str, ...] = tuple(LURE_WORDS)
    limit: int = 0  # 0 means no limit.

    def __post_init__(self):
        unknown = set(self.techniques) - set(TECHNIQUES)
        if unknown:
            raise ValueError(f"unknown techniques: {', '.join(sorted(unknown))}")


def generate_candidates(domain: str, config: GeneratorConfig = GeneratorConfig()) -> list[Candidate]:
    """Deduplicated lookalikes of a registrable domain. The first technique to reach a name keeps it."""
    name, suffix = split_domain(domain)
    shown = to_unicode(name)
    found: dict[str, Candidate] = {}
    on = config.techniques.__contains__

    def add(technique: str, label: str, detail: str, tld: str = suffix) -> None:
        if not on(technique) or not label:
            return
        if any(not part or part[0] == "-" or part[-1] == "-" or part[2:4] == "--"
               for part in label.split(".")):
            return
        try:
            host = idna.encode(f"{label}.{tld}").decode()
        except idna.IDNAError:
            return
        if host != domain and host not in found:
            found[host] = Candidate(host, technique, detail)

    # Work on the visible spelling, so a brand with an accented name is handled too.
    name = shown
    for i, ch in enumerate(name):
        for alt in ASCII_LOOKALIKES.get(ch, []):
            add("homoglyph", name[:i] + alt + name[i + 1:], f"'{ch}' replaced with '{alt}'")
        for alt in UNICODE_LOOKALIKES.get(ch, []):
            add("idn-homograph", name[:i] + alt + name[i + 1:],
                f"'{ch}' replaced with {unicodedata.name(alt, 'a lookalike').title()}")
    for ch in dict.fromkeys(name):
        if name.count(ch) > 1:
            for alt in ASCII_LOOKALIKES.get(ch, []):
                add("homoglyph", name.replace(ch, alt), f"every '{ch}' replaced with '{alt}'")
    # Browsers show a name in one alphabet as written, so an all-Cyrillic copy is the best disguise.
    cyrillic = [next((u for u in UNICODE_LOOKALIKES.get(ch, []) if "CYRILLIC" in unicodedata.name(u)), None)
                for ch in name]
    if all(cyrillic):
        add("idn-homograph", "".join(cyrillic), "every letter replaced with its Cyrillic twin")
    for word in config.words:
        for label in (f"{name}-{word}", f"{word}-{name}", f"{name}{word}", f"{word}{name}"):
            add("keyword", label, f"added the word '{word}'")
    for tld in config.tlds:
        add("tld", name, f".{suffix} replaced with .{tld}", tld)
    for label, detail in ((f"www{name}", "dot missing after www"), (f"www-{name}", "www- prefix"),
                          (f"{name}-{suffix.replace('.', '-')}", "ending repeated in the name"),
                          (f"{name}{suffix.replace('.', '')}", "ending repeated in the name")):
        add("missing-separator", label, detail)
    if "-" in name:
        add("missing-separator", name.replace("-", ""), "hyphen removed")
    for i, ch in enumerate(name):
        add("omission", name[:i] + name[i + 1:], f"'{ch}' left out")
        add("repetition", name[:i] + ch + name[i:], f"'{ch}' typed twice")
        if i + 1 < len(name):
            add("transposition", name[:i] + name[i + 1] + ch + name[i + 2:],
                f"'{ch}' and '{name[i + 1]}' swapped")
            add("added-hyphen", name[:i + 1] + "-" + name[i + 1:], f"hyphen after '{ch}'")
        for near in KEYBOARD.get(ch, ""):
            add("substitution", name[:i] + near + name[i + 1:], f"'{near}' typed instead of '{ch}'")
        if ch in "aeiou":
            for vowel in "aeiou":
                add("vowel-swap", name[:i] + vowel + name[i + 1:], f"'{ch}' changed to '{vowel}'")
    for i, ch in enumerate(name):
        for near in KEYBOARD.get(ch, ""):
            for label in (name[:i] + near + name[i:], name[:i + 1] + near + name[i + 1:]):
                add("insertion", label, f"'{near}' typed next to '{ch}'")
    add("plural", name[:-1] if name.endswith("s") else name + "s", "final s added or dropped")
    # One flipped memory bit can turn a letter into another valid character.
    for i, ch in enumerate(name):
        for bit in range(8):
            flipped = chr(ord(ch) ^ (1 << bit)) if ch.isascii() else ""
            if flipped and flipped.isascii() and (flipped.isdigit() or flipped.islower() or flipped == "-"):
                add("bitflip", name[:i] + flipped + name[i + 1:], f"'{ch}' became '{flipped}'")
    for i in range(1, len(name)):
        # What follows the dot is the name somebody would have to own, so skip tiny ones.
        if len(name) - i >= 4 and name[i - 1] != "-" and name[i] != "-":
            add("subdomain", f"{name[:i]}.{name[i:]}", f"dot added after '{name[i - 1]}'")
    out = list(found.values())
    return out[:config.limit] if config.limit else out


def generate(domain: str) -> dict[str, str]:
    """Return {lookalike domain: technique family} for a registrable domain."""
    return {c.domain: c.family for c in generate_candidates(domain)}


@dataclass(frozen=True)
class IdnAnalysis:
    """What a name really contains, as opposed to how it looks."""

    unicode: str
    punycode: str
    is_idn: bool
    scripts: list[str] = field(default_factory=list)
    mixed_scripts: bool = False
    confusables: list[dict] = field(default_factory=list)
    reads_as: str = ""


def analyse_idn(host: str) -> IdnAnalysis:
    shown = to_unicode(host)
    scripts, confusables = [], []
    for label in shown.split("."):
        for ch in label:
            if ch.isascii():
                script = "LATIN" if ch.isalpha() else ""
            else:
                script = unicodedata.name(ch, "UNKNOWN").split()[0]
                plain = _FOLD.get(ch) or unicodedata.normalize("NFKD", ch)[0]
                if plain.isascii():
                    confusables.append({"character": ch, "code_point": f"U+{ord(ch):04X}",
                                        "name": unicodedata.name(ch, "unknown"), "looks_like": plain})
            if script and script not in scripts:
                scripts.append(script)
    in_label = [{unicodedata.name(ch, "UNKNOWN").split()[0] for ch in label if ch.isalpha()}
                for label in shown.split(".")]
    reads_as = "".join(_FOLD.get(ch) or unicodedata.normalize("NFKD", ch)[0] if not ch.isascii() else ch
                       for ch in shown)
    return IdnAnalysis(shown, host, shown != host, scripts, any(len(s) > 1 for s in in_label),
                       confusables, reads_as)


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


def classify_host(host: str, brand_domain: str) -> str | None:
    """Spot a brand used in the subdomain of an unrelated site, as in 'paywell.com.sign-in.net'."""
    if registrable(host) == brand_domain or host == registrable(host):
        return None
    brand = split_domain(brand_domain)[0]
    if len(brand) < 4:
        return None
    prefix = host.removesuffix("." + registrable(host))
    labels = [skeleton(label) for label in prefix.split(".")]
    wanted = skeleton(brand)
    if any(label == wanted or label.startswith(wanted + "-") or label.endswith("-" + wanted)
           for label in labels):
        return "subdomain impersonation"
    return None
