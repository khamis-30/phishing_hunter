import pytest

from phish_hunter.domains import (
    TECHNIQUES,
    GeneratorConfig,
    analyse_idn,
    brand_domain,
    classify_host,
    generate_candidates,
    normalise,
    registrable,
    registry_domain,
    skeleton,
    to_unicode,
)


def by_name(domain, **kw):
    return {c.domain: c for c in generate_candidates(domain, GeneratorConfig(**kw))}


@pytest.mark.parametrize(("name", "technique"), [
    ("payywell.com", "repetition"), ("pywell.com", "omission"), ("apywell.com", "transposition"),
    ("psywell.com", "substitution"), ("pasywell.com", "insertion"), ("peywell.com", "vowel-swap"),
    ("paywells.com", "plural"), ("pay-well.com", "added-hyphen"), ("paywell-login.com", "keyword"),
    ("paywell.net", "tld"), ("wwwpaywell.com", "missing-separator"), ("paywellcom.com", "missing-separator"),
    ("pay.well.com", "subdomain"), ("payweii.com", "homoglyph"), ("paywelm.com", "bitflip"),
])
def test_each_technique_is_named(name, technique):
    found = by_name("paywell.com")[name]
    assert found.technique == technique
    assert found.detail


def test_no_duplicates_and_no_original():
    names = [c.domain for c in generate_candidates("paywell.com")]
    assert len(names) == len(set(names))
    assert "paywell.com" not in names
    assert names == [c.domain for c in generate_candidates("paywell.com")]  # Same order every time.


def test_generation_can_be_configured():
    only = by_name("paywell.com", techniques=frozenset({"tld", "keyword"}), tlds=("dev",), words=("refund",))
    assert set(only) == {"paywell.dev", "paywell-refund.com", "refund-paywell.com", "paywellrefund.com", "refundpaywell.com"}
    assert len(by_name("paywell.com", limit=7)) == 7
    with pytest.raises(ValueError, match="unknown techniques"):
        GeneratorConfig(techniques=frozenset({"magic"}))


def test_every_technique_can_be_reached():
    seen = {c.technique for d in ("paywell.com", "pay-well.com") for c in generate_candidates(d)}
    assert seen == set(TECHNIQUES)


def test_a_whole_cyrillic_copy_is_generated():
    assert any(to_unicode(n) == "расе.com" for n in by_name("pace.com"))  # All four letters are Cyrillic.


def test_public_suffix_list_is_used():
    assert registrable("shop.brand.co.uk") == "brand.co.uk"
    assert registrable("a.b.kawasaki.jp") == "a.b.kawasaki.jp"      # Not in the old hand-written list.
    assert registrable("x.paywell-login.vercel.app") == "paywell-login.vercel.app"
    assert registry_domain("paywell-login.vercel.app") == "vercel.app"
    with pytest.raises(ValueError, match="public suffix"):
        brand_domain("co.uk")


@pytest.mark.parametrize("bad", ["", "localhost", "127.0.0.1", "http://[::1]/", "a b.com", "-x.com", "http://169.254.169.254/"])
def test_bad_domains_are_rejected(bad):
    with pytest.raises(ValueError):
        normalise(bad)


def test_punycode_round_trip_and_idn_analysis():
    host = normalise("pаywell.com")  # The second letter is Cyrillic.
    assert host.startswith("xn--")
    idn = analyse_idn(host)
    assert idn.is_idn and idn.mixed_scripts
    assert set(idn.scripts) == {"LATIN", "CYRILLIC"}
    assert idn.confusables[0]["code_point"] == "U+0430" and idn.confusables[0]["looks_like"] == "a"
    assert idn.reads_as == "paywell.com"
    assert not analyse_idn("paywell.com").is_idn


def test_skeleton_strips_accents_and_other_scripts():
    assert skeleton("pąywell") == skeleton("paywell")
    assert skeleton("ραywell") == skeleton("paywell")


def test_brand_in_a_subdomain():
    assert classify_host("paywell.com.sign-in.net", "paywell.com") == "subdomain impersonation"
    assert classify_host("login-paywell.sign-in.net", "paywell.com") == "subdomain impersonation"
    assert classify_host("www.paywell.com", "paywell.com") is None
    assert classify_host("repaywellness.other.net", "paywell.com") is None
