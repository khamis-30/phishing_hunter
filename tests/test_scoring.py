import json

import pytest

from phish_hunter.page import parse
from phish_hunter.score import Finding, ScoringConfig, assess

BRAND = "paywell.com"
OFFICIAL = parse("https://paywell.com/", "<title>Paywell</title><p>pay bills and send money to friends with paywell today</p>")


def keys(f):
    return {c.key: c.points for c in f.contributions}


def finding(html=None, url="https://paywe11.com/", **kw):
    page = parse(url, html) if html is not None else None
    return Finding("paywe11.com", "lookalike characters", page=page, page_checked=page is not None, **kw)


def test_points_add_up_to_the_score_and_repeat_exactly():
    html = "<title>Paywell</title><form action='https://evil.net/'><input type=password></form>"
    runs = [assess(finding(html, age_days=5, mail=True), BRAND, OFFICIAL) for _ in range(3)]
    assert len({r.score for r in runs}) == 1
    assert sum(c.points for c in runs[0].contributions) == runs[0].score
    assert all(c.explanation and c.kind in ("observed", "inferred") for c in runs[0].contributions)


def test_a_new_domain_does_not_also_score_for_its_new_certificate():
    assert "certificate-age" not in keys(assess(finding(age_days=5, cert_age_days=5), BRAND, None))
    assert "certificate-age" in keys(assess(finding(age_days=900, cert_age_days=5), BRAND, None))


def test_related_evidence_is_limited_per_category():
    html = ("<title>Paywell</title><p>pay bills and send money to friends with paywell today</p>"
            "<img src='https://paywell.com/logo.png'>")
    f = finding(html)
    official = parse("https://paywell.com/", html)
    f.page.icon_hash = official.icon_hash = "same"
    assess(f, BRAND, official)
    imitation = [c for c in f.contributions if c.category == "imitation"]
    assert sum(c.points for c in imitation) == 45
    assert any("trimmed" in c.explanation for c in imitation)


def test_resemblance_alone_is_never_high_or_medium():
    for technique in ScoringConfig().name_points:
        f = assess(Finding("x.com", technique, age_days=1, mail=True), BRAND, None)
        assert f.level == "low"


def test_missing_evidence_lowers_confidence_not_the_score():
    known = assess(finding("<p>hello</p>", age_days=900), BRAND, OFFICIAL)
    missing = assess(finding("<p>hello</p>", age_days=None, registration_error="timed out"), BRAND, OFFICIAL)
    assert known.score == missing.score
    assert missing.confidence_value < known.confidence_value
    gap = next(c for c in missing.checks if c["name"] == "Registration date")
    assert not gap["done"] and gap["note"] == "timed out"


def test_redirect_to_the_official_site_is_probably_defensive():
    f = assess(finding("<title>Paywell</title><input type=password>", url="https://www.paywell.com/"), BRAND, OFFICIAL)
    assert f.score <= 5


def test_sensitive_fields_and_behaviour():
    f = assess(finding("<meta name=robots content=noindex><iframe width=0 src=x></iframe><input name=cardnumber>"
                       "<script>eval(atob('eA=='))</script>"), BRAND, None)
    assert {"sensitive-fields", "obfuscation", "hidden-frame", "noindex"} <= set(keys(f))


def test_vendor_reports_are_capped():
    f = assess(finding("<p>x</p>", reputation={"malicious": 40, "suspicious": 2}), BRAND, None)
    assert keys(f)["vendors"] == 30


def test_weights_come_from_a_file(tmp_path):
    path = tmp_path / "s.json"
    path.write_text(json.dumps({"name_points": {"typo": 1}, "medium": 10}))
    config = ScoringConfig.load(path)
    assert config.name_points["typo"] == 1 and config.name_points["bit flip"] == 10
    assert assess(finding("<p>x</p>"), BRAND, None, config=config).level == "medium"
    path.write_text('{"hihg": 3}')
    with pytest.raises(ValueError, match="hihg"):
        ScoringConfig.load(path)
