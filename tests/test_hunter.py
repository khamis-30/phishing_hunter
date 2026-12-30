import http.server
import json
import threading

import pytest

from phish_hunter import report
from phish_hunter.cli import main
from phish_hunter.demo import TARGET, DemoNetwork
from phish_hunter.domains import (classify, edit_distance, generate, normalise,
                                  registrable, skeleton)
from phish_hunter.net import Blocked, Network
from phish_hunter.page import parse, similarity
from phish_hunter.scan import hunt


def test_normalise_and_registrable():
    assert normalise("https://User@WWW.Example.com:8080/a?b") == "www.example.com"
    assert registrable("a.b.example.co.uk") == "example.co.uk"
    assert registrable("a.example.com") == "example.com"
    with pytest.raises(ValueError):
        normalise("localhost")


def test_generate_covers_each_trick_and_skips_original():
    names = generate("example.com")
    assert "example.com" not in names
    assert names["examp1e.com"] == "lookalike characters"
    assert names["exarnple.com"] == "lookalike characters"
    assert names["example-login.com"] == "added lure word"
    assert names["example.net"] == "different ending"
    assert names["exmaple.com"] == "typo"
    assert names["ex-ample.com"] == "added hyphen"
    assert any(n.startswith("xn--") for n in names)
    assert all(n.isascii() for n in names)


def test_classify():
    brand = "paywell.com"
    assert classify("paywe11.com", brand) == "lookalike characters"
    assert classify(normalise("pаywell.com"), brand) == "foreign alphabet"  # Cyrillic a
    assert classify("paywell-verify.net", brand) == "added lure word"
    assert classify("mypaywellclub.com", brand) == "contains brand name"
    assert classify("pawyell.com", brand) == "typo"
    assert classify("gardening.com", brand) is None
    assert classify(brand, brand) is None


def test_edit_distance_and_skeleton():
    assert edit_distance("abcd", "abdc") == 1
    assert edit_distance("kitten", "sitting") == 3
    assert skeleton("rnicros0ft") == skeleton("microsoft")


def test_similarity_extremes():
    a = parse("https://a.com/", "<p>one two three four five</p>")
    b = parse("https://b.com/", "<p>completely unrelated words live here</p>")
    assert similarity(a, a) == 1.0
    assert similarity(a, b) == 0.0


def test_only_the_first_title_counts():
    page = parse("https://a.com/", "<title>Shop</title><svg><title>Logo</title></svg>")
    assert page.title == "Shop"


@pytest.fixture
def demo():
    result = hunt(TARGET, DemoNetwork())
    return result, {f.domain: f for f in result.findings}


def test_demo_ranking(demo):
    _, found = demo
    assert found["northbank-login.example"].level == "high"
    assert found["n0rthbank.example"].level == "high"
    assert found["northbank-online.example"].level == "low"      # parked
    assert found["northbanks-climbing.example"].level == "low"   # innocent
    assert found["nothbank.example"].score <= 5                  # redirects home
    assert found["nortbank.example"].level == "low"              # no page to judge


def test_certificate_log_finds_names_the_generator_misses(demo):
    _, found = demo
    assert "northbanks-climbing.example" not in generate(TARGET)
    assert found["northbanks-climbing.example"].source == "certificate log"


def test_owned_domains_are_left_out():
    result = hunt(TARGET, DemoNetwork(), owned=("n0rthbank.example",))
    assert "n0rthbank.example" not in {f.domain for f in result.findings}


def test_failures_become_warnings_not_clean_results():
    class Broken(DemoNetwork):
        def resolve(self, host):
            raise OSError("dns down")

        def certificates(self, brand):
            raise OSError("crt down")

    result = hunt(TARGET, Broken())
    assert result.findings == []
    assert any("DNS lookups failed" in w for w in result.warnings)
    assert any("Certificate logs" in w for w in result.warnings)


def test_reports_escape_hostile_titles_and_defang(demo):
    result, found = demo
    found["northbank-login.example"].page.title = "<script>alert(1)</script>"
    html = report.as_html(result)
    assert "<script>" not in html
    assert "northbank-login[.]example" in html
    assert json.loads(report.as_json(result))["target"] == TARGET


def test_mark_new(demo):
    result, _ = demo
    old = {"findings": [{"domain": "n0rthbank.example"}]}
    assert report.mark_new(result, old) == len(result.findings) - 1


class _Site(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/loop":
            self.send_response(302)
            self.send_header("Location", "/loop")
            self.end_headers()
            return
        body = b"icon" if self.path == "/favicon.ico" else b"<title>Hi</title><input type=password>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def server():
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Site)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"127.0.0.1:{httpd.server_port}"
    httpd.shutdown()
    httpd.server_close()


def test_fetch_reads_page_and_icon(server):
    page = Network(timeout=3, allow_private=True).fetch(server)
    assert page.title == "Hi" and page.has_password and page.icon_hash


def test_private_addresses_are_refused(server):
    with pytest.raises(Blocked):
        Network(timeout=3).get(f"http://{server}/")


def test_redirect_loop_stops(server):
    with pytest.raises(OSError, match="too many redirects"):
        Network(timeout=3, allow_private=True).get(f"http://{server}/loop")


def test_certificate_rows_are_parsed(monkeypatch):
    net = Network()
    monkeypatch.setattr(net, "_json", lambda url, timeout=None: [
        {"not_before": "2020-01-01T00:00:00", "name_value": "*.paywell-login.com\nbad name"},
        {"not_before": "2021-01-01T00:00:00", "name_value": "www.paywell-login.com"}])
    found = net.certificates("paywell")
    assert list(found) == ["paywell-login.com"]
    assert found["paywell-login.com"] < 366 * 20


def test_empty_certificate_answer_is_an_error(monkeypatch):
    net = Network()
    monkeypatch.setattr(net, "_json", lambda url, timeout=None: [])
    with pytest.raises(OSError):
        net.certificates("paywell", attempts=1)


def test_failed_age_lookups_are_reported_and_stop_early(monkeypatch):
    calls = []

    class NoAge(DemoNetwork):
        def domain_age(self, domain):
            raise OSError("rdap down")

    assert any("Domain age is unknown" in w for w in hunt(TARGET, NoAge()).warnings)

    net = Network()
    monkeypatch.setattr("phish_hunter.net.time.sleep", lambda s: None)

    def fail(url, timeout=None):
        calls.append(url)
        raise OSError("down")

    monkeypatch.setattr(net, "_json", fail)
    for _ in range(9):
        with pytest.raises(OSError):
            net.domain_age("a.com")
    assert len(calls) == 5


def test_dns_answers(monkeypatch):
    net = Network()
    replies = {"A": {"Status": 0, "Answer": [{"type": 5, "data": "x."}, {"type": 1, "data": "1.1.1.1"}]},
               "MX": {"Status": 0, "Answer": [{"type": 15, "data": "0 ."}]}}
    monkeypatch.setattr(net, "_json", lambda url, timeout=None: replies[url.rsplit("=", 1)[1]])
    assert net.resolve("a.com") == ["1.1.1.1"]
    assert net.has_mail("a.com") is False


def test_cli_demo_writes_reports(tmp_path, capsys):
    assert main(["demo", "--html", str(tmp_path / "r.html"), "--json", str(tmp_path / "r.json")]) == 0
    assert "HIGH" in capsys.readouterr().out
    assert (tmp_path / "r.html").exists() and (tmp_path / "r.json").exists()


def test_cli_rejects_bad_domain(capsys):
    assert main(["scan", "nonsense"]) == 2
    assert "not a valid domain" in capsys.readouterr().err
