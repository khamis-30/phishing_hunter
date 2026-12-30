import json
import threading

import pytest
from pypdf import PdfReader

from phish_hunter.cli import main
from phish_hunter.compare import compare_reports
from phish_hunter.demo import TARGET, DemoNetwork
from phish_hunter.net import CertRecord, CtEntry, DnsAnswer, Network
from phish_hunter.report import as_dict
from phish_hunter.scan import STAGES, Cancelled, hunt


def test_progress_reports_real_counts_for_each_stage():
    calls = []
    hunt(TARGET, DemoNetwork(), progress=lambda *a: calls.append(a))
    order = list(dict.fromkeys(stage for stage, _, _ in calls))
    assert order == [s for s in STAGES if s != "report"]
    dns = [(d, t) for s, d, t in calls if s == "dns"]
    assert [d for d, _ in dns] == list(range(len(dns))) and dns[-1][0] == dns[-1][1] > 200


def test_cancel_stops_the_scan_early():
    looked_up, stop = [], threading.Event()

    class Slow(DemoNetwork):
        def probe(self, host):
            looked_up.append(host)
            if len(looked_up) > 10:
                stop.set()
            return super().probe(host)

    with pytest.raises(Cancelled):
        hunt(TARGET, Slow(), cancelled=stop.is_set, workers=2)
    assert len(looked_up) < 60


def test_compare_finds_each_kind_of_change():
    old, new = (as_dict(hunt(TARGET, DemoNetwork(phase))) for phase in (1, 2))
    diff = compare_reports(old, new)
    kinds = {(c["domain"], c["change"]) for c in diff["changes"]}
    assert ("northbank-verify.example", "new") in kinds
    assert ("n0rthbank.example", "inactive") in kinds
    assert ("northbank-online.example", "score") in kinds and ("northbank-online.example", "website") in kinds
    assert ("northbank-login.example", "dns") in kinds
    assert compare_reports(old, old)["changes"] == []


def test_a_failed_lookup_is_not_reported_as_gone():
    class Flaky(DemoNetwork):
        def probe(self, host):
            if host == "n0rthbank.example":
                raise OSError("timeout")
            return super().probe(host)

    old, new = as_dict(hunt(TARGET, DemoNetwork())), as_dict(hunt(TARGET, Flaky()))
    diff = compare_reports(old, new)
    assert diff["unknown"] == ["n0rthbank.example"]
    assert not any(c["domain"] == "n0rthbank.example" for c in diff["changes"])


def test_a_scan_without_page_visits_does_not_look_like_a_website_change():
    old, new = as_dict(hunt(TARGET, DemoNetwork())), as_dict(hunt(TARGET, DemoNetwork(), fetch=False))
    assert not compare_reports(old, new)["counts"]["website"]


def test_wildcard_parents_and_mail_only_names():
    class Net(DemoNetwork):
        def probe(self, host):
            if host.endswith(".top"):
                return DnsAnswer("resolves", ["192.0.2.1"])
            if host == "northbank.net":
                return DnsAnswer("no-address")
            return super().probe(host)

        def has_mail(self, host):
            return host == "northbank.net" or super().has_mail(host)

        def dns_records(self, host):
            return super().dns_records(host) if host in self.sites else {}

    net = Net()
    net.sites["northbank.net"] = (None, None, 5, True, b"")
    result = hunt(TARGET, net)
    found = {f.domain: f for f in result.findings}
    assert "northbank.top" not in found
    assert any("answers for every name" in w for w in result.warnings)
    assert found["northbank.net"].dns_status == "no-address" and found["northbank.net"].mail


def test_brand_in_subdomain_is_found_in_certificate_logs():
    host = "northbank.example.sign-in.test"

    class Net(DemoNetwork):
        def __init__(self):
            super().__init__()
            self.sites[host] = (None, None, 3, False, b"")

        def ct_records(self, brand):
            return {"sign-in.test": CtEntry({host, "sign-in.test"}, [CertRecord(not_before="2026-12-01", names=[host])])}

    found = {f.domain: f for f in hunt(TARGET, Net()).findings}
    assert found[host].technique == "subdomain impersonation"


def test_dns_falls_back_to_a_second_service(monkeypatch):
    net = Network()
    net.pause = lambda s: None
    asked = []

    def reply(url, timeout=None):
        asked.append(url)
        if "dns.google" in url:
            raise OSError("down")
        return {"Status": 0, "Answer": [{"type": 1, "data": "1.1.1.1"}]}
    monkeypatch.setattr(net, "_json", reply)
    assert net.resolve("a.com") == ["1.1.1.1"]
    assert "cloudflare" in asked[1] and net.sources["dns"].status == "available"


def test_source_status_and_cache(monkeypatch):
    class Memory(dict):
        def set(self, key, value, seconds):
            self[key] = value
    net = Network(cache=Memory())
    monkeypatch.setattr("phish_hunter.net.time.sleep", lambda s: None)
    calls = []

    def reply(url, timeout=None):
        calls.append(url)
        if "dns.json" in url:
            return {"services": [[["com"], ["https://rdap.registry.test/com/"]]]}
        return {"events": [{"eventAction": "registration", "eventDate": "2020-01-02T00:00:00Z"}],
                "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Some Registrar"]]]}],
                "nameservers": [{"ldhName": "NS1.A.COM"}], "status": ["active"]}
    monkeypatch.setattr(net, "_json", reply)
    first, second = net.registration("www.a.com"), net.registration("a.com")
    assert first == second and first.registrar == "Some Registrar" and first.nameservers == ["ns1.a.com"]
    assert calls == ["https://data.iana.org/rdap/dns.json", "https://rdap.registry.test/com/domain/a.com"]
    assert net.sources["rdap"].status == "available" and net.sources["rdap"].cached == 1
    assert net.sources["virustotal"].as_dict()["status"] == "not used"


def test_cli_compare_names_and_pdf(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr("phish_hunter.cli.Network", lambda **kw: DemoNetwork(2))
    old = tmp_path / "old.json"
    # The shape written by version 0.1, to keep old reports usable.
    old.write_text(json.dumps({"target": TARGET, "findings": [
        {"domain": "n0rthbank.example", "score": 100, "level": "high", "ips": ["192.0.2.10"], "page_title": "x"},
        {"domain": "northbank-login.example", "score": 100, "level": "high", "ips": ["192.0.2.10"]}]}))
    pdf, page, data = tmp_path / "r.pdf", tmp_path / "r.html", tmp_path / "r.json"
    assert main(["scan", TARGET, "--no-fetch", "--own", "nothbank.example", "--compare", str(old), "--pdf", str(pdf),
                 "--html", str(page), "--json", str(data)]) == 0
    out = capsys.readouterr().out
    assert "Newly discovered: " in out and "No longer active: n0rthbank[.]example" in out and "NEW" in out
    text = "".join(p.extract_text() for p in PdfReader(pdf).pages)
    assert "Executive summary" in text and "DEMONSTRATION DATA" in text
    saved = json.loads(data.read_text("utf-8"))
    assert {"target", "scanned_at", "names_checked", "warnings", "findings"} <= set(saved)
    assert {"domain", "displayed_as", "score", "level", "technique", "source", "ips", "accepts_mail",
            "registered_days_ago", "page_title", "page_error", "page_match", "reasons", "new"} <= set(saved["findings"][0])
    assert "nothbank.example" not in {f["domain"] for f in saved["findings"]}
    assert main(["names", "paywell.com", "--techniques", "tld", "--tlds", "net,org"]) == 0
    assert [line.split("\t")[0] for line in capsys.readouterr().out.splitlines()] == ["paywell.net", "paywell.org"]


def test_a_registration_date_moves_only_when_the_name_was_registered_again():
    from phish_hunter.compare import compare_finding
    def finding(day):
        return {"domain": "a.com", "score": 1, "level": "low", "registration": {"registered": day}}
    assert compare_finding(finding("2026-01-01T23:59:00+00:00"), finding("2026-01-02T00:01:00+00:00")) == []
    again = compare_finding(finding("2026-01-01"), finding("2026-06-01"))
    assert [c["change"] for c in again] == ["registration"]


def test_cancel_does_not_wait_for_a_slow_source():
    import threading
    import time

    from phish_hunter.demo import DemoNetwork
    release, asked = threading.Event(), threading.Event()

    class Slow(DemoNetwork):
        def ct_records(self, brand):
            asked.set()
            release.wait(30)
            return {}
    started = time.monotonic()
    with pytest.raises(Cancelled):
        hunt("northbank.example", Slow(), cancelled=asked.is_set)
    release.set()
    assert time.monotonic() - started < 5
