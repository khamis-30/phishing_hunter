"""The safety rules for visiting hostile sites."""
import http.server
import socket
import threading
import time

import pytest

from phish_hunter.net import Network
from phish_hunter.page import MAX_TAGS, parse
from phish_hunter.report import render_html
from phish_hunter.safe_http import Blocked, SafeClient, WrongType, is_public


@pytest.mark.parametrize("address", [
    "127.0.0.1", "10.0.0.1", "172.16.5.4", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1",
    "240.0.0.1", "255.255.255.255", "192.0.2.1", "198.18.0.1", "::1", "::", "fe80::1", "fe80::1%eth0", "fd00:ec2::254",
    "ff02::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "2002:7f00:1::", "::127.0.0.1",
    "not an address"])
def test_internal_addresses_are_not_public(address):
    assert not is_public(address)


@pytest.mark.parametrize("address", ["1.1.1.1", "93.184.216.34", "2606:4700:4700::1111", "::ffff:1.1.1.1"])
def test_ordinary_addresses_are_public(address):
    assert is_public(address)


@pytest.mark.parametrize("url", [
    "http://127.0.0.1/", "http://2130706433/", "http://0x7f.1/", "http://[::1]/", "http://[::ffff:127.0.0.1]/",
    "http://localhost/", "http://169.254.169.254/latest/meta-data/", "file:///etc/passwd", "ftp://1.1.1.1/",
    "gopher://1.1.1.1/", "javascript:alert(1)", "http://1.1.1.1:22/", "http://1.1.1.1:6379/", "http://user:pw@1.1.1.1/",
    "http://1.1.1.1/\r\nHost: evil", "http://a b/", "http:///x", "", "http://1.1.1.1:99999/", "http://exa%00mple.com/"])
def test_dangerous_links_are_blocked(url, monkeypatch):
    def no_connection(*a, **k):
        raise AssertionError("a connection was attempted")
    monkeypatch.setattr(socket, "create_connection", no_connection)
    with pytest.raises(Blocked):
        SafeClient().get(url)


@pytest.mark.parametrize("host", ["2130706433", "0x7f.1", "127.1", "0177.0.0.1", "1.1.1.0x1."])
def test_unusual_number_forms_are_refused_without_a_lookup(host, monkeypatch):
    monkeypatch.setattr(SafeClient, "addresses", lambda self, h: pytest.fail("looked up"))
    with pytest.raises(Blocked):
        SafeClient().safe_ip(host)


def test_one_private_answer_among_public_ones_blocks_the_host(monkeypatch):
    client = SafeClient()
    monkeypatch.setattr(client, "addresses", lambda host: ["1.1.1.1", "10.0.0.5"])
    with pytest.raises(Blocked):
        client.safe_ip("mixed.test")


def test_dns_rebinding_cannot_change_the_destination(monkeypatch):
    """The first answer is public and the second private. Only the checked one may be connected to."""
    answers = iter([["93.184.216.34"], ["127.0.0.1"]])
    connected = []
    client = SafeClient()
    monkeypatch.setattr(client, "addresses", lambda host: next(answers))

    def connect(address, timeout=None):
        connected.append(address)
        raise OSError("stop here")
    monkeypatch.setattr(socket, "create_connection", connect)
    with pytest.raises(OSError, match="stop here"):
        client.get("http://rebind.test/")
    assert connected == [("93.184.216.34", 80)]


class Site(http.server.BaseHTTPRequestHandler):
    seen: list = []

    def do_GET(self):
        Site.seen.append((self.command, self.path))
        path = self.path
        if path.startswith("/to?"):
            self.send_response(302)
            self.send_header("Location", path[4:])
            self.end_headers()
            return
        if path == "/drip-headers" or path == "/drip-body":
            self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n" + (b"\r\n" if path == "/drip-body" else b""))
            try:
                for _ in range(100):
                    self.wfile.write(b"X: y\r\n" if path == "/drip-headers" else b"x")
                    time.sleep(0.1)
            except OSError:
                pass
            return
        kind = "application/zip" if path == "/file.zip" else "text/html"
        body = b"a" * 3_000_000 if path == "/huge" else b"<title>ok</title><form action=/post method=post><input type=password></form>"
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass

    do_POST = do_HEAD = do_PUT = do_GET

    def log_message(self, *args):
        pass


@pytest.fixture
def server():
    Site.seen = []
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_port}"
    httpd.shutdown()
    httpd.server_close()


def through(server, monkeypatch):
    """A strict client that reaches the test server as if 'site.test' were a public host."""
    client = SafeClient(timeout=2)
    port = int(server.rsplit(":", 1)[1])
    real = socket.create_connection
    monkeypatch.setattr(client, "addresses", lambda host: ["93.184.216.34"] if host == "site.test" else [
        i[4][0] for i in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)])
    monkeypatch.setattr(socket, "create_connection", lambda addr, timeout=None: real(("127.0.0.1", port), timeout))
    return client


@pytest.mark.parametrize("target", ["http://127.0.0.1/admin", "http://169.254.169.254/", "file:///etc/passwd",
                                    "http://[::1]:80/", "//10.0.0.1/", "http://site.test:22/"])
def test_every_redirect_is_checked_again(server, monkeypatch, target):
    client = through(server, monkeypatch)
    with pytest.raises(Blocked):
        client.get(f"http://site.test/to?{target}")
    assert len(Site.seen) == 1  # The second request never left.


def test_good_redirects_are_followed_and_recorded(server, monkeypatch):
    reply = through(server, monkeypatch).get("http://site.test/to?/landing")
    assert reply.url == "http://site.test/landing"
    assert reply.redirects == [{"url": "http://site.test/to?/landing", "status": 302}]


def test_large_replies_are_cut(server):
    reply = SafeClient(allow_private=True).get(f"{server}/huge")
    assert reply.truncated and len(reply.body) == 1_000_000


@pytest.mark.parametrize("path", ["/drip-headers", "/drip-body"])
def test_slow_drips_hit_the_time_limit(server, path):
    started = time.monotonic()
    with pytest.raises(OSError, match="time limit"):
        SafeClient(timeout=5, allow_private=True, max_seconds=1).get(server + path)
    assert time.monotonic() - started < 4


def test_files_are_not_downloaded(server):
    with pytest.raises(WrongType):
        SafeClient(allow_private=True).get(f"{server}/file.zip", accept=("text/html",))


def test_only_get_is_ever_sent_and_forms_are_left_alone(server):
    page = Network(timeout=3, allow_private=True).fetch(server.removeprefix("http://"))
    assert page.has_password and page.forms[0].method == "post"
    assert {m for m, _ in Site.seen} == {"GET"}
    assert not any("/post" in p for _, p in Site.seen)


@pytest.mark.parametrize("html", [
    "<" * 50_000, "<div>" * 200_000, "<a href='http://[bad'>x</a><form action='http://[bad'>", "<title>" + "x" * 900_000,
    "<!--" * 10_000, "<![if", "&#x110000;&#0;", "<meta http-equiv=refresh content='0;url=http://[x'>", "\x00<p>\x00"])
def test_hostile_markup_does_not_break_the_parser(html):
    started = time.monotonic()
    page = parse("https://a.com/", html)
    assert len(page.tags) <= MAX_TAGS and len(page.title) <= 500
    assert time.monotonic() - started < 5


def test_report_escapes_everything_a_site_controls():
    from phish_hunter.demo import TARGET, DemoNetwork
    from phish_hunter.report import as_dict
    from phish_hunter.scan import hunt
    evil = "<img src=x onerror=alert(1)>"
    result = hunt(TARGET, DemoNetwork())
    for f in result.findings:
        if f.page:
            f.page.title = f.page.url = f.page.server = evil
            f.page.form_hosts = {evil}
        f.registration.registrar = f.dns["NS"][0] = evil
        f.certificates and setattr(f.certificates[0], "issuer", evil)
    result.warnings.append(evil)
    html = render_html(as_dict(result), evil, evil)
    assert "<img" not in html
