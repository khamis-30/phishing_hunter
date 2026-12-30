"""Checks against the real providers. Not part of the normal run: pytest -m live

They use the network and can fail when a provider is down, so they never block a change.
"""
import pytest

from phish_hunter.net import Network

pytestmark = pytest.mark.live


@pytest.fixture(scope="module")
def net():
    return Network()


def test_dns(net):
    assert net.probe("wikipedia.org").status == "resolves"
    assert net.probe("this-name-should-not-exist-4f1c9a.com").status == "nxdomain"


def test_registration_data(net):
    found = net.registration("wikipedia.org")
    assert found.found and found.registered.startswith("2001-01-13")
    assert found.registrar


def test_certificate_log(net):
    # A small brand keeps the answer small. crt.sh is often slow or overloaded.
    assert "phishtank.org" in net.ct_records("phishtank")


def test_page_visit(net):
    page = net.fetch("example.com")
    assert not page.error, page.error
    assert page.status == 200 and "Example Domain" in page.title
    assert page.tls and page.tls.names
