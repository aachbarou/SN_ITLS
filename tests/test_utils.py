from __future__ import annotations

import pytest

from sni_scanner.utils import (
    classify_reachability,
    parse_ports,
    same_site,
    validate_hostname,
    validate_target,
    wildcard_match,
)


def test_validate_target_ip_and_domain() -> None:
    assert validate_target("1.2.3.4") == ("1.2.3.4", "ip")
    assert validate_target("2001:db8::1") == ("2001:db8::1", "ip")
    assert validate_target("Example.COM.") == ("example.com", "domain")


@pytest.mark.parametrize("value", ["", "not a host", "-bad.example.com", "bad..example.com", "http://example.com"])
def test_invalid_hostnames(value: str) -> None:
    with pytest.raises(ValueError):
        validate_hostname(value)


def test_parse_ports_deduplicates_and_validates() -> None:
    assert parse_ports("443, 2053,443") == [443, 2053]
    with pytest.raises(ValueError):
        parse_ports("0")
    with pytest.raises(ValueError):
        parse_ports("65536")
    with pytest.raises(ValueError):
        parse_ports("abc")


def test_same_site_uses_registrable_domain() -> None:
    assert same_site("a.example.com", "b.example.com")
    assert same_site("example.com", "www.example.com")
    assert not same_site("example.com", "example.net")
    assert same_site("a.example.co.uk", "b.example.co.uk")
    assert not same_site("example.co.uk", "example.com")


def test_wildcard_matching() -> None:
    assert wildcard_match("*.example.com", "www.example.com")
    assert not wildcard_match("*.example.com", "example.com")
    assert not wildcard_match("*.example.com", "a.b.example.com")
    assert wildcard_match("example.com", "example.com")


def test_reachability_classification() -> None:
    assert classify_reachability(["open", "closed"]) == "reachable"
    assert classify_reachability(["closed", "closed"]) == "unreachable"
    assert classify_reachability(["timeout", "closed"]) == "inconclusive"
    assert classify_reachability(["filtered"]) == "inconclusive"
    assert classify_reachability(["open"], dns_failed=True) == "inconclusive"
    assert classify_reachability([]) == "inconclusive"
