from __future__ import annotations

from pathlib import Path

from sni_scanner.asn import ASNLookup, _parse_origin_line, origin_query_name, parse_asn_name_line


def test_origin_query_name_ipv4() -> None:
    assert origin_query_name("1.2.3.4") == "4.3.2.1.origin.asn.cymru.com"


def test_origin_query_name_ipv6() -> None:
    name = origin_query_name("2001:db8::1")
    assert name.endswith(".origin6.asn.cymru.com")
    assert name.startswith("1.0.0.0.")


def test_parse_origin_line() -> None:
    parsed = _parse_origin_line("13335 | 104.16.0.0/13 | US | arin | 2014-03-28")
    assert parsed is not None
    assert parsed["asns"] == ["13335"]
    assert parsed["prefix"] == "104.16.0.0/13"
    assert parsed["country"] == "US"
    assert parsed["allocated"] == "2014-03-28"


def test_parse_asn_name_line() -> None:
    value = "13335 | US | arin | 2010-07-14 | CLOUDFLARENET - Cloudflare, Inc., US"
    assert parse_asn_name_line(value) == "CLOUDFLARENET - Cloudflare, Inc., US"


def test_rdap_is_added_without_losing_cached_asn_data(tmp_path: Path, monkeypatch) -> None:
    lookup = ASNLookup(timeout=1.0, cache_path=tmp_path / "asn.json")
    calls = {"origin": 0, "rdap": 0}

    def fake_origin(ip: str):
        calls["origin"] += 1
        return {
            "asns": ["13335"],
            "prefix": "104.16.0.0/13",
            "country": "US",
            "registry": "arin",
            "allocated": "2014-03-28",
        }, None

    def fake_rdap(ip: str):
        calls["rdap"] += 1
        return {"name": "CLOUDFLARENET", "orgs": ["Cloudflare, Inc."]}, None

    monkeypatch.setattr(lookup, "_lookup_origin", fake_origin)
    monkeypatch.setattr(lookup, "_lookup_name", lambda asn: "CLOUDFLARENET")
    monkeypatch.setattr(lookup, "_rdap_lookup", fake_rdap)

    first = lookup.lookup("104.16.0.1", rdap=False)
    second = lookup.lookup("104.16.0.1", rdap=True)
    third = lookup.lookup("104.16.0.1", rdap=True)

    assert first.asns == ["13335"]
    assert second.asns == ["13335"]
    assert second.rdap is not None
    assert third.rdap is not None
    assert calls == {"origin": 1, "rdap": 1}
